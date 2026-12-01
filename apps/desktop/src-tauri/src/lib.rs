pub mod sessions;
pub mod vault_bridge;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use secrecy::SecretString;
use serde::Serialize;
use tauri::State;
use tauri::ipc::{Channel, InvokeResponseBody};
use termish_core::{Host, HostGroup, Snippet, Tunnel, TunnelKind, parse_ssh_config_file};
use termish_pty::{LocalShellConfig, PtySize};
use termish_ssh::{ActiveTunnelInfo, HostKeyDecision, SftpEntry, SftpTransferProgress};
use termish_sync::{FolderSyncAdapter, SyncEnvelope, run_two_way_sync};
use termish_vault::{
    AuthStatus, CredentialSummary, HealthReport, ListFilter, LocalVault, LocalVaultStatus,
    ProviderRegistry, ProviderSummary, SecretEntrySummary, StoredProviderConfig, VaultEnvelope,
};
use uuid::Uuid;

use crate::sessions::{ConnectSshInput, SessionManager, SessionStatusEvent};
use crate::vault_bridge::{
    CredentialUpsertInput, ProviderAuthInput, ProviderUpsertInput,
    build_saved_host_connect_request, default_vault_db_path, hydrate_external_providers,
    save_and_register_provider, summarize_credential,
};

pub struct AppState {
    pub local_vault: Arc<LocalVault>,
    pub providers: ProviderRegistry,
    pub sessions: SessionManager,
}

impl AppState {
    pub fn open_at(vault_path: PathBuf) -> Result<Self, String> {
        let local_vault = Arc::new(LocalVault::open(vault_path).map_err(|e| e.to_string())?);
        let providers = ProviderRegistry::new(Duration::from_secs(300));
        providers.register(local_vault.clone());
        Ok(Self {
            local_vault,
            providers,
            sessions: SessionManager::new(),
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AppInfo {
    pub name: &'static str,
    pub version: &'static str,
    pub default_shell: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SshConfigImportResponse {
    pub hosts: Vec<Host>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalDirResponse {
    pub current_path: String,
    pub entries: Vec<SftpEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FolderSyncResult {
    pub folder_path: String,
    pub pushed: usize,
    pub pulled: usize,
    pub skipped: usize,
}

#[tauri::command]
fn app_info() -> AppInfo {
    AppInfo {
        name: "Termish",
        version: env!("CARGO_PKG_VERSION"),
        default_shell: termish_pty::detect_default_shell(),
    }
}

#[tauri::command]
fn vault_status(state: State<'_, AppState>) -> Result<LocalVaultStatus, String> {
    state.local_vault.status().map_err(|e| e.to_string())
}

#[tauri::command]
fn vault_init(
    state: State<'_, AppState>,
    master_password: String,
    save_to_keychain: bool,
) -> Result<String, String> {
    let vault_id = state
        .local_vault
        .initialize(&SecretString::from(master_password), save_to_keychain)
        .map_err(|e| e.to_string())?;
    let _ = hydrate_external_providers(&state.local_vault, &state.providers);
    Ok(vault_id)
}

#[tauri::command]
fn vault_unlock(
    state: State<'_, AppState>,
    master_password: String,
    save_to_keychain: bool,
) -> Result<String, String> {
    let vault_id = state
        .local_vault
        .unlock(&SecretString::from(master_password), save_to_keychain)
        .map_err(|e| e.to_string())?;
    let _ = hydrate_external_providers(&state.local_vault, &state.providers);
    Ok(vault_id)
}

#[tauri::command]
fn vault_unlock_keychain(state: State<'_, AppState>) -> Result<String, String> {
    let vault_id = state
        .local_vault
        .unlock_with_keychain()
        .map_err(|e| e.to_string())?;
    let _ = hydrate_external_providers(&state.local_vault, &state.providers);
    Ok(vault_id)
}

#[tauri::command]
async fn vault_lock(state: State<'_, AppState>) -> Result<(), String> {
    state.providers.lock_all().await.map_err(|e| e.to_string())
}

#[tauri::command]
fn hosts_list(state: State<'_, AppState>) -> Result<Vec<Host>, String> {
    state.local_vault.list_hosts().map_err(|e| e.to_string())
}

#[tauri::command]
fn host_upsert(state: State<'_, AppState>, host: Host) -> Result<Host, String> {
    state
        .local_vault
        .upsert_host(&host)
        .map_err(|e| e.to_string())?;
    Ok(host)
}

#[tauri::command]
fn host_delete(state: State<'_, AppState>, id: Uuid) -> Result<(), String> {
    state.local_vault.delete_host(id).map_err(|e| e.to_string())
}

#[tauri::command]
fn groups_list(state: State<'_, AppState>) -> Result<Vec<HostGroup>, String> {
    state.local_vault.list_groups().map_err(|e| e.to_string())
}

#[tauri::command]
fn group_upsert(state: State<'_, AppState>, group: HostGroup) -> Result<HostGroup, String> {
    state
        .local_vault
        .upsert_group(&group)
        .map_err(|e| e.to_string())?;
    Ok(group)
}

#[tauri::command]
fn group_delete(state: State<'_, AppState>, id: Uuid) -> Result<(), String> {
    state
        .local_vault
        .delete_group(id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn credentials_list(state: State<'_, AppState>) -> Result<Vec<CredentialSummary>, String> {
    state
        .local_vault
        .list_credentials()
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn credential_upsert(
    state: State<'_, AppState>,
    input: CredentialUpsertInput,
) -> Result<CredentialSummary, String> {
    let stored = input.into_stored();
    state
        .local_vault
        .upsert_credential(&stored)
        .map_err(|e| e.to_string())?;
    Ok(summarize_credential(&stored))
}

#[tauri::command]
fn credential_delete(state: State<'_, AppState>, id: Uuid) -> Result<(), String> {
    state
        .local_vault
        .delete_credential(id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn providers_list(state: State<'_, AppState>) -> Result<Vec<ProviderSummary>, String> {
    Ok(state.providers.list_summaries().await)
}

#[tauri::command]
fn provider_configs_list(state: State<'_, AppState>) -> Result<Vec<StoredProviderConfig>, String> {
    state
        .local_vault
        .list_provider_configs()
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn provider_upsert(
    state: State<'_, AppState>,
    input: ProviderUpsertInput,
) -> Result<StoredProviderConfig, String> {
    save_and_register_provider(input, &state.local_vault, &state.providers)
}

#[tauri::command]
fn provider_delete(state: State<'_, AppState>, id: Uuid) -> Result<(), String> {
    state.providers.unregister(id);
    state
        .local_vault
        .delete_provider_config(id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn provider_authenticate(
    state: State<'_, AppState>,
    provider_id: Uuid,
    auth: ProviderAuthInput,
) -> Result<AuthStatus, String> {
    let provider = state
        .providers
        .get(provider_id)
        .map_err(|e| e.to_string())?;
    provider
        .authenticate(auth.into())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn provider_health_check(
    state: State<'_, AppState>,
    provider_id: Uuid,
) -> Result<HealthReport, String> {
    let provider = state
        .providers
        .get(provider_id)
        .map_err(|e| e.to_string())?;
    provider.health_check().await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn provider_browse_secrets(
    state: State<'_, AppState>,
    provider_id: Uuid,
    mount: Option<String>,
    prefix: Option<String>,
    query: Option<String>,
) -> Result<Vec<SecretEntrySummary>, String> {
    state
        .providers
        .list_secrets(
            provider_id,
            &ListFilter {
                mount,
                prefix,
                query,
            },
        )
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn ssh_config_preview_import(path: Option<String>) -> Result<SshConfigImportResponse, String> {
    let config_path = match path {
        Some(p) => PathBuf::from(p),
        None => {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .ok_or_else(|| "could not determine HOME directory".to_owned())?;
            home.join(".ssh").join("config")
        }
    };

    let preview = parse_ssh_config_file(&config_path).map_err(|e| e.to_string())?;
    Ok(SshConfigImportResponse {
        hosts: preview.hosts,
        warnings: preview.warnings,
    })
}

#[tauri::command]
fn ssh_config_commit_import(state: State<'_, AppState>, hosts: Vec<Host>) -> Result<usize, String> {
    let count = hosts.len();
    for host in &hosts {
        state
            .local_vault
            .upsert_host(host)
            .map_err(|e| e.to_string())?;
    }
    Ok(count)
}

#[tauri::command]
async fn session_spawn_local(
    state: State<'_, AppState>,
    cols: u16,
    rows: u16,
    shell: Option<String>,
    cwd: Option<String>,
    on_output: Channel<InvokeResponseBody>,
    on_status: Channel<SessionStatusEvent>,
) -> Result<Uuid, String> {
    let config = LocalShellConfig {
        shell: shell.unwrap_or_else(termish_pty::detect_default_shell),
        args: Vec::new(),
        cwd: cwd.map(PathBuf::from),
        size: PtySize { cols, rows },
    };

    state
        .sessions
        .spawn_local(
            config,
            move |bytes| {
                let _ = on_output.send(InvokeResponseBody::Raw(bytes));
            },
            move |status| {
                let _ = on_status.send(status);
            },
        )
        .await
}

#[tauri::command]
fn session_connect_ssh(
    state: State<'_, AppState>,
    request: ConnectSshInput,
    on_output: Channel<InvokeResponseBody>,
    on_status: Channel<SessionStatusEvent>,
) -> Uuid {
    state.sessions.connect_ssh(
        request,
        move |bytes| {
            let _ = on_output.send(InvokeResponseBody::Raw(bytes));
        },
        move |status| {
            let _ = on_status.send(status);
        },
    )
}

#[tauri::command]
async fn session_connect_saved_host(
    state: State<'_, AppState>,
    host_id: Uuid,
    cols: u16,
    rows: u16,
    on_output: Channel<InvokeResponseBody>,
    on_status: Channel<SessionStatusEvent>,
) -> Result<Uuid, String> {
    let session_id = Uuid::new_v4();
    let request = build_saved_host_connect_request(
        host_id,
        session_id,
        &state.local_vault,
        &state.providers,
        cols,
        rows,
    )
    .await?;

    Ok(state.sessions.connect_ssh_request(
        request,
        move |bytes| {
            let _ = on_output.send(InvokeResponseBody::Raw(bytes));
        },
        move |status| {
            let _ = on_status.send(status);
        },
    ))
}

#[tauri::command]
async fn session_write(
    state: State<'_, AppState>,
    session_id: Uuid,
    data: Vec<u8>,
) -> Result<(), String> {
    state.sessions.write(session_id, data).await
}

#[tauri::command]
async fn session_resize(
    state: State<'_, AppState>,
    session_id: Uuid,
    cols: u16,
    rows: u16,
) -> Result<(), String> {
    state.sessions.resize(session_id, cols, rows).await
}

#[tauri::command]
async fn session_close(state: State<'_, AppState>, session_id: Uuid) -> Result<(), String> {
    state.sessions.close(session_id).await
}

#[tauri::command]
fn host_key_respond(
    state: State<'_, AppState>,
    prompt_id: Uuid,
    decision: HostKeyDecision,
) -> Result<(), String> {
    state.sessions.resolve_host_key(prompt_id, decision)
}

#[tauri::command]
fn bastion_pool_count(state: State<'_, AppState>) -> usize {
    state.sessions.active_bastion_count()
}

#[tauri::command]
fn local_fs_list(path: Option<String>) -> Result<LocalDirResponse, String> {
    let (current_path, entries) = SessionManager::list_local_dir(path)?;
    Ok(LocalDirResponse {
        current_path,
        entries,
    })
}

#[tauri::command]
async fn sftp_list(
    state: State<'_, AppState>,
    session_id: Uuid,
    path: String,
) -> Result<Vec<SftpEntry>, String> {
    let client = state.sessions.get_or_open_sftp(session_id).await?;
    client.list_dir(&path).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn sftp_upload(
    state: State<'_, AppState>,
    session_id: Uuid,
    local_path: String,
    remote_path: String,
    on_progress: Channel<SftpTransferProgress>,
) -> Result<u64, String> {
    let client = state.sessions.get_or_open_sftp(session_id).await?;
    client
        .upload_file_with_progress(
            PathBuf::from(local_path).as_path(),
            &remote_path,
            |progress| {
                let _ = on_progress.send(progress);
            },
        )
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn sftp_download(
    state: State<'_, AppState>,
    session_id: Uuid,
    remote_path: String,
    local_path: String,
    on_progress: Channel<SftpTransferProgress>,
) -> Result<u64, String> {
    let client = state.sessions.get_or_open_sftp(session_id).await?;
    client
        .download_file_with_progress(
            &remote_path,
            PathBuf::from(local_path).as_path(),
            |progress| {
                let _ = on_progress.send(progress);
            },
        )
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn sftp_mkdir(
    state: State<'_, AppState>,
    session_id: Uuid,
    remote_path: String,
) -> Result<(), String> {
    let client = state.sessions.get_or_open_sftp(session_id).await?;
    client
        .create_dir(&remote_path)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn sftp_remove(
    state: State<'_, AppState>,
    session_id: Uuid,
    remote_path: String,
) -> Result<(), String> {
    let client = state.sessions.get_or_open_sftp(session_id).await?;
    client
        .remove_file(&remote_path)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn tunnel_start(
    state: State<'_, AppState>,
    session_id: Uuid,
    spec: TunnelKind,
) -> Result<ActiveTunnelInfo, String> {
    state.sessions.start_tunnel(session_id, spec).await
}

#[tauri::command]
async fn tunnel_stop(state: State<'_, AppState>, tunnel_id: Uuid) -> Result<(), String> {
    state.sessions.stop_tunnel(tunnel_id).await
}

#[tauri::command]
async fn tunnels_active_list(state: State<'_, AppState>) -> Result<Vec<ActiveTunnelInfo>, String> {
    Ok(state.sessions.list_active_tunnels().await)
}

#[tauri::command]
fn tunnels_saved_list(state: State<'_, AppState>) -> Result<Vec<Tunnel>, String> {
    state.local_vault.list_tunnels().map_err(|e| e.to_string())
}

#[tauri::command]
fn tunnel_saved_upsert(state: State<'_, AppState>, tunnel: Tunnel) -> Result<Tunnel, String> {
    state
        .local_vault
        .upsert_tunnel(&tunnel)
        .map_err(|e| e.to_string())?;
    Ok(tunnel)
}

#[tauri::command]
fn tunnel_saved_delete(state: State<'_, AppState>, id: Uuid) -> Result<(), String> {
    state
        .local_vault
        .delete_tunnel(id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn snippets_list(state: State<'_, AppState>) -> Result<Vec<Snippet>, String> {
    state.local_vault.list_snippets().map_err(|e| e.to_string())
}

#[tauri::command]
fn snippet_upsert(state: State<'_, AppState>, snippet: Snippet) -> Result<Snippet, String> {
    state
        .local_vault
        .upsert_snippet(&snippet)
        .map_err(|e| e.to_string())?;
    Ok(snippet)
}

#[tauri::command]
fn snippet_delete(state: State<'_, AppState>, id: Uuid) -> Result<(), String> {
    state
        .local_vault
        .delete_snippet(id)
        .map_err(|e| e.to_string())
}

async fn perform_folder_sync(
    local_vault: &LocalVault,
    folder_path: String,
) -> Result<FolderSyncResult, String> {
    let local_raw = local_vault.export_envelopes().map_err(|e| e.to_string())?;
    let local_sync: Vec<SyncEnvelope> = local_raw
        .into_iter()
        .map(|e| SyncEnvelope {
            id: e.id,
            item_type: e.item_type,
            revision: e.revision,
            updated_at: e.updated_at,
            deleted: e.deleted,
            nonce: e.nonce,
            ciphertext: e.ciphertext,
        })
        .collect();

    let adapter = FolderSyncAdapter::new(&folder_path);
    let plan = run_two_way_sync(&local_sync, &adapter)
        .await
        .map_err(|e| e.to_string())?;

    let incoming: Vec<VaultEnvelope> = plan
        .to_apply_locally
        .into_iter()
        .map(|e| VaultEnvelope {
            id: e.id,
            item_type: e.item_type,
            revision: e.revision,
            updated_at: e.updated_at,
            deleted: e.deleted,
            nonce: e.nonce,
            ciphertext: e.ciphertext,
        })
        .collect();

    let report = local_vault
        .import_envelopes(&incoming)
        .map_err(|e| e.to_string())?;

    Ok(FolderSyncResult {
        folder_path,
        pushed: plan.to_push_remotely.len(),
        pulled: report.applied,
        skipped: report.skipped,
    })
}

#[tauri::command]
async fn sync_folder_now(
    state: State<'_, AppState>,
    folder_path: String,
) -> Result<FolderSyncResult, String> {
    perform_folder_sync(&state.local_vault, folder_path).await
}

/// Open a native OS file-picker filtered to common SSH private key files.
/// Returns the selected path as a string, or `null` if the user cancelled.
#[tauri::command]
async fn pick_key_file(app: tauri::AppHandle) -> Result<Option<String>, String> {
    use tauri_plugin_dialog::{DialogExt, FilePath};
    use tokio::sync::oneshot;

    // Start the picker in ~/.ssh if it exists, otherwise home dir.
    let start_dir: Option<std::path::PathBuf> = {
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .map(std::path::PathBuf::from)
            .unwrap_or_default();
        let ssh = home.join(".ssh");
        if ssh.is_dir() {
            Some(ssh)
        } else if !home.as_os_str().is_empty() {
            Some(home)
        } else {
            None
        }
    };

    let (tx, rx) = oneshot::channel::<Option<FilePath>>();

    let mut dialog = app
        .dialog()
        .file()
        .set_title("Select SSH Private Key")
        .add_filter(
            "SSH keys",
            &["pem", "key", "ppk", "id_rsa", "id_ed25519", "id_ecdsa"],
        )
        .add_filter("All files", &["*"]);

    if let Some(dir) = start_dir {
        dialog = dialog.set_directory(dir);
    }

    // Use the async callback API so we never block the main thread.
    dialog.pick_file(move |path| {
        let _ = tx.send(path);
    });

    let path = rx.await.map_err(|e| e.to_string())?;

    Ok(path.map(|fp| match fp {
        FilePath::Path(p) => p.to_string_lossy().into_owned(),
        FilePath::Url(u) => u.to_string(),
    }))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let state = AppState::open_at(default_vault_db_path())
        .expect("failed initializing Termish local encrypted vault");

    tauri::Builder::default()
        .manage(state)
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            app_info,
            vault_status,
            vault_init,
            vault_unlock,
            vault_unlock_keychain,
            vault_lock,
            hosts_list,
            host_upsert,
            host_delete,
            groups_list,
            group_upsert,
            group_delete,
            credentials_list,
            credential_upsert,
            credential_delete,
            providers_list,
            provider_configs_list,
            provider_upsert,
            provider_delete,
            provider_authenticate,
            provider_health_check,
            provider_browse_secrets,
            ssh_config_preview_import,
            ssh_config_commit_import,
            session_spawn_local,
            session_connect_ssh,
            session_connect_saved_host,
            session_write,
            session_resize,
            session_close,
            host_key_respond,
            bastion_pool_count,
            local_fs_list,
            sftp_list,
            sftp_upload,
            sftp_download,
            sftp_mkdir,
            sftp_remove,
            tunnel_start,
            tunnel_stop,
            tunnels_active_list,
            tunnels_saved_list,
            tunnel_saved_upsert,
            tunnel_saved_delete,
            snippets_list,
            snippet_upsert,
            snippet_delete,
            sync_folder_now,
            pick_key_file,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Termish desktop application");
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn app_info_returns_valid_metadata() {
        let info = app_info();
        assert_eq!(info.name, "Termish");
        assert!(!info.default_shell.is_empty());
    }

    #[tokio::test]
    async fn app_state_registers_local_vault_provider_on_startup() {
        let dir = tempdir().unwrap();
        let state = AppState::open_at(dir.path().join("vault.db")).unwrap();
        let summaries = state.providers.list_summaries().await;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].display_name, "Local Encrypted Vault");
        assert_eq!(state.sessions.active_bastion_count(), 0);
    }

    #[test]
    fn local_fs_list_returns_entries_for_temp_directory() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("hello.txt"), b"hi").unwrap();
        std::fs::create_dir(dir.path().join("subdir")).unwrap();

        let (path, entries) =
            SessionManager::list_local_dir(Some(dir.path().to_string_lossy().to_string())).unwrap();
        assert!(!path.is_empty());
        assert_eq!(entries.len(), 2);
        assert!(entries[0].is_dir);
        assert_eq!(entries[0].name, "subdir");
        assert_eq!(entries[1].name, "hello.txt");
    }

    #[tokio::test]
    async fn folder_sync_persists_encrypted_envelopes_without_plaintext() {
        let dir = tempdir().unwrap();
        let sync_dir = dir.path().join("sync-folder");
        let vault = LocalVault::open_with_options(
            dir.path().join("device-a.db"),
            termish_vault::KdfParams {
                memory_kib: 1024,
                iterations: 1,
                parallelism: 1,
            },
            Arc::new(termish_vault::InMemoryKeychainStore::default()),
        )
        .unwrap();
        vault
            .initialize(&SecretString::from("sync-pw"), false)
            .unwrap();

        let host = Host::new("secret-prod-node", "10.99.88.77");
        vault.upsert_host(&host).unwrap();

        let res = perform_folder_sync(&vault, sync_dir.to_string_lossy().to_string())
            .await
            .unwrap();
        assert_eq!(res.pushed, 1);
        assert_eq!(res.pulled, 0);

        // Verify zero plaintext leaks in synced envelope file on disk
        let env_file = sync_dir.join("envelopes").join(format!("{}.json", host.id));
        let raw_disk = std::fs::read_to_string(&env_file).unwrap();
        assert!(!raw_disk.contains("secret-prod-node"));
        assert!(!raw_disk.contains("10.99.88.77"));
    }
}
