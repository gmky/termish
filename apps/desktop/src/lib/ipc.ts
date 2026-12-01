import { Channel, invoke, isTauri } from "@tauri-apps/api/core";

export type HostKeyDecision = "trust_once" | "trust_and_save" | "reject";

export type LocalVaultStatus =
  | { state: "uninitialized" }
  | { state: "locked"; has_keychain_unlock: boolean }
  | { state: "unlocked"; vault_id: string };

export type JumpHop =
  | { type: "host_ref"; host_id: string }
  | { type: "inline_host"; hostname: string; port: number; username?: string | null }
  | { type: "proxy_command"; command: string };

export interface JumpChain {
  hops: JumpHop[];
}

export type JumpChainSetting =
  | { mode: "inherit_from_group" }
  | { mode: "direct" }
  | { mode: "custom"; chain: JumpChain };

export type CredentialSource =
  | { type: "inherit_from_group" }
  | { type: "local_vault"; item_id: string }
  | {
      type: "external_secret";
      provider_id: string;
      reference: { mount?: string | null; path: string; version?: number | null };
    }
  | { type: "key_file"; path: string; passphrase?: CredentialSource | null }
  | { type: "ssh_agent"; socket_override?: string | null }
  | { type: "prompt" };

export interface SavedHost {
  id: string;
  name: string;
  hostname: string;
  port: number;
  username?: string | null;
  group_id?: string | null;
  tags: string[];
  credential: CredentialSource;
  jump_chain: JumpChainSetting;
  forward_agent: boolean;
  keepalive_interval_secs: number;
  startup_command?: string | null;
  notes?: string | null;
  created_at: string;
  updated_at: string;
}

export interface HostGroup {
  id: string;
  name: string;
  parent_id?: string | null;
  default_jump_chain?: JumpChain | null;
  default_credential?: CredentialSource | null;
  created_at: string;
  updated_at: string;
}

export interface CredentialSummary {
  id: string;
  name: string;
  username?: string | null;
  kind: "password" | "private_key" | string;
  updated_at: string;
}

export interface CredentialUpsertInput {
  id?: string | null;
  name: string;
  username?: string | null;
  kind:
    | { kind: "password"; password: string }
    | { kind: "private_key"; private_key_pem: string; passphrase?: string | null };
}

export interface HostKeyPrompt {
  session_id: string;
  hostname: string;
  port: number;
  key_type: string;
  fingerprint_sha256: string;
  is_key_changed: boolean;
  expected_fingerprint_sha256?: string | null;
}

export type SessionState =
  | { state: "disconnected" }
  | { state: "resolving_credentials" }
  | { state: "connecting_jump_chain"; hop_index: number; total_hops: number }
  | { state: "verifying_host_key"; fingerprint_sha256: string }
  | { state: "authenticating" }
  | { state: "connected" }
  | { state: "reconnecting"; attempt: number }
  | { state: "failed"; message: string };

export type SessionStatusEvent =
  | { type: "state_changed"; session_id: string; state: SessionState }
  | { type: "host_key_prompt"; prompt_id: string; prompt: HostKeyPrompt }
  | { type: "closed"; session_id: string; exit_status: number | null }
  | { type: "error"; session_id: string; message: string };

export type SshAuthInput =
  | { kind: "password"; password: string }
  | { kind: "key_file"; path: string; passphrase?: string }
  | { kind: "private_key_pem"; pem: string; passphrase?: string }
  | { kind: "ssh_agent"; socket_override?: string };

export interface SshHopInput {
  host_id?: string | null;
  hostname: string;
  port: number;
  username: string;
  auth: SshAuthInput;
  keepalive_interval_secs?: number;
}

export interface ConnectSshInput {
  target: SshHopInput;
  jump_hops: SshHopInput[];
  cols: number;
  rows: number;
}

export interface SshConfigImportResponse {
  hosts: SavedHost[];
  warnings: string[];
}

export function isDesktopRuntime(): boolean {
  try {
    return isTauri();
  } catch {
    return false;
  }
}

/** Open the native OS file picker to select an SSH private key.
 *  Returns the absolute path chosen, or null if the user cancelled.
 *  Only works in the Tauri desktop runtime; returns null in the browser. */
export async function pickKeyFile(): Promise<string | null> {
  if (!isDesktopRuntime()) return null;
  return invoke<string | null>("pick_key_file");
}

function normalizeBinaryChunk(payload: ArrayBuffer | Uint8Array | number[]): Uint8Array {
  if (payload instanceof Uint8Array) {
    return payload;
  }
  if (payload instanceof ArrayBuffer) {
    return new Uint8Array(payload);
  }
  return new Uint8Array(payload);
}

export async function vaultStatus(): Promise<LocalVaultStatus> {
  return invoke<LocalVaultStatus>("vault_status");
}

export async function vaultInit(
  masterPassword: string,
  saveToKeychain: boolean
): Promise<string> {
  return invoke<string>("vault_init", { masterPassword, saveToKeychain });
}

export async function vaultUnlock(
  masterPassword: string,
  saveToKeychain: boolean
): Promise<string> {
  return invoke<string>("vault_unlock", { masterPassword, saveToKeychain });
}

export async function vaultUnlockKeychain(): Promise<string> {
  return invoke<string>("vault_unlock_keychain");
}

export async function vaultLock(): Promise<void> {
  await invoke("vault_lock");
}

export async function listHosts(): Promise<SavedHost[]> {
  return invoke<SavedHost[]>("hosts_list");
}

export async function upsertHost(host: SavedHost): Promise<SavedHost> {
  return invoke<SavedHost>("host_upsert", { host });
}

export async function deleteHost(id: string): Promise<void> {
  await invoke("host_delete", { id });
}

export async function listGroups(): Promise<HostGroup[]> {
  return invoke<HostGroup[]>("groups_list");
}

export async function upsertGroup(group: HostGroup): Promise<HostGroup> {
  return invoke<HostGroup>("group_upsert", { group });
}

export async function deleteGroup(id: string): Promise<void> {
  await invoke("group_delete", { id });
}

export async function listCredentials(): Promise<CredentialSummary[]> {
  return invoke<CredentialSummary[]>("credentials_list");
}

export async function upsertCredential(
  input: CredentialUpsertInput
): Promise<CredentialSummary> {
  return invoke<CredentialSummary>("credential_upsert", { input });
}

export async function deleteCredential(id: string): Promise<void> {
  await invoke("credential_delete", { id });
}

export async function spawnLocalSession(
  cols: number,
  rows: number,
  onOutput: (chunk: Uint8Array) => void,
  onStatus: (event: SessionStatusEvent) => void
): Promise<string> {
  const outputChannel = new Channel<ArrayBuffer | Uint8Array | number[]>();
  outputChannel.onmessage = (payload) => onOutput(normalizeBinaryChunk(payload));

  const statusChannel = new Channel<SessionStatusEvent>();
  statusChannel.onmessage = onStatus;

  return invoke<string>("session_spawn_local", {
    cols,
    rows,
    shell: null,
    cwd: null,
    onOutput: outputChannel,
    onStatus: statusChannel,
  });
}

export async function connectSshSession(
  request: ConnectSshInput,
  onOutput: (chunk: Uint8Array) => void,
  onStatus: (event: SessionStatusEvent) => void
): Promise<string> {
  const outputChannel = new Channel<ArrayBuffer | Uint8Array | number[]>();
  outputChannel.onmessage = (payload) => onOutput(normalizeBinaryChunk(payload));

  const statusChannel = new Channel<SessionStatusEvent>();
  statusChannel.onmessage = onStatus;

  return invoke<string>("session_connect_ssh", {
    request,
    onOutput: outputChannel,
    onStatus: statusChannel,
  });
}

export async function connectSavedHostSession(
  hostId: string,
  cols: number,
  rows: number,
  onOutput: (chunk: Uint8Array) => void,
  onStatus: (event: SessionStatusEvent) => void
): Promise<string> {
  const outputChannel = new Channel<ArrayBuffer | Uint8Array | number[]>();
  outputChannel.onmessage = (payload) => onOutput(normalizeBinaryChunk(payload));

  const statusChannel = new Channel<SessionStatusEvent>();
  statusChannel.onmessage = onStatus;

  return invoke<string>("session_connect_saved_host", {
    hostId,
    cols,
    rows,
    onOutput: outputChannel,
    onStatus: statusChannel,
  });
}

export async function writeSession(sessionId: string, data: Uint8Array): Promise<void> {
  await invoke("session_write", {
    sessionId,
    data: Array.from(data),
  });
}

export async function resizeSession(
  sessionId: string,
  cols: number,
  rows: number
): Promise<void> {
  await invoke("session_resize", { sessionId, cols, rows });
}

export async function closeSession(sessionId: string): Promise<void> {
  await invoke("session_close", { sessionId });
}

export async function respondHostKey(
  promptId: string,
  decision: HostKeyDecision
): Promise<void> {
  await invoke("host_key_respond", { promptId, decision });
}

export async function previewSshConfigImport(
  path?: string
): Promise<SshConfigImportResponse> {
  return invoke<SshConfigImportResponse>("ssh_config_preview_import", {
    path: path ?? null,
  });
}

export async function commitSshConfigImport(hosts: SavedHost[]): Promise<number> {
  return invoke<number>("ssh_config_commit_import", { hosts });
}

export type ProviderKind =
  | "local_vault"
  | "hashi_corp_vault"
  | "bitwarden"
  | { custom: string };

export interface ProviderSummary {
  id: string;
  kind: ProviderKind;
  display_name: string;
  capabilities: {
    read_secrets: boolean;
    write_secrets: boolean;
    list_secrets: boolean;
    ssh_cert_signing: boolean;
    dynamic_otp: boolean;
  };
  auth_status:
    | { state: "locked" }
    | { state: "authenticated"; expires_at?: string | null }
    | { state: "requires_auth"; reason: string };
}

export interface SecretEntrySummary {
  path: string;
  display_name: string;
  mount?: string | null;
  kind: "directory" | "ssh_key" | "login" | "note" | "kv_secret";
}

export interface HealthReport {
  healthy: boolean;
  latency_ms: number;
  message: string;
}

export type ProviderUpsertInput =
  | {
      provider: "hashi_corp_vault";
      config: {
        id: string;
        display_name: string;
        address: string;
        namespace?: string | null;
        default_mount: string;
        kv_version: "auto" | "v1" | "v2";
        auth_method:
          | { method: "token" }
          | { method: "env_or_file_token" }
          | { method: "app_role"; mount: string; role_id: string }
          | { method: "userpass"; mount: string; username: string };
        ca_cert_pem?: string | null;
      };
    }
  | {
      provider: "bitwarden";
      config: {
        id: string;
        display_name: string;
        mode:
          | {
              mode: "native_api";
              server:
                | { region: "us_cloud" }
                | { region: "eu_cloud" }
                | { region: "self_hosted"; base_url: string };
              email: string;
            }
          | {
              mode: "local_bridge";
              bw_cli_path?: string | null;
              ssh_agent_socket?: string | null;
            };
      };
    };

export type ProviderAuthInput =
  | { method: "token"; token: string }
  | { method: "app_role"; role_id: string; secret_id: string }
  | { method: "userpass"; username: string; password: string; totp?: string | null }
  | { method: "master_password"; password: string };

export interface SftpEntry {
  name: string;
  path: string;
  is_dir: boolean;
  size: number;
  modified_unix?: number | null;
}

export interface SftpTransferProgress {
  transferred_bytes: number;
  total_bytes: number;
  percent: number;
}

export interface LocalDirResponse {
  current_path: string;
  entries: SftpEntry[];
}

export type TunnelKind =
  | {
      kind: "local";
      bind_address: string;
      bind_port: number;
      target_host: string;
      target_port: number;
    }
  | {
      kind: "remote";
      bind_address: string;
      bind_port: number;
      target_host: string;
      target_port: number;
    }
  | {
      kind: "dynamic_socks5";
      bind_address: string;
      bind_port: number;
    };

export interface ActiveTunnelInfo {
  id: string;
  spec: TunnelKind;
  bound_addr: string;
}

export async function listProviders(): Promise<ProviderSummary[]> {
  return invoke<ProviderSummary[]>("providers_list");
}

export async function upsertProvider(input: ProviderUpsertInput): Promise<void> {
  await invoke("provider_upsert", { input });
}

export async function deleteProvider(id: string): Promise<void> {
  await invoke("provider_delete", { id });
}

export async function authenticateProvider(
  providerId: string,
  auth: ProviderAuthInput
): Promise<void> {
  await invoke("provider_authenticate", { providerId, auth });
}

export async function healthCheckProvider(providerId: string): Promise<HealthReport> {
  return invoke<HealthReport>("provider_health_check", { providerId });
}

export async function browseProviderSecrets(
  providerId: string,
  mount?: string,
  prefix?: string,
  query?: string
): Promise<SecretEntrySummary[]> {
  return invoke<SecretEntrySummary[]>("provider_browse_secrets", {
    providerId,
    mount: mount ?? null,
    prefix: prefix ?? null,
    query: query ?? null,
  });
}

export async function listLocalDir(path?: string): Promise<LocalDirResponse> {
  return invoke<LocalDirResponse>("local_fs_list", { path: path ?? null });
}

export async function sftpList(sessionId: string, path: string): Promise<SftpEntry[]> {
  return invoke<SftpEntry[]>("sftp_list", { sessionId, path });
}

export async function sftpUpload(
  sessionId: string,
  localPath: string,
  remotePath: string,
  onProgress?: (progress: SftpTransferProgress) => void
): Promise<number> {
  const channel = new Channel<SftpTransferProgress>();
  channel.onmessage = (progress) => {
    onProgress?.(progress);
  };
  return invoke<number>("sftp_upload", {
    sessionId,
    localPath,
    remotePath,
    onProgress: channel,
  });
}

export async function sftpDownload(
  sessionId: string,
  remotePath: string,
  localPath: string,
  onProgress?: (progress: SftpTransferProgress) => void
): Promise<number> {
  const channel = new Channel<SftpTransferProgress>();
  channel.onmessage = (progress) => {
    onProgress?.(progress);
  };
  return invoke<number>("sftp_download", {
    sessionId,
    remotePath,
    localPath,
    onProgress: channel,
  });
}

export async function sftpMkdir(sessionId: string, remotePath: string): Promise<void> {
  await invoke("sftp_mkdir", { sessionId, remotePath });
}

export async function sftpRemove(sessionId: string, remotePath: string): Promise<void> {
  await invoke("sftp_remove", { sessionId, remotePath });
}

export async function startTunnel(
  sessionId: string,
  spec: TunnelKind
): Promise<ActiveTunnelInfo> {
  return invoke<ActiveTunnelInfo>("tunnel_start", { sessionId, spec });
}

export async function stopTunnel(tunnelId: string): Promise<void> {
  await invoke("tunnel_stop", { tunnelId });
}

export async function listActiveTunnels(): Promise<ActiveTunnelInfo[]> {
  return invoke<ActiveTunnelInfo[]>("tunnels_active_list");
}

export interface Snippet {
  id: string;
  name: string;
  command: string;
  tags: string[];
  description?: string | null;
  created_at: string;
  updated_at: string;
}

export interface FolderSyncResult {
  folder_path: string;
  pushed: number;
  pulled: number;
  skipped: number;
}

export async function listSnippets(): Promise<Snippet[]> {
  return invoke<Snippet[]>("snippets_list");
}

export async function upsertSnippet(snippet: Snippet): Promise<Snippet> {
  return invoke<Snippet>("snippet_upsert", { snippet });
}

export async function deleteSnippet(id: string): Promise<void> {
  await invoke("snippet_delete", { id });
}

export async function syncFolderNow(folderPath: string): Promise<FolderSyncResult> {
  return invoke<FolderSyncResult>("sync_folder_now", { folderPath });
}
