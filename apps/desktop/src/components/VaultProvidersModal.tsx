import { useState, type FormEvent } from "react";
import {
  authenticateProvider,
  browseProviderSecrets,
  deleteProvider,
  healthCheckProvider,
  upsertProvider,
  type ProviderSummary,
  type SecretEntrySummary,
} from "../lib/ipc";

interface VaultProvidersModalProps {
  providers: ProviderSummary[];
  onRefresh: () => Promise<void>;
  onClose: () => void;
}

export function VaultProvidersModal({
  providers,
  onRefresh,
  onClose,
}: VaultProvidersModalProps) {
  const [kind, setKind] = useState<"hashicorp" | "bitwarden">("hashicorp");
  const [displayName, setDisplayName] = useState("");
  const [hcAddress, setHcAddress] = useState("https://vault.example.com");
  const [hcNamespace, setHcNamespace] = useState("");
  const [hcMount, setHcMount] = useState("secret");
  const [hcKvVersion, setHcKvVersion] = useState<"auto" | "v1" | "v2">("auto");

  const [bwMode, setBwMode] = useState<"native_api" | "local_bridge">("native_api");
  const [bwRegion, setBwRegion] = useState<"us_cloud" | "eu_cloud" | "self_hosted">(
    "us_cloud"
  );
  const [bwUrl, setBwUrl] = useState("https://vaultwarden.example.com");
  const [bwEmail, setBwEmail] = useState("");
  const [bwAgentSock, setBwAgentSock] = useState("~/.bitwarden-ssh-agent.sock");

  const [selectedAuthId, setSelectedAuthId] = useState<string | null>(null);
  const [authSecret, setAuthSecret] = useState("");
  const [authTotp, setAuthTotp] = useState("");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [browseResults, setBrowseResults] = useState<SecretEntrySummary[]>([]);

  const externalProviders = providers.filter((p) => p.kind !== "local_vault");

  const handleAddProvider = async (e: FormEvent) => {
    e.preventDefault();
    if (!displayName.trim()) {
      return;
    }
    setStatusMsg(null);
    try {
      const id = crypto.randomUUID();
      if (kind === "hashicorp") {
        await upsertProvider({
          provider: "hashi_corp_vault",
          config: {
            id,
            display_name: displayName.trim(),
            address: hcAddress.trim(),
            namespace: hcNamespace.trim() || null,
            default_mount: hcMount.trim() || "secret",
            kv_version: hcKvVersion,
            auth_method: { method: "token" },
            ca_cert_pem: null,
          },
        });
      } else {
        await upsertProvider({
          provider: "bitwarden",
          config: {
            id,
            display_name: displayName.trim(),
            mode:
              bwMode === "native_api"
                ? {
                    mode: "native_api",
                    server:
                      bwRegion === "self_hosted"
                        ? { region: "self_hosted", base_url: bwUrl.trim() }
                        : { region: bwRegion },
                    email: bwEmail.trim(),
                  }
                : {
                    mode: "local_bridge",
                    bw_cli_path: null,
                    ssh_agent_socket: bwAgentSock.trim() || null,
                  },
          },
        });
      }
      setDisplayName("");
      await onRefresh();
      setStatusMsg("External vault provider saved & encrypted in Local Vault.");
    } catch (err) {
      setStatusMsg(`Failed saving provider: ${String(err)}`);
    }
  };

  const handleUnlockProvider = async (provider: ProviderSummary) => {
    setStatusMsg(null);
    try {
      if (provider.kind === "hashi_corp_vault") {
        await authenticateProvider(provider.id, {
          method: "token",
          token: authSecret,
        });
      } else {
        await authenticateProvider(provider.id, {
          method: "userpass",
          username: "",
          password: authSecret,
          totp: authTotp || null,
        });
      }
      setSelectedAuthId(null);
      setAuthSecret("");
      setAuthTotp("");
      await onRefresh();
      setStatusMsg(`Authenticated ${provider.display_name}.`);
    } catch (err) {
      setStatusMsg(`Authentication failed: ${String(err)}`);
    }
  };

  const handleBrowse = async (provider: ProviderSummary) => {
    setStatusMsg(null);
    try {
      const items = await browseProviderSecrets(provider.id);
      setBrowseResults(items);
      setStatusMsg(`Loaded ${items.length} entries from ${provider.display_name}.`);
    } catch (err) {
      setStatusMsg(`Browse failed: ${String(err)}`);
    }
  };

  const handleHealth = async (provider: ProviderSummary) => {
    try {
      const report = await healthCheckProvider(provider.id);
      setStatusMsg(
        `${provider.display_name}: ${report.healthy ? "Healthy" : "Unhealthy"} (${report.latency_ms}ms) — ${report.message}`
      );
    } catch (err) {
      setStatusMsg(`Health check error: ${String(err)}`);
    }
  };

  return (
    <div className="modal-backdrop">
      <div className="modal-card modal-wide">
        <div className="section-header">
          <h2>External Vault Providers</h2>
          <button type="button" className="btn-secondary btn-xs" onClick={onClose}>
            Close
          </button>
        </div>

        {statusMsg && <div className="status-banner">{statusMsg}</div>}

        <div className="bastion-box">
          <span className="section-label">
            Configured Providers ({externalProviders.length})
          </span>
          {externalProviders.length === 0 ? (
            <p className="modal-copy">
              No external vaults configured yet. Add HashiCorp Vault (KV v1/v2)
              or Bitwarden / Vaultwarden below.
            </p>
          ) : (
            <ul className="host-list">
              {externalProviders.map((p) => (
                <li key={p.id} className="provider-row">
                  <div>
                    <div className="host-title">{p.display_name}</div>
                    <div className="host-meta">
                      {typeof p.kind === "string" ? p.kind : p.kind.custom} •{" "}
                      {p.auth_status.state}
                    </div>
                  </div>
                  <div className="header-links">
                    <button
                      type="button"
                      className="btn-secondary btn-xs"
                      onClick={() => void handleHealth(p)}
                    >
                      Health
                    </button>
                    <button
                      type="button"
                      className="btn-secondary btn-xs"
                      onClick={() =>
                        setSelectedAuthId(selectedAuthId === p.id ? null : p.id)
                      }
                    >
                      Unlock
                    </button>
                    <button
                      type="button"
                      className="btn-secondary btn-xs"
                      onClick={() => void handleBrowse(p)}
                    >
                      Browse
                    </button>
                    <button
                      type="button"
                      className="btn-danger btn-xs"
                      onClick={() =>
                        void deleteProvider(p.id).then(() => onRefresh())
                      }
                    >
                      Delete
                    </button>
                  </div>
                  {selectedAuthId === p.id && (
                    <div className="inline-cred-form" style={{ width: "100%" }}>
                      <input
                        type="password"
                        value={authSecret}
                        onChange={(e) => setAuthSecret(e.target.value)}
                        placeholder={
                          p.kind === "hashi_corp_vault"
                            ? "Vault Token (hvs....)"
                            : "Master Password or bw Session Token"
                        }
                      />
                      {p.kind === "bitwarden" && (
                        <input
                          value={authTotp}
                          onChange={(e) => setAuthTotp(e.target.value)}
                          placeholder="Optional 2FA TOTP code"
                        />
                      )}
                      <button
                        type="button"
                        className="btn-primary btn-xs"
                        onClick={() => void handleUnlockProvider(p)}
                      >
                        Authenticate
                      </button>
                    </div>
                  )}
                </li>
              ))}
            </ul>
          )}

          {browseResults.length > 0 && (
            <div className="fingerprint-box">
              <span className="fp-label">Secrets ({browseResults.length}):</span>
              {browseResults.map((entry) => (
                <div key={`${entry.mount ?? ""}:${entry.path}`}>
                  <code>{entry.kind}</code> — <strong>{entry.display_name}</strong>{" "}
                  <span className="host-meta">({entry.path})</span>
                </div>
              ))}
            </div>
          )}
        </div>

        <form className="bastion-box" onSubmit={(e) => void handleAddProvider(e)}>
          <span className="section-label">Add External Vault Provider</span>
          <div className="form-row">
            <label>
              Provider Type
              <select
                value={kind}
                onChange={(e) =>
                  setKind(e.target.value as "hashicorp" | "bitwarden")
                }
              >
                <option value="hashicorp">HashiCorp Vault (KV v1/v2)</option>
                <option value="bitwarden">
                  Bitwarden / Self-Hosted Vaultwarden
                </option>
              </select>
            </label>
            <label>
              Display Name
              <input
                required
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder="Prod HashiCorp Vault / Work Vaultwarden"
              />
            </label>
          </div>

          {kind === "hashicorp" ? (
            <>
              <div className="form-row">
                <label>
                  Vault Address
                  <input
                    required
                    value={hcAddress}
                    onChange={(e) => setHcAddress(e.target.value)}
                  />
                </label>
                <label>
                  Enterprise Namespace (optional)
                  <input
                    value={hcNamespace}
                    onChange={(e) => setHcNamespace(e.target.value)}
                    placeholder="admin/prod"
                  />
                </label>
              </div>
              <div className="form-row">
                <label>
                  Default KV Mount
                  <input
                    value={hcMount}
                    onChange={(e) => setHcMount(e.target.value)}
                  />
                </label>
                <label>
                  KV Engine Version
                  <select
                    value={hcKvVersion}
                    onChange={(e) =>
                      setHcKvVersion(e.target.value as "auto" | "v1" | "v2")
                    }
                  >
                    <option value="auto">Auto-detect (v2 → v1)</option>
                    <option value="v2">KV v2</option>
                    <option value="v1">KV v1</option>
                  </select>
                </label>
              </div>
            </>
          ) : (
            <>
              <div className="form-row">
                <label>
                  Connection Mode
                  <select
                    value={bwMode}
                    onChange={(e) =>
                      setBwMode(e.target.value as "native_api" | "local_bridge")
                    }
                  >
                    <option value="native_api">
                      Native API (Cloud / Vaultwarden)
                    </option>
                    <option value="local_bridge">
                      Local bw CLI / Bitwarden SSH Agent Bridge
                    </option>
                  </select>
                </label>
                {bwMode === "native_api" ? (
                  <label>
                    Server Region
                    <select
                      value={bwRegion}
                      onChange={(e) =>
                        setBwRegion(
                          e.target.value as "us_cloud" | "eu_cloud" | "self_hosted"
                        )
                      }
                    >
                      <option value="us_cloud">Bitwarden US Cloud</option>
                      <option value="eu_cloud">Bitwarden EU Cloud</option>
                      <option value="self_hosted">Self-Hosted Vaultwarden</option>
                    </select>
                  </label>
                ) : (
                  <label>
                    Bitwarden SSH Agent Socket
                    <input
                      value={bwAgentSock}
                      onChange={(e) => setBwAgentSock(e.target.value)}
                    />
                  </label>
                )}
              </div>
              {bwMode === "native_api" && (
                <div className="form-row">
                  <label>
                    Account Email
                    <input
                      required
                      type="email"
                      value={bwEmail}
                      onChange={(e) => setBwEmail(e.target.value)}
                      placeholder="you@company.com"
                    />
                  </label>
                  {bwRegion === "self_hosted" && (
                    <label>
                      Vaultwarden Base URL
                      <input
                        required
                        value={bwUrl}
                        onChange={(e) => setBwUrl(e.target.value)}
                      />
                    </label>
                  )}
                </div>
              )}
            </>
          )}

          <div className="modal-actions">
            <button type="submit" className="btn-primary">
              Save Provider
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
