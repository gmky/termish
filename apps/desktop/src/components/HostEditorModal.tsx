import { useState, type FormEvent } from "react";
import type {
  CredentialSource,
  CredentialSummary,
  CredentialUpsertInput,
  HostGroup,
  JumpChainSetting,
  ProviderSummary,
  SavedHost,
} from "../lib/ipc";
import { isDesktopRuntime, pickKeyFile } from "../lib/ipc";

const noAuto = {
  autoCapitalize: "none",
  autoCorrect: "off",
  autoComplete: "off",
  spellCheck: false,
} as const;

interface HostEditorModalProps {
  initial?: SavedHost | null;
  hosts: SavedHost[];
  groups: HostGroup[];
  credentials: CredentialSummary[];
  externalProviders: ProviderSummary[];
  onCreateCredential: (input: CredentialUpsertInput) => Promise<CredentialSummary>;
  onSave: (host: SavedHost) => void;
  onCancel: () => void;
}

type CredMode =
  | "inherit_from_group"
  | "local_vault"
  | "external_secret"
  | "ssh_agent"
  | "key_file"
  | "prompt";
type JumpMode = "inherit_from_group" | "direct" | "custom" | "proxy_command";

export function HostEditorModal({
  initial,
  hosts,
  groups,
  credentials,
  externalProviders,
  onCreateCredential,
  onSave,
  onCancel,
}: HostEditorModalProps) {
  const desktop = isDesktopRuntime();
  const [name, setName] = useState(initial?.name ?? "");
  const [hostname, setHostname] = useState(initial?.hostname ?? "");
  const [port, setPort] = useState(String(initial?.port ?? 22));
  const [username, setUsername] = useState(initial?.username ?? "");
  const [groupId, setGroupId] = useState(initial?.group_id ?? "");
  const [tagsRaw, setTagsRaw] = useState((initial?.tags ?? []).join(", "));

  const initialCredMode: CredMode =
    initial?.credential.type === "local_vault" ||
    initial?.credential.type === "external_secret" ||
    initial?.credential.type === "ssh_agent" ||
    initial?.credential.type === "key_file" ||
    initial?.credential.type === "inherit_from_group" ||
    initial?.credential.type === "prompt"
      ? initial.credential.type
      : "ssh_agent";

  const [credMode, setCredMode] = useState<CredMode>(initialCredMode);
  const [selectedCredId, setSelectedCredId] = useState(
    initial?.credential.type === "local_vault"
      ? initial.credential.item_id
      : (credentials[0]?.id ?? "")
  );
  const [extProviderId, setExtProviderId] = useState(
    initial?.credential.type === "external_secret"
      ? initial.credential.provider_id
      : (externalProviders[0]?.id ?? "")
  );
  const [extMount, setExtMount] = useState(
    initial?.credential.type === "external_secret"
      ? (initial.credential.reference.mount ?? "")
      : ""
  );
  const [extPath, setExtPath] = useState(
    initial?.credential.type === "external_secret"
      ? initial.credential.reference.path
      : ""
  );
  const [keyFilePath, setKeyFilePath] = useState(
    initial?.credential.type === "key_file" ? initial.credential.path : "~/.ssh/id_ed25519"
  );
  const [agentSocket, setAgentSocket] = useState(
    initial?.credential.type === "ssh_agent"
      ? (initial.credential.socket_override ?? "")
      : ""
  );

  // Quick inline local credential creator
  const [addingCred, setAddingCred] = useState(false);
  const [newCredName, setNewCredName] = useState("");
  const [newCredKind, setNewCredKind] = useState<"password" | "private_key">("password");
  const [newCredSecret, setNewCredSecret] = useState("");
  const [newCredPassphrase, setNewCredPassphrase] = useState("");

  const firstHop =
    initial?.jump_chain.mode === "custom" ? initial.jump_chain.chain.hops[0] : undefined;
  const initialJumpMode: JumpMode =
    firstHop?.type === "proxy_command"
      ? "proxy_command"
      : (initial?.jump_chain.mode ?? "inherit_from_group");
  const initialBastionId = firstHop?.type === "host_ref" ? firstHop.host_id : "";

  const [jumpMode, setJumpMode] = useState<JumpMode>(initialJumpMode);
  const [bastionHostId, setBastionHostId] = useState(initialBastionId);
  const [proxyCommand, setProxyCommand] = useState(
    firstHop?.type === "proxy_command" ? firstHop.command : ""
  );

  const availableBastions = hosts.filter((h) => h.id !== initial?.id);

  const handleQuickCreateCred = async () => {
    if (!newCredName.trim() || !newCredSecret.trim()) {
      return;
    }
    const created = await onCreateCredential({
      name: newCredName.trim(),
      username: username.trim() || null,
      kind:
        newCredKind === "password"
          ? { kind: "password", password: newCredSecret }
          : {
              kind: "private_key",
              private_key_pem: newCredSecret,
              passphrase: newCredPassphrase || null,
            },
    });
    setSelectedCredId(created.id);
    setCredMode("local_vault");
    setAddingCred(false);
    setNewCredName("");
    setNewCredSecret("");
    setNewCredPassphrase("");
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !hostname.trim()) {
      return;
    }

    let credential: CredentialSource;
    switch (credMode) {
      case "local_vault":
        credential = selectedCredId
          ? { type: "local_vault", item_id: selectedCredId }
          : { type: "prompt" };
        break;
      case "external_secret":
        credential =
          extProviderId && extPath.trim()
            ? {
                type: "external_secret",
                provider_id: extProviderId,
                reference: {
                  mount: extMount.trim() || null,
                  path: extPath.trim(),
                },
              }
            : { type: "prompt" };
        break;
      case "key_file":
        credential = { type: "key_file", path: keyFilePath.trim() };
        break;
      case "ssh_agent":
        credential = {
          type: "ssh_agent",
          socket_override: agentSocket.trim() || null,
        };
        break;
      case "inherit_from_group":
        credential = { type: "inherit_from_group" };
        break;
      default:
        credential = { type: "prompt" };
    }

    let jumpChain: JumpChainSetting;
    if (jumpMode === "direct") {
      jumpChain = { mode: "direct" };
    } else if (jumpMode === "custom" && bastionHostId) {
      jumpChain = {
        mode: "custom",
        chain: { hops: [{ type: "host_ref", host_id: bastionHostId }] },
      };
    } else if (jumpMode === "proxy_command" && proxyCommand.trim()) {
      jumpChain = {
        mode: "custom",
        chain: { hops: [{ type: "proxy_command", command: proxyCommand.trim() }] },
      };
    } else {
      jumpChain = { mode: "inherit_from_group" };
    }

    const now = new Date().toISOString();
    const tags = tagsRaw
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean);

    onSave({
      id: initial?.id ?? crypto.randomUUID(),
      name: name.trim(),
      hostname: hostname.trim(),
      port: Number.parseInt(port, 10) || 22,
      username: username.trim() || null,
      group_id: groupId || null,
      tags,
      credential,
      jump_chain: jumpChain,
      forward_agent: initial?.forward_agent ?? false,
      keepalive_interval_secs: initial?.keepalive_interval_secs ?? 30,
      startup_command: initial?.startup_command ?? null,
      notes: initial?.notes ?? null,
      created_at: initial?.created_at ?? now,
      updated_at: now,
    });
  };

  return (
    <div className="modal-backdrop">
      <form className="modal-card" onSubmit={handleSubmit}>
        <h2>{initial ? "Edit Host" : "New Host"}</h2>

        <div className="form-row">
          <label>
            Label
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="prod-db-01"
            />
          </label>
          <label>
            Group
            <select value={groupId} onChange={(e) => setGroupId(e.target.value)}>
              <option value="">No group</option>
              {groups.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
          </label>
        </div>

        <div className="form-row">
          <label>
            Hostname / IP
            <input
              required
              {...noAuto}
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              placeholder="10.0.12.40"
            />
          </label>
          <label className="port-field">
            Port
            <input
              type="number"
              min={1}
              max={65535}
              value={port}
              onChange={(e) => setPort(e.target.value)}
            />
          </label>
        </div>

        <div className="form-row">
          <label>
            Username
            <input
              {...noAuto}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="ubuntu"
            />
          </label>
          <label>
            Tags (comma-separated)
            <input
              {...noAuto}
              value={tagsRaw}
              onChange={(e) => setTagsRaw(e.target.value)}
              placeholder="prod, postgres"
            />
          </label>
        </div>

        <div className="bastion-box">
          <div className="section-header">
            <span className="section-label">Credential Source</span>
            <button
              type="button"
              className="link-btn"
              onClick={() => setAddingCred((v) => !v)}
            >
              {addingCred ? "Close New Secret" : "+ Save Secret in Local Vault"}
            </button>
          </div>

          <select
            value={credMode}
            onChange={(e) => setCredMode(e.target.value as CredMode)}
          >
            <option value="local_vault">Local Encrypted Vault Secret</option>
            <option value="external_secret">
              External Vault (HashiCorp Vault / Bitwarden)
            </option>
            <option value="ssh_agent">SSH Agent (OS / Bitwarden)</option>
            <option value="key_file">Local Key File</option>
            <option value="inherit_from_group">Inherit from Group</option>
            <option value="prompt">Prompt on Connect</option>
          </select>

          {credMode === "local_vault" && (
            <select
              value={selectedCredId}
              onChange={(e) => setSelectedCredId(e.target.value)}
            >
              <option value="">Select stored credential...</option>
              {credentials.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.kind})
                </option>
              ))}
            </select>
          )}

          {credMode === "external_secret" && (
            <div className="inline-cred-form">
              <select
                value={extProviderId}
                onChange={(e) => setExtProviderId(e.target.value)}
              >
                <option value="">Select external vault provider...</option>
                {externalProviders.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.display_name}
                  </option>
                ))}
              </select>
              <div className="form-row">
                <input
                  {...noAuto}
                  value={extMount}
                  onChange={(e) => setExtMount(e.target.value)}
                  placeholder="KV Mount (optional, e.g. kv)"
                />
                <input
                  {...noAuto}
                  value={extPath}
                  onChange={(e) => setExtPath(e.target.value)}
                  placeholder="Secret path or Bitwarden item ID"
                />
              </div>
            </div>
          )}

          {credMode === "key_file" && (
            <div className="file-pick-row">
              <input
                {...noAuto}
                value={keyFilePath}
                onChange={(e) => setKeyFilePath(e.target.value)}
                placeholder="~/.ssh/id_ed25519"
              />
              {desktop && (
                <button
                  type="button"
                  className="btn-secondary btn-xs file-pick-btn"
                  title="Browse for key file"
                  onClick={async () => {
                    const picked = await pickKeyFile();
                    if (picked) setKeyFilePath(picked);
                  }}
                >
                  📂
                </button>
              )}
            </div>
          )}

          {credMode === "ssh_agent" && (
            <input
              {...noAuto}
              value={agentSocket}
              onChange={(e) => setAgentSocket(e.target.value)}
              placeholder="Optional custom agent socket (e.g. ~/.bitwarden-ssh-agent.sock)"
            />
          )}

          {addingCred && (
            <div className="inline-cred-form">
              <div className="form-row">
                <input
                  value={newCredName}
                  onChange={(e) => setNewCredName(e.target.value)}
                  placeholder="Secret name (e.g. prod-root-pw)"
                />
                <select
                  value={newCredKind}
                  onChange={(e) =>
                    setNewCredKind(e.target.value as "password" | "private_key")
                  }
                >
                  <option value="password">Password</option>
                  <option value="private_key">Private Key PEM</option>
                </select>
              </div>
              {newCredKind === "password" ? (
                <input
                  type="password"
                  value={newCredSecret}
                  onChange={(e) => setNewCredSecret(e.target.value)}
                  placeholder="Password value (encrypted at rest)"
                />
              ) : (
                <>
                  <textarea
                    rows={3}
                    value={newCredSecret}
                    onChange={(e) => setNewCredSecret(e.target.value)}
                    placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                  />
                  <input
                    type="password"
                    value={newCredPassphrase}
                    onChange={(e) => setNewCredPassphrase(e.target.value)}
                    placeholder="Key passphrase (optional)"
                  />
                </>
              )}
              <button
                type="button"
                className="btn-secondary"
                onClick={() => void handleQuickCreateCred()}
              >
                Encrypt &amp; Save Secret
              </button>
            </div>
          )}
        </div>

        <div className="bastion-box">
          <span className="section-label">Bastion / Jump Proxy</span>
          <div className="form-row">
            <select
              value={jumpMode}
              onChange={(e) => setJumpMode(e.target.value as JumpMode)}
            >
              <option value="inherit_from_group">Inherit from Group</option>
              <option value="direct">Direct Connection (No Bastion)</option>
              <option value="custom">Via Saved Bastion Host</option>
              <option value="proxy_command">Via ProxyCommand (SSM / Cloudflared)</option>
            </select>

            {jumpMode === "custom" && (
              <select
                value={bastionHostId}
                onChange={(e) => setBastionHostId(e.target.value)}
              >
                <option value="">Choose bastion host...</option>
                {availableBastions.map((h) => (
                  <option key={h.id} value={h.id}>
                    {h.name} ({h.hostname})
                  </option>
                ))}
              </select>
            )}
          </div>
          {jumpMode === "proxy_command" && (
            <input
              {...noAuto}
              value={proxyCommand}
              onChange={(e) => setProxyCommand(e.target.value)}
              placeholder="e.g. aws ssm start-session --target %h --document-name AWS-StartSSHSession"
            />
          )}
        </div>

        <div className="modal-actions">
          <button type="button" className="btn-secondary" onClick={onCancel}>
            Cancel
          </button>
          <button type="submit" className="btn-primary">
            Save Host
          </button>
        </div>
      </form>
    </div>
  );
}
