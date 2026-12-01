import { useState, type FormEvent } from "react";
import type { ConnectSshInput, SshAuthInput } from "../lib/ipc";
import { isDesktopRuntime, pickKeyFile } from "../lib/ipc";

/** Props applied to every technical text input (hostname, username, paths)
 *  to prevent macOS WebView autocapitalize / autocorrect. */
const noAuto = {
  autoCapitalize: "none",
  autoCorrect: "off",
  autoComplete: "off",
  spellCheck: false,
} as const;

export interface QuickConnectPrefill {
  hostname?: string;
  port?: number;
  username?: string;
  label?: string;
}

interface QuickConnectModalProps {
  prefill?: QuickConnectPrefill;
  onCancel: () => void;
  onConnect: (label: string, request: Omit<ConnectSshInput, "cols" | "rows">) => void;
}

type AuthChoice = "password" | "key_file" | "ssh_agent";

function buildAuth(
  choice: AuthChoice,
  password: string,
  keyPath: string,
  passphrase: string,
  agentSocket: string
): SshAuthInput {
  switch (choice) {
    case "password":
      return { kind: "password", password };
    case "key_file":
      return {
        kind: "key_file",
        path: keyPath,
        passphrase: passphrase || undefined,
      };
    case "ssh_agent":
      return {
        kind: "ssh_agent",
        socket_override: agentSocket || undefined,
      };
  }
}

export function QuickConnectModal({
  prefill,
  onCancel,
  onConnect,
}: QuickConnectModalProps) {
  const desktop = isDesktopRuntime();
  const [hostname, setHostname] = useState(prefill?.hostname ?? "");
  const [port, setPort] = useState(String(prefill?.port ?? 22));
  const [username, setUsername] = useState(prefill?.username ?? "root");
  const [authChoice, setAuthChoice] = useState<AuthChoice>("ssh_agent");
  const [password, setPassword] = useState("");
  const [keyPath, setKeyPath] = useState("~/.ssh/id_ed25519");
  const [passphrase, setPassphrase] = useState("");
  const [agentSocket, setAgentSocket] = useState("");

  const [useBastion, setUseBastion] = useState(false);
  const [bastionHost, setBastionHost] = useState("");
  const [bastionPort, setBastionPort] = useState("22");
  const [bastionUser, setBastionUser] = useState("ops");
  const [bastionAuthChoice, setBastionAuthChoice] =
    useState<AuthChoice>("ssh_agent");
  const [bastionPassword, setBastionPassword] = useState("");
  const [bastionKeyPath, setBastionKeyPath] = useState("~/.ssh/id_ed25519");
  const [bastionPassphrase, setBastionPassphrase] = useState("");
  const [bastionAgentSocket, setBastionAgentSocket] = useState("");

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!hostname.trim() || !username.trim()) {
      return;
    }

    const parsedPort = Number.parseInt(port, 10) || 22;
    const jumpHops =
      useBastion && bastionHost.trim()
        ? [
            {
              hostname: bastionHost.trim(),
              port: Number.parseInt(bastionPort, 10) || 22,
              username: bastionUser.trim() || username.trim(),
              auth: buildAuth(
                bastionAuthChoice,
                bastionPassword,
                bastionKeyPath,
                bastionPassphrase,
                bastionAgentSocket
              ),
              keepalive_interval_secs: 30,
            },
          ]
        : [];

    const label = prefill?.label ?? `${username.trim()}@${hostname.trim()}`;
    onConnect(label, {
      target: {
        hostname: hostname.trim(),
        port: parsedPort,
        username: username.trim(),
        auth: buildAuth(authChoice, password, keyPath, passphrase, agentSocket),
        keepalive_interval_secs: 30,
      },
      jump_hops: jumpHops,
    });
  };

  return (
    <div className="modal-backdrop">
      <form className="modal-card" onSubmit={handleSubmit}>
        <h2>Quick Connect SSH</h2>

        <div className="form-row">
          <label>
            Hostname
            <input
              required
              {...noAuto}
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              placeholder="10.0.12.40 or server.example.com"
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
              required
              {...noAuto}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
          </label>
          <label>
            Authentication
            <select
              value={authChoice}
              onChange={(e) => setAuthChoice(e.target.value as AuthChoice)}
            >
              <option value="ssh_agent">SSH Agent (OS / Bitwarden)</option>
              <option value="password">Password</option>
              <option value="key_file">Private Key File</option>
            </select>
          </label>
        </div>

        {authChoice === "password" && (
          <label>
            Password
            <input
              type="password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </label>
        )}

        {authChoice === "key_file" && (
          <div className="form-row">
            <label>
              Key File Path
              <div className="file-pick-row">
                <input
                  required
                  {...noAuto}
                  value={keyPath}
                  onChange={(e) => setKeyPath(e.target.value)}
                  placeholder="~/.ssh/id_ed25519"
                />
                {desktop && (
                  <button
                    type="button"
                    className="btn-secondary btn-xs file-pick-btn"
                    title="Browse for key file"
                    onClick={async () => {
                      const picked = await pickKeyFile();
                      if (picked) setKeyPath(picked);
                    }}
                  >
                    📂
                  </button>
                )}
              </div>
            </label>
            <label>
              Passphrase (optional)
              <input
                type="password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
              />
            </label>
          </div>
        )}

        {authChoice === "ssh_agent" && (
          <label>
            Agent Socket Override (optional, e.g. Bitwarden SSH Agent)
            <input
              {...noAuto}
              value={agentSocket}
              onChange={(e) => setAgentSocket(e.target.value)}
              placeholder="Leave blank for default $SSH_AUTH_SOCK"
            />
          </label>
        )}

        <label className="checkbox-row">
          <input
            type="checkbox"
            checked={useBastion}
            onChange={(e) => setUseBastion(e.target.checked)}
          />
          <span>Connect via Bastion / Jump Proxy (ProxyJump)</span>
        </label>

        {useBastion && (
          <div className="bastion-box">
            <div className="form-row">
              <label>
                Bastion Host
                <input
                  required
                  {...noAuto}
                  value={bastionHost}
                  onChange={(e) => setBastionHost(e.target.value)}
                  placeholder="bastion.example.com"
                />
              </label>
              <label className="port-field">
                Port
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={bastionPort}
                  onChange={(e) => setBastionPort(e.target.value)}
                />
              </label>
            </div>
            <div className="form-row">
              <label>
                Bastion User
                <input
                  required
                  {...noAuto}
                  value={bastionUser}
                  onChange={(e) => setBastionUser(e.target.value)}
                />
              </label>
              <label>
                Bastion Auth
                <select
                  value={bastionAuthChoice}
                  onChange={(e) =>
                    setBastionAuthChoice(e.target.value as AuthChoice)
                  }
                >
                  <option value="ssh_agent">SSH Agent</option>
                  <option value="password">Password</option>
                  <option value="key_file">Private Key File</option>
                </select>
              </label>
            </div>
            {bastionAuthChoice === "password" && (
              <label>
                Bastion Password
                <input
                  type="password"
                  required
                  value={bastionPassword}
                  onChange={(e) => setBastionPassword(e.target.value)}
                />
              </label>
            )}
            {bastionAuthChoice === "key_file" && (
              <div className="form-row">
                <label>
                  Bastion Key Path
                  <div className="file-pick-row">
                    <input
                      required
                      {...noAuto}
                      value={bastionKeyPath}
                      onChange={(e) => setBastionKeyPath(e.target.value)}
                      placeholder="~/.ssh/id_ed25519"
                    />
                    {desktop && (
                      <button
                        type="button"
                        className="btn-secondary btn-xs file-pick-btn"
                        title="Browse for key file"
                        onClick={async () => {
                          const picked = await pickKeyFile();
                          if (picked) setBastionKeyPath(picked);
                        }}
                      >
                        📂
                      </button>
                    )}
                  </div>
                </label>
                <label>
                  Passphrase
                  <input
                    type="password"
                    value={bastionPassphrase}
                    onChange={(e) => setBastionPassphrase(e.target.value)}
                  />
                </label>
              </div>
            )}
            {bastionAuthChoice === "ssh_agent" && (
              <label>
                Bastion Agent Socket (optional)
                <input
                  {...noAuto}
                  value={bastionAgentSocket}
                  onChange={(e) => setBastionAgentSocket(e.target.value)}
                />
              </label>
            )}
          </div>
        )}

        <div className="modal-actions">
          <button type="button" className="btn-secondary" onClick={onCancel}>
            Cancel
          </button>
          <button type="submit" className="btn-primary">
            Connect
          </button>
        </div>
      </form>
    </div>
  );
}
