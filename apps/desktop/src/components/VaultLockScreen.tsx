import { useState, type FormEvent } from "react";
import type { LocalVaultStatus } from "../lib/ipc";

interface VaultLockScreenProps {
  status: Extract<LocalVaultStatus, { state: "uninitialized" | "locked" }>;
  error: string | null;
  busy: boolean;
  onInitialize: (password: string, saveToKeychain: boolean) => void;
  onUnlock: (password: string, saveToKeychain: boolean) => void;
  onUnlockKeychain: () => void;
}

export function VaultLockScreen({
  status,
  error,
  busy,
  onInitialize,
  onUnlock,
  onUnlockKeychain,
}: VaultLockScreenProps) {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [saveToKeychain, setSaveToKeychain] = useState(true);
  const [localError, setLocalError] = useState<string | null>(null);

  const isInit = status.state === "uninitialized";

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    if (!password) {
      setLocalError("Master password is required.");
      return;
    }
    if (isInit) {
      if (password.length < 8) {
        setLocalError("Use at least 8 characters for your master password.");
        return;
      }
      if (password !== confirm) {
        setLocalError("Passwords do not match.");
        return;
      }
      onInitialize(password, saveToKeychain);
    } else {
      onUnlock(password, saveToKeychain);
    }
  };

  return (
    <div className="vault-gate">
      <form className="vault-card" onSubmit={handleSubmit}>
        <div className="vault-logo">T</div>
        <div className="vault-card-title">
          {isInit ? "Create Encrypted Vault" : "Welcome back"}
        </div>
        <p className="vault-card-sub">
          {isInit
            ? "Your hosts, bastion chains, and credentials are encrypted locally with Argon2id + XChaCha20-Poly1305. Zero knowledge, zero cloud."
            : "Enter your master password to decrypt your local vault."}
        </p>

        {(localError || error) && (
          <div className="warning-banner">{localError ?? error}</div>
        )}

        <div className="vault-fields">
          <label>
            <span>Master Password</span>
            <input
              type="password"
              autoFocus
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={isInit ? "Choose a strong passphrase" : "Enter master password"}
            />
          </label>

          {isInit && (
            <label>
              <span>Confirm Master Password</span>
              <input
                type="password"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                placeholder="Re-enter master password"
              />
            </label>
          )}

          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={saveToKeychain}
              onChange={(e) => setSaveToKeychain(e.target.checked)}
            />
            <span>Remember in OS Keychain</span>
          </label>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 8, width: "100%" }}>
          {!isInit && status.has_keychain_unlock && (
            <button
              type="button"
              className="btn-secondary"
              style={{ width: "100%", justifyContent: "center" }}
              disabled={busy}
              onClick={onUnlockKeychain}
            >
              🔑 Unlock with OS Keychain
            </button>
          )}
          <button
            type="submit"
            className="btn-primary"
            style={{ width: "100%", justifyContent: "center", padding: "11px 14px" }}
            disabled={busy}
          >
            {busy ? "Decrypting…" : isInit ? "🔐 Initialize Vault" : "🔓 Unlock Vault"}
          </button>
        </div>

        <p style={{ fontSize: 11, color: "var(--text-muted)", textAlign: "center" }}>
          Termish · Local E2EE Vault · Argon2id + XChaCha20
        </p>
      </form>
    </div>
  );
}
