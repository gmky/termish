import { useState, type FormEvent } from "react";
import { syncFolderNow, type FolderSyncResult } from "../lib/ipc";

interface SyncModalProps {
  onSynced: () => Promise<void>;
  onClose: () => void;
}

export function SyncModal({ onSynced, onClose }: SyncModalProps) {
  const [folderPath, setFolderPath] = useState(
    localStorage.getItem("termish.syncFolder") ?? ""
  );
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<FolderSyncResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleSync = async (e: FormEvent) => {
    e.preventDefault();
    if (!folderPath.trim()) {
      return;
    }
    setBusy(true);
    setError(null);
    localStorage.setItem("termish.syncFolder", folderPath.trim());
    try {
      const res = await syncFolderNow(folderPath.trim());
      setResult(res);
      await onSynced();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop">
      <form className="modal-card" onSubmit={(e) => void handleSync(e)}>
        <div className="section-header">
          <h2>Zero-Knowledge Folder Sync</h2>
          <button type="button" className="btn-secondary btn-xs" onClick={onClose}>
            Close
          </button>
        </div>

        <p className="modal-copy">
          Syncs only AEAD-encrypted envelopes (<code>XChaCha20-Poly1305</code>)
          to any local or cloud-synced directory (iCloud Drive, Dropbox,
          OneDrive, or Syncthing). Zero plaintext leaves your device.
        </p>

        {error && <div className="warning-banner">{error}</div>}
        {result && (
          <div className="status-banner">
            Synced cleanly: pushed {result.pushed}, pulled {result.pulled},
            unchanged/skipped {result.skipped}.
          </div>
        )}

        <label>
          Sync Folder Path
          <input
            required
            value={folderPath}
            onChange={(e) => setFolderPath(e.target.value)}
            placeholder="/Users/you/Library/Mobile Documents/com~apple~CloudDocs/TermishSync"
          />
        </label>

        <div className="modal-actions">
          <button type="submit" className="btn-primary" disabled={busy}>
            {busy ? "Syncing..." : "Sync Encrypted Vault Now"}
          </button>
        </div>
      </form>
    </div>
  );
}
