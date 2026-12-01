import { useCallback, useEffect, useState } from "react";
import {
  formatBytes,
  formatPercent,
  joinPosixPath,
  parentPath,
} from "../lib/format";
import {
  listLocalDir,
  sftpDownload,
  sftpList,
  sftpMkdir,
  sftpRemove,
  sftpUpload,
  type SftpEntry,
} from "../lib/ipc";

interface SftpBrowserModalProps {
  sessionId: string;
  sessionTitle: string;
  onClose: () => void;
}

interface ActiveTransfer {
  direction: "upload" | "download";
  fileName: string;
  transferredBytes: number;
  totalBytes: number;
  percent: number;
  state: "active" | "done" | "error";
}

export function SftpBrowserModal({
  sessionId,
  sessionTitle,
  onClose,
}: SftpBrowserModalProps) {
  const [localPath, setLocalPath] = useState("");
  const [localEntries, setLocalEntries] = useState<SftpEntry[]>([]);
  const [remotePath, setRemotePath] = useState(".");
  const [remoteEntries, setRemoteEntries] = useState<SftpEntry[]>([]);
  const [status, setStatus] = useState<string>("Ready (reusing active SSH session)");
  const [newDirName, setNewDirName] = useState("");
  const [transfer, setTransfer] = useState<ActiveTransfer | null>(null);

  const isTransferring = transfer?.state === "active";

  const loadLocal = useCallback(async (path?: string) => {
    try {
      const res = await listLocalDir(path);
      setLocalPath(res.current_path);
      setLocalEntries(res.entries);
    } catch (err) {
      setStatus(`Local read error: ${String(err)}`);
    }
  }, []);

  const loadRemote = useCallback(
    async (path: string) => {
      try {
        const entries = await sftpList(sessionId, path);
        setRemotePath(path);
        setRemoteEntries(entries);
      } catch (err) {
        setStatus(`SFTP read error: ${String(err)}`);
      }
    },
    [sessionId]
  );

  useEffect(() => {
    void loadLocal();
    void loadRemote(".");
  }, [loadLocal, loadRemote]);

  const handleUpload = async (entry: SftpEntry) => {
    if (entry.is_dir || isTransferring) {
      return;
    }
    const targetRemote = joinPosixPath(remotePath, entry.name);
    setStatus(`Uploading ${entry.name} → ${targetRemote}...`);
    setTransfer({
      direction: "upload",
      fileName: entry.name,
      transferredBytes: 0,
      totalBytes: entry.size,
      percent: 0,
      state: "active",
    });
    try {
      const bytes = await sftpUpload(
        sessionId,
        entry.path,
        targetRemote,
        (progress) => {
          setTransfer({
            direction: "upload",
            fileName: entry.name,
            transferredBytes: progress.transferred_bytes,
            totalBytes: progress.total_bytes,
            percent: progress.percent,
            state: "active",
          });
        }
      );
      setTransfer({
        direction: "upload",
        fileName: entry.name,
        transferredBytes: bytes,
        totalBytes: bytes,
        percent: 100,
        state: "done",
      });
      setStatus(`Uploaded ${entry.name} (${formatBytes(bytes)})`);
      await loadRemote(remotePath);
    } catch (err) {
      setTransfer((prev) => (prev ? { ...prev, state: "error" } : null));
      setStatus(`Upload failed: ${String(err)}`);
    }
  };

  const handleDownload = async (entry: SftpEntry) => {
    if (entry.is_dir || isTransferring) {
      return;
    }
    const targetLocal = joinPosixPath(localPath, entry.name);
    setStatus(`Downloading ${entry.name} → ${targetLocal}...`);
    setTransfer({
      direction: "download",
      fileName: entry.name,
      transferredBytes: 0,
      totalBytes: entry.size,
      percent: 0,
      state: "active",
    });
    try {
      const bytes = await sftpDownload(
        sessionId,
        entry.path,
        targetLocal,
        (progress) => {
          setTransfer({
            direction: "download",
            fileName: entry.name,
            transferredBytes: progress.transferred_bytes,
            totalBytes: progress.total_bytes,
            percent: progress.percent,
            state: "active",
          });
        }
      );
      setTransfer({
        direction: "download",
        fileName: entry.name,
        transferredBytes: bytes,
        totalBytes: bytes,
        percent: 100,
        state: "done",
      });
      setStatus(`Downloaded ${entry.name} (${formatBytes(bytes)})`);
      await loadLocal(localPath);
    } catch (err) {
      setTransfer((prev) => (prev ? { ...prev, state: "error" } : null));
      setStatus(`Download failed: ${String(err)}`);
    }
  };

  const handleCreateRemoteDir = async () => {
    if (!newDirName.trim()) {
      return;
    }
    try {
      await sftpMkdir(sessionId, joinPosixPath(remotePath, newDirName.trim()));
      setNewDirName("");
      await loadRemote(remotePath);
    } catch (err) {
      setStatus(`Mkdir failed: ${String(err)}`);
    }
  };

  return (
    <div className="modal-backdrop">
      <div className="modal-card modal-xl">
        <div className="section-header">
          <h2>SFTP Browser — {sessionTitle}</h2>
          <button type="button" className="btn-secondary btn-xs" onClick={onClose}>
            Close
          </button>
        </div>

        <div className="status-banner">{status}</div>

        {transfer && (
          <div className={`sftp-progress-card ${transfer.state}`}>
            <div className="sftp-progress-header">
              <span className="sftp-progress-label">
                {transfer.state === "done"
                  ? "✓"
                  : transfer.state === "error"
                    ? "✕"
                    : transfer.direction === "upload"
                      ? "↑"
                      : "↓"}{" "}
                {transfer.direction === "upload" ? "Upload" : "Download"}:{" "}
                {transfer.fileName}
              </span>
              <span className="sftp-progress-meta">
                <span>
                  {formatBytes(transfer.transferredBytes)}
                  {transfer.totalBytes > 0
                    ? ` / ${formatBytes(transfer.totalBytes)}`
                    : ""}
                </span>
                <span className="sftp-progress-pct">
                  {formatPercent(transfer.percent)}
                </span>
              </span>
            </div>
            <div
              className="sftp-progress-track"
              role="progressbar"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={Math.round(transfer.percent)}
            >
              <div
                className="sftp-progress-fill"
                style={{ width: `${Math.min(100, Math.max(0, transfer.percent))}%` }}
              />
            </div>
          </div>
        )}

        <div className="sftp-grid">
          <div className="sftp-pane">
            <div className="section-header">
              <span className="section-label">Local: {localPath}</span>
              <button
                type="button"
                className="btn-secondary btn-xs"
                onClick={() => void loadLocal(parentPath(localPath))}
              >
                ↑ Up
              </button>
            </div>
            <ul className="file-list">
              {localEntries.map((entry) => (
                <li key={entry.path} className="file-row">
                  <button
                    type="button"
                    className="file-name-btn"
                    onClick={() => {
                      if (entry.is_dir) {
                        void loadLocal(entry.path);
                      }
                    }}
                  >
                    {entry.is_dir ? "📁" : "📄"} {entry.name}
                  </button>
                  <span className="host-meta">
                    {entry.is_dir ? "dir" : formatBytes(entry.size)}
                  </span>
                  {!entry.is_dir && (
                    <button
                      type="button"
                      className="btn-primary btn-xs"
                      disabled={isTransferring}
                      onClick={() => void handleUpload(entry)}
                    >
                      Upload →
                    </button>
                  )}
                </li>
              ))}
            </ul>
          </div>

          <div className="sftp-pane">
            <div className="section-header">
              <span className="section-label">Remote: {remotePath}</span>
              <div className="header-links">
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  onClick={() => void loadRemote(parentPath(remotePath))}
                >
                  ↑ Up
                </button>
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  onClick={() => void loadRemote(remotePath)}
                >
                  Refresh
                </button>
              </div>
            </div>
            <div className="form-row">
              <input
                value={newDirName}
                onChange={(e) => setNewDirName(e.target.value)}
                placeholder="New remote folder..."
              />
              <button
                type="button"
                className="btn-secondary btn-xs"
                onClick={() => void handleCreateRemoteDir()}
              >
                + Dir
              </button>
            </div>
            <ul className="file-list">
              {remoteEntries.map((entry) => (
                <li key={entry.path} className="file-row">
                  <button
                    type="button"
                    className="file-name-btn"
                    onClick={() => {
                      if (entry.is_dir) {
                        void loadRemote(entry.path);
                      }
                    }}
                  >
                    {entry.is_dir ? "📁" : "📄"} {entry.name}
                  </button>
                  <span className="host-meta">
                    {entry.is_dir ? "dir" : formatBytes(entry.size)}
                  </span>
                  {!entry.is_dir && (
                    <div className="header-links">
                      <button
                        type="button"
                        className="btn-primary btn-xs"
                        disabled={isTransferring}
                        onClick={() => void handleDownload(entry)}
                      >
                        ← Download
                      </button>
                      <button
                        type="button"
                        className="btn-danger btn-xs"
                        disabled={isTransferring}
                        onClick={() =>
                          void sftpRemove(sessionId, entry.path).then(() =>
                            loadRemote(remotePath)
                          )
                        }
                      >
                        ×
                      </button>
                    </div>
                  )}
                </li>
              ))}
            </ul>
          </div>
        </div>
      </div>
    </div>
  );
}
