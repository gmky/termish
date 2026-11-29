import { useCallback, useEffect, useState, type FormEvent } from "react";
import { formatTunnelSpec } from "../lib/format";
import {
  listActiveTunnels,
  startTunnel,
  stopTunnel,
  type ActiveTunnelInfo,
  type TunnelKind,
} from "../lib/ipc";

interface TunnelManagerModalProps {
  sessionId: string;
  sessionTitle: string;
  onClose: () => void;
}

export function TunnelManagerModal({
  sessionId,
  sessionTitle,
  onClose,
}: TunnelManagerModalProps) {
  const [tunnels, setTunnels] = useState<ActiveTunnelInfo[]>([]);
  const [kind, setKind] = useState<"local" | "remote" | "dynamic_socks5">("local");
  const [bindAddress, setBindAddress] = useState("127.0.0.1");
  const [bindPort, setBindPort] = useState("5432");
  const [targetHost, setTargetHost] = useState("127.0.0.1");
  const [targetPort, setTargetPort] = useState("5432");
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    const active = await listActiveTunnels();
    setTunnels(active);
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const handleStart = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    const bPort = Number.parseInt(bindPort, 10) || 0;
    const tPort = Number.parseInt(targetPort, 10) || 80;

    let spec: TunnelKind;
    if (kind === "dynamic_socks5") {
      spec = {
        kind: "dynamic_socks5",
        bind_address: bindAddress.trim() || "127.0.0.1",
        bind_port: bPort,
      };
    } else if (kind === "local") {
      spec = {
        kind: "local",
        bind_address: bindAddress.trim() || "127.0.0.1",
        bind_port: bPort,
        target_host: targetHost.trim() || "127.0.0.1",
        target_port: tPort,
      };
    } else {
      spec = {
        kind: "remote",
        bind_address: bindAddress.trim() || "127.0.0.1",
        bind_port: bPort,
        target_host: targetHost.trim() || "127.0.0.1",
        target_port: tPort,
      };
    }

    try {
      await startTunnel(sessionId, spec);
      await refresh();
    } catch (err) {
      setError(String(err));
    }
  };

  return (
    <div className="modal-backdrop">
      <div className="modal-card modal-wide">
        <div className="section-header">
          <h2>Port Forwarding — {sessionTitle}</h2>
          <button type="button" className="btn-secondary btn-xs" onClick={onClose}>
            Close
          </button>
        </div>

        {error && <div className="warning-banner">{error}</div>}

        <form className="bastion-box" onSubmit={(e) => void handleStart(e)}>
          <span className="section-label">Start New Tunnel</span>
          <div className="form-row">
            <label>
              Type
              <select
                value={kind}
                onChange={(e) =>
                  setKind(
                    e.target.value as "local" | "remote" | "dynamic_socks5"
                  )
                }
              >
                <option value="local">Local Forwarding (-L)</option>
                <option value="remote">Remote Forwarding (-R)</option>
                <option value="dynamic_socks5">Dynamic SOCKS5 (-D)</option>
              </select>
            </label>
            <label>
              Bind Address
              <input
                value={bindAddress}
                onChange={(e) => setBindAddress(e.target.value)}
              />
            </label>
            <label className="port-field">
              Bind Port
              <input
                type="number"
                min={0}
                max={65535}
                value={bindPort}
                onChange={(e) => setBindPort(e.target.value)}
              />
            </label>
          </div>

          {kind !== "dynamic_socks5" && (
            <div className="form-row">
              <label>
                Target Host
                <input
                  value={targetHost}
                  onChange={(e) => setTargetHost(e.target.value)}
                />
              </label>
              <label className="port-field">
                Target Port
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={targetPort}
                  onChange={(e) => setTargetPort(e.target.value)}
                />
              </label>
            </div>
          )}

          <div className="modal-actions">
            <button type="submit" className="btn-primary">
              Start Tunnel
            </button>
          </div>
        </form>

        <div className="bastion-box">
          <span className="section-label">Active Tunnels ({tunnels.length})</span>
          {tunnels.length === 0 ? (
            <p className="modal-copy">No active port forwards running.</p>
          ) : (
            <ul className="host-list">
              {tunnels.map((t) => (
                <li key={t.id} className="provider-row">
                  <div>
                    <div className="host-title">{formatTunnelSpec(t.spec)}</div>
                    <div className="host-meta">Listening on {t.bound_addr}</div>
                  </div>
                  <button
                    type="button"
                    className="btn-danger btn-xs"
                    onClick={() => void stopTunnel(t.id).then(() => refresh())}
                  >
                    Stop
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}
