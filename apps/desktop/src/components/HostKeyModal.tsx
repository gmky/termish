import type { HostKeyDecision, HostKeyPrompt } from "../lib/ipc";

interface HostKeyModalProps {
  prompt: HostKeyPrompt;
  onDecision: (decision: HostKeyDecision) => void;
}

export function HostKeyModal({ prompt, onDecision }: HostKeyModalProps) {
  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <h2>
          {prompt.is_key_changed
            ? "WARNING: Remote Host Key Changed!"
            : "Verify Unknown SSH Host Key"}
        </h2>

        {prompt.is_key_changed ? (
          <p className="warning-banner">
            The presented key for{" "}
            <strong>
              {prompt.hostname}:{prompt.port}
            </strong>{" "}
            does not match your saved <code>known_hosts</code> entry. This may
            indicate a man-in-the-middle attack or a rebuilt server.
          </p>
        ) : (
          <p className="modal-copy">
            First time connecting to{" "}
            <strong>
              {prompt.hostname}:{prompt.port}
            </strong>
            . Confirm the fingerprint before trusting this host.
          </p>
        )}

        <div className="fingerprint-box">
          <div>
            <span className="fp-label">Key Type:</span>{" "}
            <code>{prompt.key_type}</code>
          </div>
          <div>
            <span className="fp-label">Presented SHA-256:</span>{" "}
            <code>{prompt.fingerprint_sha256}</code>
          </div>
          {prompt.expected_fingerprint_sha256 && (
            <div>
              <span className="fp-label">Expected SHA-256:</span>{" "}
              <code>{prompt.expected_fingerprint_sha256}</code>
            </div>
          )}
        </div>

        <div className="modal-actions">
          <button
            type="button"
            className="btn-danger"
            onClick={() => onDecision("reject")}
          >
            Reject
          </button>
          <button
            type="button"
            className="btn-secondary"
            onClick={() => onDecision("trust_once")}
          >
            Trust Once
          </button>
          <button
            type="button"
            className="btn-primary"
            onClick={() => onDecision("trust_and_save")}
          >
            Trust &amp; Save
          </button>
        </div>
      </div>
    </div>
  );
}
