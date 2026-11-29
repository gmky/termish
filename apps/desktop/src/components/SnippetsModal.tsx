import { useState, type FormEvent } from "react";
import type { Snippet } from "../lib/ipc";
import { extractSnippetVariables, renderSnippetTemplate } from "../lib/snippets";

interface SnippetsModalProps {
  snippets: Snippet[];
  hasActiveTab: boolean;
  onSaveSnippet: (snippet: Snippet) => Promise<void>;
  onDeleteSnippet: (id: string) => Promise<void>;
  onExecuteCommand: (command: string, broadcastAllPanes: boolean) => void;
  onClose: () => void;
}

export function SnippetsModal({
  snippets,
  hasActiveTab,
  onSaveSnippet,
  onDeleteSnippet,
  onExecuteCommand,
  onClose,
}: SnippetsModalProps) {
  const [name, setName] = useState("");
  const [command, setCommand] = useState("");
  const [tagsRaw, setTagsRaw] = useState("");
  const [selectedSnippet, setSelectedSnippet] = useState<Snippet | null>(null);
  const [varValues, setVarValues] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !command.trim()) {
      return;
    }
    const now = new Date().toISOString();
    await onSaveSnippet({
      id: crypto.randomUUID(),
      name: name.trim(),
      command: command.trim(),
      tags: tagsRaw
        .split(",")
        .map((t) => t.trim())
        .filter(Boolean),
      description: null,
      created_at: now,
      updated_at: now,
    });
    setName("");
    setCommand("");
    setTagsRaw("");
  };

  const handleRun = (snippet: Snippet, broadcast: boolean) => {
    setError(null);
    const vars = extractSnippetVariables(snippet.command);
    if (vars.length > 0 && selectedSnippet?.id !== snippet.id) {
      setSelectedSnippet(snippet);
      setVarValues({});
      return;
    }

    const rendered = renderSnippetTemplate(snippet.command, varValues);
    if (!rendered.ok) {
      setError(`Missing values for: ${rendered.missing.join(", ")}`);
      return;
    }

    onExecuteCommand(`${rendered.command}\n`, broadcast);
    setSelectedSnippet(null);
    onClose();
  };

  const selectedVars = selectedSnippet
    ? extractSnippetVariables(selectedSnippet.command)
    : [];

  return (
    <div className="modal-backdrop">
      <div className="modal-card modal-wide">
        <div className="section-header">
          <h2>Parameterized Snippets</h2>
          <button type="button" className="btn-secondary btn-xs" onClick={onClose}>
            Close
          </button>
        </div>

        {error && <div className="warning-banner">{error}</div>}

        {selectedSnippet && (
          <div className="bastion-box">
            <span className="section-label">
              Fill Parameters for "{selectedSnippet.name}"
            </span>
            <code className="host-meta">{selectedSnippet.command}</code>
            <div className="form-row">
              {selectedVars.map((v) => (
                <label key={v}>
                  {v}
                  <input
                    value={varValues[v] ?? ""}
                    onChange={(e) =>
                      setVarValues((prev) => ({ ...prev, [v]: e.target.value }))
                    }
                    placeholder={`Enter ${v}`}
                  />
                </label>
              ))}
            </div>
            <div className="modal-actions">
              <button
                type="button"
                className="btn-secondary btn-xs"
                onClick={() => setSelectedSnippet(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-primary btn-xs"
                disabled={!hasActiveTab}
                onClick={() => handleRun(selectedSnippet, false)}
              >
                Run in Active Pane
              </button>
              <button
                type="button"
                className="btn-secondary btn-xs"
                disabled={!hasActiveTab}
                onClick={() => handleRun(selectedSnippet, true)}
              >
                Broadcast to All Panes
              </button>
            </div>
          </div>
        )}

        <div className="bastion-box">
          <span className="section-label">Saved Snippets ({snippets.length})</span>
          {snippets.length === 0 ? (
            <p className="modal-copy">
              Save reusable commands with <code>{"{{variable}}"}</code>{" "}
              placeholders (e.g.{" "}
              <code>{"docker logs -f {{container}}"}</code>).
            </p>
          ) : (
            <ul className="host-list">
              {snippets.map((s) => (
                <li key={s.id} className="provider-row">
                  <div>
                    <div className="host-title">{s.name}</div>
                    <code className="host-meta">{s.command}</code>
                  </div>
                  <div className="header-links">
                    <button
                      type="button"
                      className="btn-primary btn-xs"
                      disabled={!hasActiveTab}
                      onClick={() => handleRun(s, false)}
                    >
                      Run
                    </button>
                    <button
                      type="button"
                      className="btn-secondary btn-xs"
                      disabled={!hasActiveTab}
                      onClick={() => handleRun(s, true)}
                    >
                      Broadcast
                    </button>
                    <button
                      type="button"
                      className="btn-danger btn-xs"
                      onClick={() => void onDeleteSnippet(s.id)}
                    >
                      ×
                    </button>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>

        <form className="bastion-box" onSubmit={(e) => void handleSave(e)}>
          <span className="section-label">New Encrypted Snippet</span>
          <div className="form-row">
            <label>
              Name
              <input
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Tail Docker Logs"
              />
            </label>
            <label>
              Tags (comma-separated)
              <input
                value={tagsRaw}
                onChange={(e) => setTagsRaw(e.target.value)}
                placeholder="docker, ops"
              />
            </label>
          </div>
          <label>
            Command Template (supports {"{{var}}"} placeholders)
            <input
              required
              value={command}
              onChange={(e) => setCommand(e.target.value)}
              placeholder="docker logs --tail {{lines}} -f {{container}}"
            />
          </label>
          <div className="modal-actions">
            <button type="submit" className="btn-primary">
              Save Snippet
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
