import { useMemo, useState, type KeyboardEvent } from "react";
import type { SavedHost, Snippet } from "../lib/ipc";

export interface PaletteItem {
  id: string;
  category: "Host" | "Snippet" | "Action";
  title: string;
  subtitle: string;
  onSelect: () => void;
}

interface CommandPaletteModalProps {
  hosts: SavedHost[];
  snippets: Snippet[];
  actions: PaletteItem[];
  onConnectHost: (host: SavedHost) => void;
  onRunSnippet: (snippet: Snippet) => void;
  onClose: () => void;
}

export function CommandPaletteModal({
  hosts,
  snippets,
  actions,
  onConnectHost,
  onRunSnippet,
  onClose,
}: CommandPaletteModalProps) {
  const [query, setQuery] = useState("");
  const [selectedIndex, setSelectedIndex] = useState(0);

  const items = useMemo<PaletteItem[]>(() => {
    const hostItems: PaletteItem[] = hosts.map((h) => ({
      id: `host-${h.id}`,
      category: "Host",
      title: h.name,
      subtitle: `${h.username ? `${h.username}@` : ""}${h.hostname}:${h.port}`,
      onSelect: () => onConnectHost(h),
    }));
    const snippetItems: PaletteItem[] = snippets.map((s) => ({
      id: `snippet-${s.id}`,
      category: "Snippet",
      title: s.name,
      subtitle: s.command,
      onSelect: () => onRunSnippet(s),
    }));
    const all = [...hostItems, ...snippetItems, ...actions];
    const q = query.trim().toLowerCase();
    if (!q) {
      return all.slice(0, 12);
    }
    return all
      .filter((item) =>
        `${item.category} ${item.title} ${item.subtitle}`
          .toLowerCase()
          .includes(q)
      )
      .slice(0, 12);
  }, [hosts, snippets, actions, query, onConnectHost, onRunSnippet]);

  const safeIdx = Math.min(selectedIndex, Math.max(0, items.length - 1));

  const handleKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Escape") {
      onClose();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      setSelectedIndex((idx) => (items.length ? (idx + 1) % items.length : 0));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setSelectedIndex((idx) =>
        items.length ? (idx - 1 + items.length) % items.length : 0
      );
    } else if (e.key === "Enter" && items[safeIdx]) {
      e.preventDefault();
      items[safeIdx].onSelect();
      onClose();
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-card palette-card"
        onClick={(e) => e.stopPropagation()}
      >
        <input
          autoFocus
          className="palette-input"
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setSelectedIndex(0);
          }}
          onKeyDown={handleKeyDown}
          placeholder="Type a host, snippet, or command... (↑↓ Enter, Esc)"
        />

        <ul className="palette-list">
          {items.length === 0 ? (
            <li className="palette-empty">No matching hosts or commands</li>
          ) : (
            items.map((item, idx) => (
              <li key={item.id}>
                <button
                  type="button"
                  className={`palette-row ${idx === safeIdx ? "active" : ""}`}
                  onMouseEnter={() => setSelectedIndex(idx)}
                  onClick={() => {
                    item.onSelect();
                    onClose();
                  }}
                >
                  <span className="badge">{item.category}</span>
                  <span className="palette-text">
                    <span className="host-title">{item.title}</span>
                    <span className="host-meta">{item.subtitle}</span>
                  </span>
                </button>
              </li>
            ))
          )}
        </ul>
      </div>
    </div>
  );
}
