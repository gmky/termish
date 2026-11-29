import { useState, type FormEvent } from "react";
import type { HostGroup, SavedHost } from "../lib/ipc";

interface GroupEditorModalProps {
  initial?: HostGroup | null;
  groups: HostGroup[];
  hosts: SavedHost[];
  onSave: (group: HostGroup) => void;
  onCancel: () => void;
}

export function GroupEditorModal({
  initial,
  groups,
  hosts,
  onSave,
  onCancel,
}: GroupEditorModalProps) {
  const [name, setName] = useState(initial?.name ?? "");
  const [parentId, setParentId] = useState(initial?.parent_id ?? "");
  const [bastionHostId, setBastionHostId] = useState(
    initial?.default_jump_chain?.hops[0]?.type === "host_ref"
      ? initial.default_jump_chain.hops[0].host_id
      : ""
  );

  const parentCandidates = groups.filter((g) => g.id !== initial?.id);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) {
      return;
    }
    const now = new Date().toISOString();
    onSave({
      id: initial?.id ?? crypto.randomUUID(),
      name: name.trim(),
      parent_id: parentId || null,
      default_jump_chain: bastionHostId
        ? { hops: [{ type: "host_ref", host_id: bastionHostId }] }
        : null,
      default_credential: initial?.default_credential ?? null,
      created_at: initial?.created_at ?? now,
      updated_at: now,
    });
  };

  return (
    <div className="modal-backdrop">
      <form className="modal-card" onSubmit={handleSubmit}>
        <h2>{initial ? "Edit Host Group" : "New Host Group"}</h2>

        <label>
          Group Name
          <input
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Prod AWS VPC"
          />
        </label>

        <label>
          Parent Group (optional)
          <select value={parentId} onChange={(e) => setParentId(e.target.value)}>
            <option value="">Top-level group</option>
            {parentCandidates.map((g) => (
              <option key={g.id} value={g.id}>
                {g.name}
              </option>
            ))}
          </select>
        </label>

        <label>
          Default Bastion Host (inherited by all hosts in this group)
          <select
            value={bastionHostId}
            onChange={(e) => setBastionHostId(e.target.value)}
          >
            <option value="">None (direct or inherit from parent)</option>
            {hosts.map((h) => (
              <option key={h.id} value={h.id}>
                {h.name} ({h.hostname})
              </option>
            ))}
          </select>
        </label>

        <div className="modal-actions">
          <button type="button" className="btn-secondary" onClick={onCancel}>
            Cancel
          </button>
          <button type="submit" className="btn-primary">
            Save Group
          </button>
        </div>
      </form>
    </div>
  );
}
