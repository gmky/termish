import type { HostSummary } from "./filter";
import type {
  CredentialSummary,
  HostGroup,
  JumpChain,
  SavedHost,
} from "./ipc";

/** Resolves a group's full breadcrumb path (e.g. "Prod AWS / Databases") with cycle safety. */
export function resolveGroupBreadcrumb(
  groupId: string | null | undefined,
  groupsById: Map<string, HostGroup>
): string | undefined {
  if (!groupId) {
    return undefined;
  }
  const parts: string[] = [];
  const visited = new Set<string>();
  let cursor: string | null | undefined = groupId;

  while (cursor && !visited.has(cursor)) {
    visited.add(cursor);
    const group = groupsById.get(cursor);
    if (!group) {
      break;
    }
    parts.unshift(group.name);
    cursor = group.parent_id;
  }

  return parts.length > 0 ? parts.join(" / ") : undefined;
}

/** Resolves the effective jump-chain label for a host, noting when inherited from an ancestor group. */
export function resolveJumpDisplayLabel(
  host: SavedHost,
  hostsById: Map<string, SavedHost>,
  groupsById: Map<string, HostGroup>
): string | undefined {
  if (host.jump_chain.mode === "direct") {
    return undefined;
  }

  let chain: JumpChain | null = null;
  let inherited = false;

  if (host.jump_chain.mode === "custom") {
    chain = host.jump_chain.chain;
  } else {
    const visited = new Set<string>();
    let cursor = host.group_id;
    while (cursor && !visited.has(cursor)) {
      visited.add(cursor);
      const group = groupsById.get(cursor);
      if (!group) {
        break;
      }
      if (group.default_jump_chain && group.default_jump_chain.hops.length > 0) {
        chain = group.default_jump_chain;
        inherited = true;
        break;
      }
      cursor = group.parent_id;
    }
  }

  if (!chain || chain.hops.length === 0) {
    return undefined;
  }

  const hopNames = chain.hops.map((hop) => {
    switch (hop.type) {
      case "host_ref":
        return hostsById.get(hop.host_id)?.name ?? "unknown-bastion";
      case "inline_host":
        return hop.hostname;
      case "proxy_command":
        return "ProxyCommand";
    }
  });

  const base = `via ${hopNames.join(" → ")}`;
  return inherited ? `${base} (group)` : base;
}

export function resolveVaultBadgeLabel(
  host: SavedHost,
  credentialsById: Map<string, CredentialSummary>
): string {
  switch (host.credential.type) {
    case "local_vault": {
      const cred = credentialsById.get(host.credential.item_id);
      return cred ? `Local Vault: ${cred.name}` : "Local Vault";
    }
    case "external_secret":
      return `External Vault: ${host.credential.reference.path}`;
    case "key_file":
      return `Key File`;
    case "ssh_agent":
      return "SSH Agent";
    case "inherit_from_group":
      return "Group Credential";
    case "prompt":
      return "Interactive Prompt";
  }
}

export function buildHostSummaries(
  hosts: SavedHost[],
  groups: HostGroup[],
  credentials: CredentialSummary[]
): HostSummary[] {
  const hostsById = new Map(hosts.map((h) => [h.id, h]));
  const groupsById = new Map(groups.map((g) => [g.id, g]));
  const credsById = new Map(credentials.map((c) => [c.id, c]));

  return hosts.map((host) => {
    const breadcrumb = resolveGroupBreadcrumb(host.group_id, groupsById);
    const tags = breadcrumb ? [...host.tags, breadcrumb] : host.tags;

    return {
      id: host.id,
      name: host.name,
      hostname: host.hostname,
      username: host.username ?? undefined,
      tags,
      vaultLabel: resolveVaultBadgeLabel(host, credsById),
      jumpSummary: resolveJumpDisplayLabel(host, hostsById, groupsById),
    };
  });
}
