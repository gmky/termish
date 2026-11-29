export interface HostSummary {
  id: string;
  name: string;
  hostname: string;
  username?: string;
  tags: string[];
  vaultLabel: string;
  jumpSummary?: string;
}

/** Case-insensitive multi-token host filter matching name, hostname, username, tags, or vault label. */
export function filterHosts(hosts: HostSummary[], rawQuery: string): HostSummary[] {
  const tokens = rawQuery
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);

  if (tokens.length === 0) {
    return hosts;
  }

  return hosts.filter((host) => {
    const haystack = [
      host.name,
      host.hostname,
      host.username ?? "",
      host.vaultLabel,
      host.jumpSummary ?? "",
      ...host.tags,
    ]
      .join(" ")
      .toLowerCase();

    return tokens.every((token) => haystack.includes(token));
  });
}
