import type { TunnelKind } from "./ipc";

export function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let unitIdx = 0;
  while (value >= 1024 && unitIdx < units.length - 1) {
    value /= 1024;
    unitIdx += 1;
  }
  return `${value.toFixed(1)} ${units[unitIdx]}`;
}

export function formatPercent(percent: number): string {
  if (!Number.isFinite(percent)) {
    return "0%";
  }
  const clamped = Math.min(100, Math.max(0, percent));
  return `${Math.round(clamped)}%`;
}

export function parentPath(path: string): string {
  const normalized = path.replace(/\/+$/, "");
  if (!normalized || normalized === "/") {
    return "/";
  }
  const idx = normalized.lastIndexOf("/");
  if (idx <= 0) {
    return "/";
  }
  return normalized.slice(0, idx);
}

export function joinPosixPath(dir: string, name: string): string {
  const cleanDir = dir.replace(/\/+$/, "");
  return cleanDir ? `${cleanDir}/${name}` : `/${name}`;
}

export function formatTunnelSpec(spec: TunnelKind): string {
  switch (spec.kind) {
    case "local":
      return `-L ${spec.bind_address}:${spec.bind_port} → ${spec.target_host}:${spec.target_port}`;
    case "remote":
      return `-R ${spec.bind_address}:${spec.bind_port} → ${spec.target_host}:${spec.target_port}`;
    case "dynamic_socks5":
      return `-D SOCKS5 ${spec.bind_address}:${spec.bind_port}`;
  }
}
