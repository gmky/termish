import { describe, expect, it } from "vitest";
import {
  formatBytes,
  formatPercent,
  formatTunnelSpec,
  joinPosixPath,
  parentPath,
} from "./format";

describe("SFTP and tunnel format helpers", () => {
  it("formats byte sizes cleanly", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5.0 MB");
  });

  it("formats transfer percentages with clamping", () => {
    expect(formatPercent(0)).toBe("0%");
    expect(formatPercent(42.6)).toBe("43%");
    expect(formatPercent(100)).toBe("100%");
    expect(formatPercent(120)).toBe("100%");
    expect(formatPercent(-5)).toBe("0%");
    expect(formatPercent(Number.NaN)).toBe("0%");
  });

  it("computes parent and joined POSIX paths safely", () => {
    expect(parentPath("/var/log/nginx/")).toBe("/var/log");
    expect(parentPath("/var")).toBe("/");
    expect(parentPath("/")).toBe("/");
    expect(joinPosixPath("/home/ops/", "deploy.sh")).toBe("/home/ops/deploy.sh");
    expect(joinPosixPath("/", "etc")).toBe("/etc");
  });

  it("formats local, remote, and SOCKS5 tunnel specs", () => {
    expect(
      formatTunnelSpec({
        kind: "local",
        bind_address: "127.0.0.1",
        bind_port: 5432,
        target_host: "10.0.12.40",
        target_port: 5432,
      })
    ).toBe("-L 127.0.0.1:5432 → 10.0.12.40:5432");

    expect(
      formatTunnelSpec({
        kind: "dynamic_socks5",
        bind_address: "127.0.0.1",
        bind_port: 1080,
      })
    ).toBe("-D SOCKS5 127.0.0.1:1080");
  });
});
