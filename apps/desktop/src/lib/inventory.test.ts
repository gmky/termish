import { describe, expect, it } from "vitest";
import type { CredentialSummary, HostGroup, SavedHost } from "./ipc";
import {
  buildHostSummaries,
  resolveGroupBreadcrumb,
  resolveJumpDisplayLabel,
} from "./inventory";

const NOW = "2026-11-24T00:00:00Z";

function makeHost(overrides: Partial<SavedHost> & { id: string; name: string; hostname: string }): SavedHost {
  return {
    port: 22,
    tags: [],
    credential: { type: "ssh_agent" },
    jump_chain: { mode: "inherit_from_group" },
    forward_agent: false,
    keepalive_interval_secs: 30,
    created_at: NOW,
    updated_at: NOW,
    ...overrides,
  };
}

describe("inventory helpers", () => {
  it("builds nested group breadcrumbs and guards against cycles", () => {
    const root: HostGroup = {
      id: "g-root",
      name: "Prod AWS",
      created_at: NOW,
      updated_at: NOW,
    };
    const child: HostGroup = {
      id: "g-db",
      name: "Databases",
      parent_id: "g-root",
      created_at: NOW,
      updated_at: NOW,
    };

    const map = new Map([
      [root.id, root],
      [child.id, child],
    ]);

    expect(resolveGroupBreadcrumb("g-db", map)).toBe("Prod AWS / Databases");

    // Cycle safety check
    root.parent_id = "g-db";
    expect(resolveGroupBreadcrumb("g-db", map)).toBe("Prod AWS / Databases");
  });

  it("resolves inherited group bastion and direct override summaries", () => {
    const bastion = makeHost({
      id: "h-bastion",
      name: "dmz-bastion",
      hostname: "bastion.example.com",
      jump_chain: { mode: "direct" },
    });

    const prodGroup: HostGroup = {
      id: "g-prod",
      name: "Prod VPC",
      default_jump_chain: {
        hops: [{ type: "host_ref", host_id: bastion.id }],
      },
      created_at: NOW,
      updated_at: NOW,
    };

    const dbHost = makeHost({
      id: "h-db",
      name: "prod-db-01",
      hostname: "10.0.12.40",
      group_id: prodGroup.id,
      credential: { type: "local_vault", item_id: "cred-1" },
    });

    const edgeHost = makeHost({
      id: "h-edge",
      name: "public-edge",
      hostname: "edge.example.com",
      group_id: prodGroup.id,
      jump_chain: { mode: "direct" },
    });

    const creds: CredentialSummary[] = [
      {
        id: "cred-1",
        name: "prod-db-key",
        username: "postgres",
        kind: "private_key",
        updated_at: NOW,
      },
    ];

    const hostsMap = new Map([
      [bastion.id, bastion],
      [dbHost.id, dbHost],
      [edgeHost.id, edgeHost],
    ]);
    const groupsMap = new Map([[prodGroup.id, prodGroup]]);

    expect(resolveJumpDisplayLabel(dbHost, hostsMap, groupsMap)).toBe(
      "via dmz-bastion (group)"
    );
    expect(resolveJumpDisplayLabel(edgeHost, hostsMap, groupsMap)).toBeUndefined();

    const summaries = buildHostSummaries([bastion, dbHost, edgeHost], [prodGroup], creds);
    const dbSummary = summaries.find((s) => s.id === "h-db")!;
    expect(dbSummary.vaultLabel).toBe("Local Vault: prod-db-key");
    expect(dbSummary.jumpSummary).toBe("via dmz-bastion (group)");
  });
});
