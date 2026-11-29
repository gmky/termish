import { describe, expect, it } from "vitest";
import { filterHosts, type HostSummary } from "./filter";

const HOSTS: HostSummary[] = [
  {
    id: "1",
    name: "dmz-bastion",
    hostname: "bastion.example.com",
    username: "ops",
    tags: ["bastion", "prod"],
    vaultLabel: "HashiCorp Vault",
  },
  {
    id: "2",
    name: "prod-db-01",
    hostname: "10.0.12.40",
    username: "postgres",
    tags: ["prod", "database"],
    vaultLabel: "Bitwarden",
    jumpSummary: "via dmz-bastion",
  },
];

describe("filterHosts", () => {
  it("returns all hosts for empty or whitespace query", () => {
    expect(filterHosts(HOSTS, "   ")).toHaveLength(2);
  });

  it("matches across tags, vault provider, and bastion jump summary", () => {
    expect(filterHosts(HOSTS, "prod bitwarden").map((h) => h.id)).toEqual(["2"]);
    expect(filterHosts(HOSTS, "hashicorp").map((h) => h.id)).toEqual(["1"]);
    expect(filterHosts(HOSTS, "dmz-bastion").map((h) => h.id)).toEqual(["1", "2"]);
  });
});
