import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { KubernetesEvents, Technique } from "../../../catalog/types.js";
import { registerTools } from "../tools.js";
import type { EvidenceBackend } from "../types.js";

const rows = JSON.parse(readFileSync("catalog/kubernetes-events.json", "utf-8")) as KubernetesEvents[];

/** Call catalog_lookup the way a host does. */
async function lookup(args: Record<string, string>) {
  const server = new McpServer({ name: "tools", version: "0" });
  registerTools(server, {} as EvidenceBackend);
  const host = new Client({ name: "host", version: "0" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), host.connect(b)]);
  const r = await host.callTool({ name: "catalog_lookup", arguments: args });
  type Answer = { techniques: Technique[]; technique: Technique; note?: string };
  return JSON.parse((r.content as { text: string }[])[0].text) as Answer;
}

describe("catalog_lookup with Kubernetes audit events", () => {
  it("resolves an event the way a CloudTrail event resolves", async () => {
    expect((await lookup({ event: "get:pods/exec" })).techniques.map((t) => t.id)).toEqual(["T1609"]);
    expect((await lookup({ event: "iam:CreateAccessKey" })).techniques.map((t) => t.id)).toContain("T1098.001");
    expect((await lookup({ event: " Create:Pods/exec" })).techniques).toHaveLength(1);
  });

  it("says what an empty answer means", async () => {
    const r = await lookup({ event: "create:clusterrolebinding" });
    expect(r.techniques).toEqual([]);
    expect(r.note).toContain("in plural");
    expect((await lookup({ event: "get:pods/exec" })).note).toBeUndefined();
  });

  it("returns no Kubernetes rows for a CloudTrail event", async () => {
    const { techniques } = await lookup({ event: "eks:CreateNodegroup" });
    expect(techniques.map((t) => t.id)).toEqual(["T1496.A010"]);
    expect(techniques[0].kubernetesEvents).toBeUndefined();
  });

  it("knows each resource that the guide sends to the lookup", () => {
    const guide = readFileSync("workflow/eks-investigation.md", "utf-8").split("## Audit log and CloudTrail searches")[1].split("\n## ")[0];
    const known = new Set(rows.flatMap((r) => r.events.map((e) => e.split(":")[1])));
    const searches = [...guide.matchAll(/^\| `resource` ([a-z/, ]+?)( with .*?|; .*?)? \|(.*)$/gm)];
    const named = searches.filter(([, , , why]) => !why.includes("no technique")).flatMap((m) => m[1].split(", "));
    expect(named.length).toBeGreaterThan(20);
    expect(named.filter((r) => !known.has(r))).toEqual([]);
  });

  it("returns the condition of the row that matched", async () => {
    const { techniques } = await lookup({ event: "create:pods" });
    const escape = techniques.find((t) => t.id === "T1611");
    expect(escape?.kubernetesEvents).toHaveLength(1);
    expect(escape?.kubernetesEvents?.[0].when).toContain("nodeAccess");
  });

  it("shows the events in a lookup by technique and by tactic", async () => {
    expect((await lookup({ techniqueId: "T1610" })).technique.kubernetesEvents?.[0].events).toContain("create:pods");
    const execution = (await lookup({ tacticId: "TA0002" })).techniques;
    expect(execution.find((t) => t.id === "T1609")?.kubernetesEvents).toBeDefined();
  });

  it("has no pair of event and technique twice", () => {
    const pairs = rows.flatMap((r) => r.events.map((e) => `${r.id} ${e}`));
    expect(pairs.filter((p, i) => pairs.indexOf(p) !== i)).toEqual([]);
  });
});
