import { describe, it, expect } from "vitest";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { AwsReadOnlyBackend } from "../backends/aws-readonly.js";
import { LocalBundleBackend } from "../backends/local-bundle.js";
import { registerTools } from "../tools.js";
import type { EvidenceBackend } from "../types.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const EVIDENCE = join(HERE, "..", "..", "..", "evidence");
const sample = () => new LocalBundleBackend(join(EVIDENCE, "sample-incident"));

type Answer = { count: number; total: number; truncated: boolean; [k: string]: unknown };

/** Call a tool the way a host does. */
async function callTool(backend: EvidenceBackend, name: string, args: Record<string, unknown> = {}) {
  const server = new McpServer({ name: "tools", version: "0" });
  registerTools(server, backend);
  const host = new Client({ name: "host", version: "0" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), host.connect(b)]);
  const r = await host.callTool({ name, arguments: args });
  return JSON.parse((r.content as { text: string }[])[0].text) as Answer;
}

describe("search results report total and truncated", () => {
  it.each(["evidence_search", "dns_search", "network_search", "s3_access_search"])(
    "%s counts the matches that the default limit leaves out",
    async (tool) => {
      const all = await callTool(sample(), tool, { limit: 1000 });
      expect(all.total).toBeGreaterThan(100);
      expect(all.count).toBe(all.total);
      expect(all.truncated).toBe(false);

      const cut = await callTool(sample(), tool);
      expect(cut.count).toBe(100);
      expect(cut.total).toBe(all.total);
      expect(cut.truncated).toBe(true);
    },
  );

  it("evidence_search says a complete empty result is not truncated", async () => {
    const r = await callTool(sample(), "evidence_search", { eventName: "NoSuchEvent" });
    expect(r).toMatchObject({ count: 0, total: 0, truncated: false });
  });

  it("list_findings counts the matches before the cut", async () => {
    const all = await callTool(sample(), "list_findings", { limit: 1000 });
    const cut = await callTool(sample(), "list_findings", { limit: 5 });
    expect(cut).toMatchObject({ count: 5, total: all.total, truncated: true });
    const high = await callTool(sample(), "list_findings", { minSeverity: 8, limit: 1000 });
    expect(high.total).toBe(high.count);
    expect(high.total).toBeLessThan(all.total);
  });

  it("eks_audit_search reports total and truncated", async () => {
    const eks = new LocalBundleBackend(join(EVIDENCE, "eks-incident"));
    const [cluster] = await eks.queryState("eks-clusters");
    const all = await callTool(eks, "eks_audit_search", { cluster: cluster.id, limit: 1000 });
    const cut = await callTool(eks, "eks_audit_search", { cluster: cluster.id, limit: 1 });
    expect(all.truncated).toBe(false);
    expect(cut).toMatchObject({ count: 1, total: all.total, truncated: all.total > 1 });
  });

  it("evidence_search on the AWS backend counts the events past the limit", async () => {
    const base = Date.parse("2025-01-15T00:00:00Z");
    const events = Array.from({ length: 120 }, (_, i) => {
      const t = new Date(base + i * 1000).toISOString();
      return { EventName: "ListUsers", CloudTrailEvent: JSON.stringify({ eventTime: t, eventName: "ListUsers" }) };
    });
    const b = new AwsReadOnlyBackend({ region: "us-east-1" });
    (b as unknown as { cloudtrail: unknown }).cloudtrail = {
      send: async (c: { input: { NextToken?: string } }) => {
        const start = Number(c.input.NextToken ?? 0);
        return { Events: events.slice(start, start + 50), NextToken: start + 50 < 120 ? String(start + 50) : undefined };
      },
    };
    (b as unknown as { sts: unknown }).sts = { send: async () => ({ Account: "111122223333" }) };
    const r = await callTool(b, "evidence_search", { since: "2025-01-15", until: "2025-01-15", limit: 50 });
    expect(r).toMatchObject({ count: 50, total: 120, truncated: true });
  });
});
