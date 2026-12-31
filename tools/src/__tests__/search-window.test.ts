import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from "vitest";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { resolveWindow } from "../time-window.js";
import { AwsReadOnlyBackend } from "../backends/aws-readonly.js";
import { LocalBundleBackend } from "../backends/local-bundle.js";
import { registerTools } from "../tools.js";
import type { EvidenceBackend } from "../types.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const MINI = join(HERE, "fixtures", "mini-bundle");
const EVIDENCE = join(HERE, "..", "..", "..", "evidence");
const DAY_MS = 24 * 60 * 60 * 1000;

type Window = { start: string | null; end: string | null };
type Answer = { count: number; window: Window; [k: string]: unknown };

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

describe("times without a zone", () => {
  // A server far from UTC, so reading the time in local time would shift it.
  const tz = process.env.TZ;
  beforeAll(() => void (process.env.TZ = "America/Chicago"));
  afterAll(() => void (tz === undefined ? delete process.env.TZ : (process.env.TZ = tz)));

  it.each(["2025-01-15T03:00", "2025-01-15T03:00:00", "2025-01-15 03:00", "2025-01-15T03:00:00.000"])(
    "reads %s as UTC",
    (value) => {
      expect(resolveWindow({ since: value }).sinceMs).toBe(Date.parse("2025-01-15T03:00:00Z"));
    },
  );

  it("still honours an explicit zone or offset", () => {
    expect(resolveWindow({ since: "2025-01-15T03:00:00-04:00" }).sinceMs).toBe(Date.parse("2025-01-15T07:00:00Z"));
    expect(resolveWindow({ until: "2025-01-15T03:00:00Z" }).untilMs).toBe(Date.parse("2025-01-15T03:00:00Z"));
  });

  it("gives the same events whatever the server's time zone", async () => {
    const r = await callTool(new LocalBundleBackend(MINI), "evidence_search", {
      since: "2025-01-15 03:00",
      until: "2025-01-15 03:20",
    });
    expect(r.count).toBe(3);
    expect(r.window).toEqual({ start: "2025-01-15T03:00:00.000Z", end: "2025-01-15T03:20:00.000Z" });
  });
});

describe("search results show the window searched", () => {
  it("evidence_search and evidence_aggregate on a bundle", async () => {
    const b = new LocalBundleBackend(MINI);
    expect((await callTool(b, "evidence_search")).window).toEqual({ start: null, end: null });
    const r = await callTool(b, "evidence_aggregate", { mode: "eventName", until: "2025-01-15" });
    expect(r.window).toEqual({ start: null, end: "2025-01-15T23:59:59.999Z" });
  });

  it.each(["dns_search", "network_search", "s3_access_search"])("%s on a bundle", async (tool) => {
    const r = await callTool(new LocalBundleBackend(join(EVIDENCE, "sample-incident")), tool, { since: "2026-08-28" });
    expect(r.window).toEqual({ start: "2026-08-28T00:00:00.000Z", end: null });
  });

  it("eks_audit_search on a bundle", async () => {
    const b = new LocalBundleBackend(join(EVIDENCE, "eks-incident"));
    const [cluster] = await b.queryState("eks-clusters");
    const r = await callTool(b, "eks_audit_search", { cluster: cluster.id, since: "2026-01-01T00:00" });
    expect(r.window.start).toBe("2026-01-01T00:00:00.000Z");
    expect(r.window.end).toMatch(/Z$/);
  });

  describe("on AWS, the default lookback", () => {
    const now = Date.parse("2026-09-15T00:00:00Z");
    const days = process.env.SEC_LOOKBACK_DAYS;
    afterEach(() => {
      vi.useRealTimers();
      if (days === undefined) delete process.env.SEC_LOOKBACK_DAYS;
      else process.env.SEC_LOOKBACK_DAYS = days;
    });

    function aws() {
      const b = new AwsReadOnlyBackend({ region: "us-east-1" });
      (b as unknown as { cloudtrail: unknown }).cloudtrail = { send: async () => ({ Events: [] }) };
      (b as unknown as { sts: unknown }).sts = { send: async () => ({ Account: "111122223333" }) };
      return b;
    }

    it("is 14 days without since", async () => {
      vi.useFakeTimers({ now, toFake: ["Date"] });
      delete process.env.SEC_LOOKBACK_DAYS;
      const r = await callTool(aws(), "evidence_search", { eventName: "StopLogging" });
      expect(r.window).toEqual({ start: new Date(now - 14 * DAY_MS).toISOString(), end: new Date(now).toISOString() });
    });

    it("follows SEC_LOOKBACK_DAYS", async () => {
      vi.useFakeTimers({ now, toFake: ["Date"] });
      process.env.SEC_LOOKBACK_DAYS = "30";
      const r = await callTool(aws(), "evidence_search", {});
      expect(r.window.start).toBe(new Date(now - 30 * DAY_MS).toISOString());
    });
  });
});
