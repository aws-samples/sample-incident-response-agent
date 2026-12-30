import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { LocalBundleBackend } from "../backends/local-bundle.js";
import { registerTools } from "../tools.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const SAMPLE = join(HERE, "..", "..", "..", "evidence", "sample-incident");

type Answer = Record<string, unknown> & { count: number; note?: string };

/** Call a tool the way a host does. */
async function callTool(bundle: string, name: string, args: Record<string, unknown> = {}) {
  const server = new McpServer({ name: "tools", version: "0" });
  registerTools(server, new LocalBundleBackend(bundle));
  const host = new Client({ name: "host", version: "0" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), host.connect(b)]);
  const r = await host.callTool({ name, arguments: args });
  return JSON.parse((r.content as { text: string }[])[0].text) as Answer;
}

/** Replace the first `n` lines of a JSONL file with text that is not JSON. */
function corrupt(file: string, n: number) {
  const lines = readFileSync(file, "utf-8").split("\n").filter(Boolean);
  for (let i = 0; i < n; i++) lines[i] = lines[i].slice(0, 20);
  writeFileSync(file, lines.join("\n") + "\n");
}

let dir: string;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "bundle-gaps-"));
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

describe("local bundle files that are missing or unreadable", () => {
  it("reports a missing log file as unavailable, with a note", async () => {
    const b = join(dir, "missing");
    cpSync(SAMPLE, b, { recursive: true });
    rmSync(join(b, "s3-access.jsonl"));
    const r = await callTool(b, "s3_access_search", { limit: 1000 });
    expect(r.available).toBe(false);
    expect(r.count).toBe(0);
    expect(r.note).toContain("s3-access.jsonl is not in the evidence bundle");
    expect((await callTool(SAMPLE, "s3_access_search")).available).toBe(true);
  });

  it("notes a missing CloudTrail data file on evidence searches", async () => {
    const b = join(dir, "no-data-events");
    cpSync(SAMPLE, b, { recursive: true });
    rmSync(join(b, "cloudtrail-data.jsonl"));
    const r = await callTool(b, "evidence_search", { limit: 1000 });
    expect(r.count).toBeGreaterThan(0);
    expect(r.note).toContain("cloudtrail-data.jsonl is not in the evidence bundle");
    expect((await callTool(b, "evidence_aggregate", { mode: "eventName" })).note).toContain("cloudtrail-data.jsonl");
    expect((await callTool(SAMPLE, "evidence_search")).note).toBeUndefined();
  });

  it("counts lines that are not JSON instead of dropping them silently", async () => {
    const b = join(dir, "bad-lines");
    cpSync(SAMPLE, b, { recursive: true });
    corrupt(join(b, "flow-logs.jsonl"), 7);
    corrupt(join(b, "cloudtrail-mgmt.jsonl"), 3);
    const flows = await callTool(b, "network_search", { limit: 1000 });
    expect(flows.available).toBe(true);
    expect(flows.skippedLines).toBe(7);
    expect(flows.note).toContain("7 line(s) could not be read");
    const events = await callTool(b, "evidence_search", { limit: 1000 });
    expect(events.skippedLines).toBe(3);
    expect((await callTool(SAMPLE, "network_search")).skippedLines).toBeUndefined();
  });

  it("lists every account when the evidence holds more than one", async () => {
    const b = join(dir, "two-accounts");
    cpSync(SAMPLE, b, { recursive: true });
    rmSync(join(b, "cloudtrail-data.jsonl"));
    const event = (account: string, i: number) =>
      JSON.stringify({ eventTime: `2025-01-15T03:0${i}:00Z`, eventName: "ListUsers", recipientAccountId: account });
    const lines = [event("111122223333", 1), event("111122223333", 2), event("444455556666", 3)];
    writeFileSync(join(b, "cloudtrail-mgmt.jsonl"), lines.join("\n") + "\n");
    const r = await callTool(b, "evidence_search");
    expect(r.account).toBe("111122223333");
    expect(r.accounts).toEqual([
      { account: "111122223333", events: 2 },
      { account: "444455556666", events: 1 },
    ]);
    expect(r.accountsNote).toContain("2 accounts");
    const one = await callTool(SAMPLE, "evidence_search");
    expect(one.account).toBe("111122223333");
    expect(one.accounts).toBeUndefined();
  });

  it("reports a findings file that is not JSON instead of failing", async () => {
    const b = join(dir, "bad-findings");
    cpSync(SAMPLE, b, { recursive: true });
    writeFileSync(join(b, "findings.json"), "[{ not json");
    const r = await callTool(b, "list_findings");
    expect(r.count).toBe(0);
    expect(r.note).toContain("findings.json could not be read as JSON");
  });
});
