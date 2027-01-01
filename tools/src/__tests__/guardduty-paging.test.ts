import { describe, it, expect, afterEach } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { AwsReadOnlyBackend } from "../backends/aws-readonly.js";
import { registerTools } from "../tools.js";

type Input = { DetectorId?: string; NextToken?: string; MaxResults?: number; FindingIds?: string[] };

/** A GuardDuty client stub with `count` findings in one detector, served 50 IDs per page. */
function guardDuty(count: number) {
  const ids = Array.from({ length: count }, (_, i) => `f${i}`);
  const calls: { command: string; input: Input }[] = [];
  return {
    calls,
    send: async (c: { constructor: { name: string }; input: Input }) => {
      calls.push({ command: c.constructor.name, input: c.input });
      if (c.constructor.name === "ListDetectorsCommand") return { DetectorIds: ["det1"] };
      if (c.constructor.name === "ListFindingsCommand") {
        const start = Number(c.input.NextToken ?? 0);
        const end = start + (c.input.MaxResults ?? 50);
        return { FindingIds: ids.slice(start, end), NextToken: end < ids.length ? String(end) : "" };
      }
      if ((c.input.FindingIds ?? []).length > 50) throw new Error("GetFindings takes at most 50 IDs");
      return { Findings: (c.input.FindingIds ?? []).map((Id) => ({ Id, Type: "Recon:EC2/PortProbeUnprotectedPort", Severity: 5 })) };
    },
  };
}

function backend(gd: ReturnType<typeof guardDuty>) {
  const b = new AwsReadOnlyBackend({ region: "us-east-1" });
  (b as unknown as { guardduty: unknown }).guardduty = gd;
  (b as unknown as { sts: unknown }).sts = { send: async () => ({ Account: "111122223333" }) };
  return b;
}

/** Call a tool the way a host does. */
async function callTool(b: AwsReadOnlyBackend, args: Record<string, unknown>) {
  const server = new McpServer({ name: "tools", version: "0" });
  registerTools(server, b);
  const host = new Client({ name: "host", version: "0" });
  const [x, y] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(x), host.connect(y)]);
  const r = await host.callTool({ name: "list_findings", arguments: args });
  return JSON.parse((r.content as { text: string }[])[0].text);
}

const max = process.env.SEC_GUARDDUTY_MAX_FINDINGS;
afterEach(() => {
  if (max === undefined) delete process.env.SEC_GUARDDUTY_MAX_FINDINGS;
  else process.env.SEC_GUARDDUTY_MAX_FINDINGS = max;
});

describe("GuardDuty findings on AWS", () => {
  it("pages through all findings and fetches details 50 at a time", async () => {
    const gd = guardDuty(120);
    const r = await callTool(backend(gd), { limit: 1000 });
    expect(r.total).toBe(120);
    expect(r.count).toBe(120);
    expect(r.truncated).toBe(false);
    expect(gd.calls.filter((c) => c.command === "ListFindingsCommand")).toHaveLength(3);
    const batches = gd.calls.filter((c) => c.command === "GetFindingsCommand").map((c) => c.input.FindingIds?.length);
    expect(batches).toEqual([50, 50, 20]);
  });

  it("stops at the cap and says so", async () => {
    process.env.SEC_GUARDDUTY_MAX_FINDINGS = "75";
    const gd = guardDuty(120);
    const r = await callTool(backend(gd), { limit: 1000 });
    expect(r).toMatchObject({ total: 75, count: 75, truncated: true });
    expect(r.note).toContain("SEC_GUARDDUTY_MAX_FINDINGS");
    expect(gd.calls.filter((c) => c.command === "ListFindingsCommand")).toHaveLength(2);
  });

  it("is not truncated when the findings fill the cap exactly", async () => {
    process.env.SEC_GUARDDUTY_MAX_FINDINGS = "100";
    const r = await callTool(backend(guardDuty(100)), { limit: 1000 });
    expect(r.total).toBe(100);
    expect(r.truncated).toBe(false);
  });
});
