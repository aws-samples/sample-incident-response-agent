import { describe, it, expect } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { AwsReadOnlyBackend } from "../backends/aws-readonly.js";
import { registerTools } from "../tools.js";

const WINDOW = { since: "2025-01-15T00:00:00Z", until: "2025-01-15T23:59:59Z" };

function lookupEvent(id: string, name: string, region: string, minute: number) {
  const eventTime = `2025-01-15T10:${String(minute).padStart(2, "0")}:00Z`;
  return {
    EventId: id,
    EventName: name,
    CloudTrailEvent: JSON.stringify({ eventID: id, eventTime, eventName: name, awsRegion: region }),
  };
}

/** A CloudTrail client stub that answers LookupEvents with fixed events, or fails. */
function cloudTrail(events: ReturnType<typeof lookupEvent>[] | Error) {
  const calls: unknown[] = [];
  return {
    calls,
    send: async (c: { input: unknown }) => {
      calls.push(c.input);
      if (events instanceof Error) throw events;
      return { Events: events };
    },
  };
}

function backend(region: string, home: ReturnType<typeof cloudTrail>, global?: ReturnType<typeof cloudTrail>) {
  const b = new AwsReadOnlyBackend({ region });
  const fields = b as unknown as Record<string, unknown>;
  fields.cloudtrail = home;
  if (global) fields.globalCloudtrail = global;
  fields.sts = { send: async () => ({ Account: "111122223333" }) };
  return b;
}

/** Call a tool the way a host does. */
async function callTool(b: AwsReadOnlyBackend, name: string, args: Record<string, unknown>) {
  const server = new McpServer({ name: "tools", version: "0" });
  registerTools(server, b);
  const host = new Client({ name: "host", version: "0" });
  const [x, y] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(x), host.connect(y)]);
  const r = await host.callTool({ name, arguments: args });
  return JSON.parse((r.content as { text: string }[])[0].text);
}

describe("CloudTrail global-service events", () => {
  const home = () => cloudTrail([lookupEvent("a", "RunInstances", "us-west-2", 1), lookupEvent("dup", "CreateRole", "us-east-1", 2)]);
  const east = () =>
    cloudTrail([
      lookupEvent("b", "ConsoleLogin", "us-east-1", 3),
      lookupEvent("c", "CreateAccessKey", "us-east-1", 4),
      lookupEvent("dup", "CreateRole", "us-east-1", 2),
    ]);

  it("also searches us-east-1 when the Region is another one", async () => {
    const global = east();
    const b = backend("us-west-2", home(), global);
    const r = await callTool(b, "evidence_search", { ...WINDOW, eventName: "ConsoleLogin" });
    expect(r.count).toBe(1);
    expect(r.events[0].lookupRegion).toBe("us-east-1");
    expect(r.coverage).toBeUndefined();
    expect(global.calls).toHaveLength(1);
  });

  it("keeps an event once when both Regions return it, and records where each came from", async () => {
    const b = backend("us-west-2", home(), east());
    const r = await callTool(b, "evidence_aggregate", { ...WINDOW, mode: "eventName" });
    expect(r.buckets).toEqual(
      expect.arrayContaining([
        { key: "CreateRole", count: 1 },
        { key: "RunInstances", count: 1 },
        { key: "ConsoleLogin", count: 1 },
        { key: "CreateAccessKey", count: 1 },
      ]),
    );
    const all = await b.searchEvents(WINDOW);
    expect(all.map((e) => e.lookupRegion).sort()).toEqual(["us-east-1", "us-east-1", "us-west-2", "us-west-2"]);
  });

  it("reports a us-east-1 search that is denied as a gap, and still answers", async () => {
    const denied = Object.assign(new Error("not authorized to perform cloudtrail:LookupEvents"), { name: "AccessDeniedException" });
    const b = backend("us-west-2", home(), cloudTrail(denied));
    const r = await callTool(b, "evidence_search", WINDOW);
    expect(r.count).toBe(2);
    expect(r.coverage.complete).toBe(false);
    expect(r.coverage.note).toContain("us-east-1 could not be searched");
    expect(r.coverage.note).toContain("AccessDeniedException");
  });

  it("searches one Region when it is us-east-1", () => {
    const b = new AwsReadOnlyBackend({ region: "us-east-1" });
    expect((b as unknown as { globalCloudtrail: unknown }).globalCloudtrail).toBeNull();
  });
});
