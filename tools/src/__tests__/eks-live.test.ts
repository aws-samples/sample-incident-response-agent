import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { AwsReadOnlyBackend } from "../backends/aws-readonly.js";
import { LARGE_EVENTS_PATTERN } from "../eks-audit.js";
import { registerTools } from "../tools.js";

type Input = Record<string, unknown>;
type Answer = (command: string, input: Input) => unknown;

const SINCE = "2026-09-14T15:00:00Z";
const UNTIL = "2026-09-14T16:00:00Z";
const logging = (enabled: boolean) => ({ clusterLogging: [{ types: ["api"], enabled: !enabled }, { types: ["audit"], enabled }] });

function auditLine(time: string, verb = "list") {
  const event = {
    kind: "Event",
    auditID: `${time}-${verb}`,
    verb,
    user: { username: "jo" },
    sourceIPs: ["198.51.100.23"],
    requestURI: "/api/v1/secrets",
    objectRef: { resource: "secrets" },
    responseStatus: { code: 200 },
    requestReceivedTimestamp: time,
  };
  return { timestamp: Date.parse(time), message: JSON.stringify(event) };
}

/** The log lines of an event that is larger than one line, in the order of the log stream. */
function largeEvent(auditID: string, time: string, logStreamName = "kube-apiserver-audit-1") {
  const text = JSON.stringify({
    kind: "Event",
    auditID,
    requestURI: "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/all",
    verb: "update",
    user: { username: "jo" },
    sourceIPs: ["198.51.100.23"],
    objectRef: { resource: "clusterrolebindings", name: "all", apiGroup: "rbac.authorization.k8s.io" },
    responseStatus: { code: 200 },
    requestObject: { subjects: [{ kind: "User", name: "eve" }], padding: ["x".repeat(1_300_000), { a: "b" }] },
    requestReceivedTimestamp: time,
  });
  const cuts = [0, 1_048_376, text.indexOf('{"a":"b"}'), text.length];
  return cuts.slice(1).map((end, i) => ({
    timestamp: Date.parse(time) + 5000 + i * 100,
    logStreamName,
    message: text.slice(cuts[i], end),
  }));
}

/** A backend whose EKS, CloudWatch Logs, and CloudTrail clients give canned answers. */
function backendWith(answers: { eks?: Answer; logs?: Answer; cloudtrail?: Answer }) {
  const calls: { command: string; input: Input }[] = [];
  const b = new AwsReadOnlyBackend({ region: "us-east-1" });
  const stub = (client: "eks" | "logs" | "cloudtrail", answer: Answer) => {
    (b as unknown as Record<string, { send: unknown }>)[client].send = async (c: {
      constructor: { name: string };
      input: Input;
    }) => {
      calls.push({ command: c.constructor.name, input: c.input });
      return answer(c.constructor.name, c.input);
    };
  };
  (b as unknown as { sts: { send: unknown } }).sts.send = async () => ({ Account: "111122223333" });
  stub("eks", answers.eks ?? (() => ({ cluster: { logging: logging(true) } })));
  stub("logs", answers.logs ?? (() => ({ events: [auditLine(SINCE)] })));
  stub("cloudtrail", answers.cloudtrail ?? (() => ({ Events: [] })));
  return { b, calls };
}

/** Call a tool the way a host does. */
async function callTool(backend: AwsReadOnlyBackend, name: string, args: Input) {
  const server = new McpServer({ name: "tools", version: "0" });
  registerTools(server, backend);
  const host = new Client({ name: "host", version: "0" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), host.connect(b)]);
  const r = await host.callTool({ name, arguments: args });
  return JSON.parse((r.content as { text: string }[])[0].text);
}

beforeEach(() => void vi.useFakeTimers({ now: Date.parse("2026-09-15T00:00:00Z"), toFake: ["Date"] }));
afterEach(() => vi.useRealTimers());

describe("AwsReadOnlyBackend EKS audit search", () => {
  const query = { cluster: "shop-prod", since: SINCE, until: UNTIL };

  it("reads all pages, also an empty one, from the audit streams of the cluster", async () => {
    const { b, calls } = backendWith({
      logs: (_c, i) =>
        i.nextToken === "2"
          ? { events: [auditLine("2026-09-14T15:30:00Z")] }
          : i.nextToken === "1"
            ? { events: [], nextToken: "2" }
            : { events: [auditLine(SINCE)], nextToken: "1" },
    });
    const r = await b.searchEksAudit(query);
    expect(r?.matched).toBe(2);
    expect(r?.coverage?.note).not.toContain("search limit");
    expect(calls[0].input).toMatchObject({
      logGroupName: "/aws/eks/shop-prod/cluster",
      logStreamNamePrefix: "kube-apiserver-audit-",
    });
  });

  it("applies the whole query in memory, whatever the server returns", async () => {
    const { b } = backendWith({
      logs: () => ({ events: [auditLine(SINCE), auditLine(SINCE, "get")] }),
    });
    expect((await b.searchEksAudit({ ...query, verb: "get" }))?.matched).toBe(1);
  });

  it("says that the newest events can be missing", async () => {
    const until = "2026-09-15T00:00:00Z";
    expect((await backendWith({}).b.searchEksAudit({ ...query, until }))?.notLogged?.join()).toContain("delay");
    expect((await backendWith({}).b.searchEksAudit(query))?.notLogged?.join() ?? "").not.toContain("delay");
  });

  it("keeps the current setting when CloudTrail can't be read", async () => {
    const cloudtrail = () => {
      throw new Error("refused");
    };
    const note = (await backendWith({ cloudtrail }).b.searchEksAudit(query))?.coverage?.note;
    expect(note).toContain("could not be read from CloudTrail");
    expect(note).not.toContain("log setting could not be read, so");
  });

  it("says where it stopped when the time limit ends a search", async () => {
    const { b } = backendWith({
      logs: () => {
        vi.setSystemTime(Date.now() + 15_000);
        return { events: [auditLine("2026-09-14T15:10:00Z")], nextToken: "more" };
      },
    });
    const r = await b.searchEksAudit(query);
    expect(r?.coverage?.complete).toBe(false);
    expect(r?.coverage?.note).toContain("2026-09-14T15:10:00.000Z");
  });

  it("says how many log entries it could not read", async () => {
    const { b } = backendWith({ logs: () => ({ events: [auditLine(SINCE), { message: '{"cut' }] }) });
    const r = await b.searchEksAudit(query);
    expect(r?.matched).toBe(1);
    expect(r?.coverage?.note).toContain("could not be read, so they were not searched: 1.");
  });

  it("joins the lines of a large event, which a filter on JSON fields skips", async () => {
    const time = "2026-09-14T15:20:00.000Z";
    const [a, b] = [largeEvent("a", time), largeEvent("b", time, "kube-apiserver-audit-2")];
    const parts = a.flatMap((line, i) => [line, b[i]]);
    const logs: Answer = (_c, { filterPattern }) =>
      String(filterPattern).startsWith("{") ? { events: [] } : { events: [...(filterPattern ? [] : [auditLine(SINCE)]), ...parts] };
    for (const filter of [{}, { mutatingOnly: true }, { resource: "clusterrolebindings", contains: "eve" }]) {
      const r = await backendWith({ logs }).b.searchEksAudit({ ...query, ...filter });
      const large = r?.events.filter((e) => e.resource === "clusterrolebindings");
      expect(large?.map((e) => e.auditId)).toEqual(["a", "b"]);
      expect(large?.[0]).toMatchObject({ time, user: "jo", change: { subjects: ["User/eve"] } });
      expect(r?.coverage?.note ?? "").not.toContain("could not be read");
    }
    // A page of results can end between two log lines of one event.
    const pages: Answer = (_c, { nextToken }) => (nextToken ? { events: parts.slice(3) } : { events: [auditLine(SINCE), ...parts.slice(0, 3)], nextToken: "2" });
    expect((await backendWith({ logs: pages }).b.searchEksAudit(query))?.matched).toBe(3);
  });

  it("does not take a part of a large event for an event", async () => {
    const alone = auditLine("2026-09-14T15:20:00Z", "delete");
    alone.message = alone.message.replace('"jo"', `"${"j".repeat(261_000)}"`);
    const logs: Answer = (_c, { filterPattern }) => ({
      events: String(filterPattern).includes("$.verb") ? [auditLine(SINCE, "delete"), alone] : filterPattern ? [] : [auditLine(SINCE)],
    });
    const r = await backendWith({ logs }).b.searchEksAudit({ ...query, verb: "delete" });
    expect(r?.matched).toBe(1);
    expect(r?.coverage?.note).toContain("could not be read");
    // In a search without a filter, lines can be missing only before the first line of a stream.
    const stream = async (...events: object[]) => backendWith({ logs: () => ({ events }) }).b.searchEksAudit(query);
    expect((await stream(alone))?.matched).toBe(0);
    expect((await stream(auditLine(SINCE), alone))?.matched).toBe(2);
    expect(new RegExp(LARGE_EVENTS_PATTERN.slice(1, -1)).test(alone.message)).toBe(false);
    expect(LARGE_EVENTS_PATTERN).not.toContain('"');
    for (const part of ['{"kind":"Ev', 'x"}', '{}"}', '{"a":1}', '{"uid":1}']) {
      expect(new RegExp(LARGE_EVENTS_PATTERN.slice(1, -1)).test(part)).toBe(true);
    }
  });

  it("reads a large event whose second line is long", async () => {
    const time = "2026-09-14T15:20:00Z";
    const [first, ...rest] = largeEvent("a", time);
    const text = [first, ...rest].map((p) => p.message).join("");
    const parts = [text.slice(0, 700_000), text.slice(700_000)].map((message) => ({ ...first, message }));
    const r = await backendWith({ logs: () => ({ events: [auditLine(SINCE), ...parts] }) }).b.searchEksAudit(query);
    expect(r?.events.map((e) => e.auditId)).toContain("a");
  });

  it("names a time without any event, in a search without filters only", async () => {
    const minutes = (list: number[]) => list.map((m) => auditLine(new Date(Date.parse(SINCE) + m * 60_000).toISOString()));
    const note = async (list: number[], filter = {}) =>
      (await backendWith({ logs: () => ({ events: minutes(list) }) }).b.searchEksAudit({ ...query, ...filter }))?.coverage?.note ?? "";
    const all = Array.from({ length: 13 }, (_, i) => i * 5);
    expect(await note(all)).toBe("");
    expect(await note([0, 5, 10, 50, 55])).toContain("from 2026-09-14T15:10:00.000Z to 2026-09-14T15:50:00.000Z");
    // A session that began hours before the window is not taken as the start of a gap.
    expect(await note([-300, ...all])).toBe("");
    expect(await note([0, 5, 10])).toContain("to 2026-09-14T16:00:00.000Z");
    expect(await note([0, 50], { verb: "list" })).toBe("");
  });

  it("says which time it searched when `since` is missing", async () => {
    const { b, calls } = backendWith({});
    const r = await b.searchEksAudit({ cluster: "shop-prod", until: UNTIL });
    expect(r?.notLogged?.join()).toContain(`only ${new Date(SINCE).toISOString()} to ${new Date(UNTIL).toISOString()}`);
    expect(calls.find((c) => c.command === "FilterLogEventsCommand")?.input).toMatchObject({
      startTime: Date.parse(SINCE),
      endTime: Date.parse(UNTIL) + 120_000,
    });
    expect((await backendWith({}).b.searchEksAudit(query))?.notLogged?.join() ?? "").not.toContain("No `since`");
  });

  it("stops a call that never answers and keeps what it has read", async () => {
    vi.spyOn(AbortSignal, "timeout").mockImplementation(() => {
      const stop = new AbortController();
      setTimeout(() => stop.abort(), 20);
      return stop.signal;
    });
    const { b } = backendWith({});
    const never = (signal: AbortSignal) => new Promise((_, reject) => signal.addEventListener("abort", () => reject(new Error("aborted"))));
    const send = (first: Input | null) => async (c: { input: Input }, o: { abortSignal: AbortSignal }) =>
      c.input.nextToken || !first ? never(o.abortSignal) : first;
    const clients = b as unknown as Record<string, { send: unknown }>;
    clients.logs.send = send({ events: [auditLine(SINCE)], nextToken: "2" });
    clients.cloudtrail.send = send(null);
    const r = await b.searchEksAudit(query);
    clients.logs.send = send(null);
    expect((await b.searchEksAudit(query))?.coverage?.note).toContain("search limit was reached");
    vi.restoreAllMocks();
    expect(r?.matched).toBe(1);
    expect(r?.coverage?.note).toContain("search limit was reached");
    expect(r?.coverage?.note).toContain("could not be read from CloudTrail");
  });

  it("gives a host all parts of the answer", async () => {
    const controller = { ...auditLine(SINCE) };
    controller.message = controller.message.replace('"jo"', '"system:kube-scheduler"').replace("198.51.100.23", "172.16.6.10");
    const { b } = backendWith({ logs: () => ({ events: [auditLine(SINCE), auditLine(SINCE, "get"), controller] }) });
    const answer = await callTool(b, "eks_audit_search", { ...query, limit: 1 });
    expect(answer).toMatchObject({ available: true, matched: 2, count: 1, setAside: { routine: 1 }, coverage: { complete: false } });
    expect(answer.callers).toHaveLength(1);
    expect(answer.notLogged.join()).toContain("secrets were read");
    expect((await callTool(b, "eks_audit_search", { ...query, resource: " Secrets", verb: "GET" })).matched).toBe(1);
  });

  it("finds a session by its key in CloudTrail, also the call that issued the key", async () => {
    const event = (eventName: string, extra: object) => ({
      CloudTrailEvent: JSON.stringify({ eventName, eventTime: SINCE, eventSource: "x", userIdentity: {}, ...extra }),
    });
    const Events = [
      event("AssumeRole", { responseElements: { credentials: { accessKeyId: "ASIAEXAMPLE000000001" } } }),
      event("CreateAccessEntry", { userIdentity: { accessKeyId: "ASIAEXAMPLE000000001" } }),
      event("ListBuckets", {}),
    ];
    const { b } = backendWith({ cloudtrail: () => ({ Events }) });
    const found = await b.searchEvents({ contains: "ASIAEXAMPLE000000001", since: SINCE, until: UNTIL });
    expect(found.map((e) => e.eventName).sort()).toEqual(["AssumeRole", "CreateAccessEntry"]);
  });

  it("says when a large event is not complete, and keeps the events around it", async () => {
    const [first, second] = largeEvent("a", "2026-09-14T15:20:00Z");
    const next = { ...auditLine("2026-09-14T15:21:00Z"), logStreamName: first.logStreamName };
    for (const lines of [[first, next], [first, second, next], [second, next], [next, first]]) {
      const r = await backendWith({ logs: () => ({ events: [auditLine(SINCE), ...lines] }) }).b.searchEksAudit(query);
      expect(r?.matched).toBe(2);
      expect(r?.coverage?.note).toMatch(/not searched: 1\. The first one is from 2026-09-14T15:20:05/);
      const logs: Answer = (_c, { filterPattern }) => ({ events: String(filterPattern).startsWith("{") ? [] : lines });
      const secrets = await backendWith({ logs }).b.searchEksAudit({ ...query, resource: "secrets" });
      expect(secrets?.coverage?.note).toContain("not searched");
    }
    const again = largeEvent("b", "2026-09-14T15:22:00Z");
    const long = { ...next, message: next.message.replace('"jo"', `"${"j".repeat(400_000)}"`) };
    const r = await backendWith({ logs: () => ({ events: [first, long, first, ...again] }) }).b.searchEksAudit(query);
    expect(r?.events.map((e) => e.auditId)).toEqual(["2026-09-14T15:21:00Z-list", "b"]);
    expect(r?.coverage?.note).toContain("not searched: 2.");
  });

  it("says when the search for large events fails or does not finish", async () => {
    const slow = () => {
      vi.setSystemTime(Date.now() + 15_000);
      return { events: [], nextToken: "more" };
    };
    const refused = () => {
      throw new Error("Rate exceeded");
    };
    for (const largeOnly of [slow, refused]) {
      const logs: Answer = (_c, { filterPattern }) =>
        String(filterPattern).startsWith("%") ? largeOnly() : { events: [auditLine(SINCE)] };
      const r = await backendWith({ logs }).b.searchEksAudit({ ...query, verb: "list" });
      expect(r?.matched).toBe(1);
      expect(r?.coverage?.note).toContain("search for events larger than 1 MB did not finish");
    }
  });

  it("says why it can't read a log group of the Essentials class, and passes other errors on", async () => {
    const fail = (message: string) => () => {
      throw Object.assign(new Error(message), { name: "ValidationException" });
    };
    const essentials = backendWith({ logs: fail("This operation is only supported on the Standard log class.") });
    const answer = await callTool(essentials.b, "eks_audit_search", query);
    expect(answer).toMatchObject({ available: false, events: [] });
    expect(answer.note).toContain("CloudWatch Logs Insights");
    const other = backendWith({ logs: fail("Invalid filter pattern") });
    await expect(other.b.searchEksAudit(query)).rejects.toThrow("Invalid filter pattern");
  });

  it("does not take an event after the window for proof that the log was on", async () => {
    const { b } = backendWith({ logs: () => ({ events: [auditLine("2026-09-14T15:06:00Z")] }) });
    const r = await b.searchEksAudit({ ...query, until: "2026-09-14T15:05:00Z" });
    expect(r?.coverage?.note).toContain("no events from");
  });

  it("reports a window whose start has no event at all", async () => {
    const { b } = backendWith({ logs: () => ({ events: [] }) });
    const r = await b.searchEksAudit(query);
    expect(r?.matched).toBe(0);
    expect(r?.coverage?.note).toContain("no events from 2026-09-14T15:00:00.000Z");
  });

  it("does not name a time when the limit ends a search before the first match", async () => {
    const { b } = backendWith({
      logs: () => {
        vi.setSystemTime(Date.now() + 15_000);
        return { events: [], nextToken: "more" };
      },
    });
    expect((await b.searchEksAudit(query))?.coverage?.note).toContain("Search a shorter window");
  });

  it("says that changes of the log setting are not known beyond the event history", async () => {
    vi.setSystemTime(Date.parse("2027-01-15T00:00:00Z"));
    const { b } = backendWith({});
    expect((await b.searchEksAudit(query))?.coverage?.note).toContain("Changes to the log setting before 2026-10-17");
  });

  it("reports the time in which the audit log was switched off", async () => {
    const change = (eventTime: string, enabled: boolean) => ({
      CloudTrailEvent: JSON.stringify({
        eventTime,
        eventName: "UpdateClusterConfig",
        requestParameters: { name: "shop-prod", logging: logging(enabled) },
      }),
    });
    const { b, calls } = backendWith({
      cloudtrail: (_c, { NextToken }) =>
        NextToken
          ? { Events: [change("2026-09-14T15:20:00Z", false)] }
          : { Events: [change("2026-09-14T15:40:00Z", true)], NextToken: "2" },
    });
    const r = await b.searchEksAudit(query);
    expect(r?.coverage?.note).toContain("was off from 2026-09-14T15:20:00.000Z to 2026-09-14T15:40:00.000Z");
    expect(calls.find((c) => c.command === "LookupEventsCommand")?.input.LookupAttributes).toEqual([
      { AttributeKey: "EventName", AttributeValue: "UpdateClusterConfig" },
    ]);
    const off = backendWith({ eks: () => ({ cluster: { logging: logging(false) } }) }).b;
    expect((await off.searchEksAudit(query))?.coverage?.note).toContain("may have been off");
  });

  it("names the reason when there is no log group, and passes on a refusal", async () => {
    const fail = (name: string) => () => {
      throw Object.assign(new Error("not authorized to perform: logs:FilterLogEvents"), { name });
    };
    const noGroup = fail("ResourceNotFoundException");
    const answer = (eks?: Answer) => backendWith({ logs: noGroup, eks }).b.searchEksAudit(query);
    await expect(answer()).rejects.toThrow("may have been deleted");
    const off = () => ({ cluster: { logging: logging(false) } });
    await expect(answer(off)).rejects.toThrow("no change of it");
    await expect(backendWith({ logs: noGroup, eks: off, cloudtrail: fail("Throttled") }).b.searchEksAudit(query)).rejects.toThrow(
      "could not show since when",
    );
    await expect(answer(fail("AccessDeniedException"))).rejects.toThrow("setting of the cluster could not be read");
    const event = {
      eventTime: "2026-09-14T15:30:00Z",
      requestParameters: { name: "shop-prod", logging: logging(false) },
    };
    const cloudtrail = () => ({ Events: [{ CloudTrailEvent: JSON.stringify(event) }] });
    await expect(backendWith({ logs: noGroup, eks: off, cloudtrail }).b.searchEksAudit(query)).rejects.toThrow(
      "switched off at 2026-09-14T15:30:00Z",
    );
    await expect(answer(noGroup)).rejects.toThrow("No cluster of this name");
    await expect(
      backendWith({ logs: fail("AccessDeniedException") }).b.searchEksAudit(query),
    ).rejects.toThrow("logs:FilterLogEvents");
  });
});
