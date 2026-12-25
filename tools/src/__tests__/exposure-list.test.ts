import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { describe, it, expect, vi } from "vitest";
import { LocalBundleBackend } from "../backends/local-bundle.js";
import { judgeAll, type ExposureKind } from "../exposure.js";
import { EXPOSURE_KINDS } from "../exposure-kinds.js";
import { LISTS } from "./exposure-list-cases.js";
import { registerTools } from "../tools.js";
import { ANY, CLOSED, fail, LISTED, onStubs, UNKNOWN, type Answers, type Input } from "./exposure-stubs.js";

const listAll = async (kind: ExposureKind, answers: Answers, after?: string) => {
  const { value, calls } = await onStubs(answers, (backend) => backend.allExposureFacts(kind, after));
  return { result: judgeAll(kind, value), calls };
};
const failing = new Proxy({} as Answers, { get: () => fail("AccessDeniedException") });
/** Lists the resources, and keeps the first request of each command. The checks that follow are refused. */
const listed = async (kind: ExposureKind) => {
  const first = new Map<string, Input>();
  const answerOf = (own: Answers, key: string) => (i: Input) => {
    if (!first.has(key)) first.set(key, { ...i });
    return (own[key] ?? fail("AccessDeniedException"))(i);
  };
  return { ...(await listAll(kind, new Proxy(LISTS[kind].answers, { get: answerOf }))), first };
};
const snapshots = (ids: string[], shared: (id: string) => object[]): Answers => ({
  DescribeSnapshots: () => ({ Snapshots: ids.map((SnapshotId) => ({ SnapshotId })) }),
  DescribeSnapshotAttribute: (i) => ({ CreateVolumePermissions: shared(i.SnapshotId as string) }),
  GetSnapshotBlockPublicAccessState: () => ({ State: "unblocked" }),
});
const numbered = (n: number) => Array.from({ length: n }, (_, i) => `snap-${i}example`);

describe("exposure_check without an ID", () => {
  it.each([...EXPOSURE_KINDS])("finds the resources on all pages: %s", async (kind) => {
    const { result } = await listed(kind);
    expect(result.notListed).toEqual([]);
    expect(result.resources.map((r) => r.id).sort()).toEqual([...LISTS[kind].ids].sort());
    // The checks were refused, so none of them is closed.
    expect(result.notExposed).toEqual([]);
  });

  // A paginator of the SDK writes its marker into the input that it gets.
  it.each([...EXPOSURE_KINDS])("starts each list at its first page: %s", async (kind) => {
    const { first } = await listed(kind);
    for (const [command, input] of first) {
      expect(Object.keys(input).filter((k) => /token|marker/i.test(k) && input[k] !== undefined), command).toEqual([]);
    }
  });

  it.each([...EXPOSURE_KINDS])("says which list call was refused: %s", async (kind) => {
    const { result } = await listAll(kind, failing);
    expect(result.total).toBe(0);
    expect(result.note).toContain("not complete");
    for (const n of result.notListed) expect(n).toMatchObject({ action: expect.stringMatching(/^[a-z0-9-]+:[A-Z]/), reason: "AccessDeniedException" });
    expect(result.notListed.length).toBeGreaterThan(0);
  });

  it("puts the worst first, in short rows, and names those that are not exposed", async () => {
    const share: Record<string, object[]> = { a: [], b: [{ UserId: "444455556666" }], c: [{ Group: "all" }] };
    const { result } = await listAll("ebs-snapshot", snapshots(["a", "b", "c"], (id) => share[id]));
    expect(result.resources).toEqual([
      { id: "c", verdict: "shared with everyone" },
      { id: "b", verdict: "shared with listed accounts", accounts: ["444455556666"] },
    ]);
    expect(result.notExposed).toEqual(["a"]);
    expect(result).not.toHaveProperty("note");
  });

  it("stops at 200 and counts the rest", async () => {
    const { result } = await listAll("ebs-snapshot", snapshots(numbered(230), () => []));
    expect(result).toMatchObject({ total: 230, note: expect.stringContaining("More resources are left") });
    expect(result.notReached).toHaveLength(30);
    expect(result.next).toBe([...numbered(230)].sort()[199]);
    expect(result.notExposed).toHaveLength(200);
  });

  /**
   * Repeats the call with `after` until an answer has no `next`. With `readsInTime`, the first call
   * reaches its time limit after that many reads.
   */
  const goOn = async (ids: string[], readsInTime = Infinity) => {
    const pages: string[][] = [];
    let after: string | undefined;
    do {
      const limit = new AbortController();
      const timeout = vi.spyOn(AbortSignal, "timeout").mockReturnValue(limit.signal);
      let reads = 0;
      const answers = snapshots(ids, () => {
        if (!pages.length && ++reads > readsInTime) limit.abort();
        return [];
      });
      const { result } = await listAll("ebs-snapshot", answers, after).finally(() => timeout.mockRestore());
      pages.push(result.notExposed);
      after = result.next;
      expect(result.note ?? "").toMatch(after ? /`after` set to `next`/ : /^$/);
    } while (after && pages.length < 20);
    return pages;
  };

  it("reaches each of 450 resources once in three calls", async () => {
    const pages = await goOn(numbered(450).reverse());
    expect(pages.map((p) => p.length)).toEqual([200, 200, 50]);
    expect(pages.flat().sort()).toEqual(numbered(450).sort());
  });

  it("loses no resource to the time limit", async () => {
    const pages = await goOn(numbered(300), 20);
    expect(pages[0].length).toBeLessThan(21);
    expect(new Set(pages.flat())).toEqual(new Set(numbered(300)));
  });

  it("names no resource to go on with when the time ended before the first check", async () => {
    const limit = new AbortController();
    const timeout = vi.spyOn(AbortSignal, "timeout").mockReturnValue(limit.signal);
    const answers = snapshots(numbered(20), () => {
      limit.abort();
      return [];
    });
    const { result } = await listAll("ebs-snapshot", answers).finally(() => timeout.mockRestore());
    expect(result).not.toHaveProperty("next");
    expect(result.note).toContain("visibility gap");
    expect(result.notReached).toHaveLength(20);
  });

  it("counts those that the time did not reach, and calls none of them unknown", async () => {
    const limit = new AbortController();
    const timeout = vi.spyOn(AbortSignal, "timeout").mockReturnValue(limit.signal);
    let reads = 0;
    const answers = snapshots(numbered(50), () => {
      if (++reads > 20) limit.abort();
      return [];
    });
    const { result } = await listAll("ebs-snapshot", answers).finally(() => timeout.mockRestore());
    expect(result.resources).toEqual([]);
    expect(result.notExposed.length).toBeLessThan(21);
    expect(result.notReached.length).toBe(50 - result.notExposed.length);
  });

  it("does not call an account clean when no analyzer watches it", async () => {
    const { result } = await listAll("resource-policy", { ListAnalyzers: () => ({ analyzers: [{ status: "ACTIVE", type: "ACCOUNT_UNUSED_ACCESS", arn: "a" }] }), ListFindings: () => ({}) });
    expect(result.notListed[0].reason).toBe("NoActiveExternalAccessAnalyzer");
  });

  it("keeps a row for one that is not exposed when there is more to say", async () => {
    const stopped = { InstanceId: "i-a", State: { Name: "stopped" } };
    const { result } = await listAll("ec2-instance", { DescribeInstances: () => ({ Reservations: [{ Instances: [stopped] }] }) });
    expect(result.resources).toMatchObject([{ id: "i-a", verdict: CLOSED, note: expect.stringContaining("may have had one before") }]);
    expect(result.notExposed).toEqual([]);
  });

  it("leaves the owner of an interface to its own check when it is not exposed", async () => {
    const { result } = await listAll("network-interface", { DescribeNetworkInterfaces: () => ({ NetworkInterfaces: [{ NetworkInterfaceId: "eni-a", InterfaceType: "lambda" }] }) });
    expect(result.resources).toEqual([]);
    expect(result.notExposed).toEqual(["eni-a"]);
    const { result: open } = await listed("network-interface");
    expect(open.resources[0].note).toContain("belongs to");
  });

  it("says in the row why a setting that was read can't be judged", async () => {
    const zone = { ListHostedZonesByName: () => ({ HostedZones: [{ Id: "/hostedzone/Z1", Name: "example.com." }] }) };
    const { result } = await listAll("dns-record", { ...LISTS["dns-record"].answers, ...zone });
    expect(result.resources[0].notRead?.[0]).toContain("in the public zone Z1");
  });

  it("leaves out instances that are terminated", async () => {
    const Instances = [{ InstanceId: "i-old", State: { Name: "terminated" } }, { InstanceId: "i-a", State: { Name: "running" } }];
    const { result } = await listAll("ec2-instance", { DescribeInstances: () => ({ Reservations: [{ Instances }] }) });
    expect(result.total).toBe(1);
  });

  it("names the Region of the events in a row", async () => {
    const { result } = await listed("cloudfront-distribution");
    expect(result.resources[0]).toMatchObject({ id: "EA", eventsRegion: "us-east-1" });
  });

  it("keeps the names of the other zones when one zone fails", async () => {
    const zones = [{ Id: "/hostedzone/Z1" }, { Id: "/hostedzone/Z2" }];
    const { result } = await listAll("dns-record", {
      ListHostedZones: () => ({ HostedZones: zones }),
      ListHostedZonesByName: () => ({ HostedZones: [] }),
      ListResourceRecordSets: (i) => {
        if (i.HostedZoneId === "/hostedzone/Z1") throw Object.assign(new Error("slow down"), { name: "Throttling" });
        return { ResourceRecordSets: [{ Name: "www.example.com.", Type: "A" }] };
      },
    });
    expect(result.resources.map((r) => r.id)).toEqual(["www.example.com"]);
    expect(result.notListed).toHaveLength(1);
  });

  it("takes `after` from the host", async () => {
    const backend = new LocalBundleBackend("example");
    const list = vi.fn(async () => ({ total: 0, checked: [], notReached: [], missing: [] }));
    const server = new McpServer({ name: "tools", version: "0" });
    registerTools(server, Object.assign(backend, { allExposureFacts: list }));
    const host = new Client({ name: "host", version: "0" });
    const [a, b] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(a), host.connect(b)]);
    await host.callTool({ name: "exposure_check", arguments: { kind: "ami", after: "ami-0example" } });
    expect(list).toHaveBeenCalledWith("ami", "ami-0example");
  });

  it("puts the resources of all list calls into one order", async () => {
    const LoadBalancers = Array.from({ length: 200 }, (_, i) => ({ LoadBalancerArn: `arn:${i}` }));
    const LoadBalancerDescriptions = [{ LoadBalancerName: "a-classic" }, { LoadBalancerName: "z-classic" }];
    const { result } = await listAll("load-balancer", {
      DescribeLoadBalancers: (i) => (i.LoadBalancerArns ? {} : { LoadBalancers }),
      ClassicDescribeLoadBalancers: (i) => (i.LoadBalancerNames ? {} : { LoadBalancerDescriptions }),
    });
    expect(result.resources.map((r) => r.id)).toContain("a-classic");
    expect(result.notReached).toEqual(["arn:99", "z-classic"]);
  });

  it("stops listing at the time limit, and names what it did not call", async () => {
    const limit = new AbortController();
    const timeout = vi.spyOn(AbortSignal, "timeout").mockReturnValue(limit.signal);
    const { result } = await listAll("dns-record", {
      ListHostedZones: () => ({ HostedZones: Array.from({ length: 50 }, (_, i) => ({ Id: `/hostedzone/Z${i}` })) }),
      ListResourceRecordSets: () => {
        limit.abort();
        throw Object.assign(new Error("example"), { name: "AbortError" });
      },
    }).finally(() => timeout.mockRestore());
    expect(result.notListed.map((n) => n.reason)).toEqual(["AbortError", "not called, because the time was over"]);
  });

  it("names a list call that the time limit left out after one that worked", async () => {
    const limit = new AbortController();
    const timeout = vi.spyOn(AbortSignal, "timeout").mockReturnValue(limit.signal);
    const answers: Answers = { DescribeLoadBalancers: () => (limit.abort(), {}) };
    const { result } = await listAll("load-balancer", answers).finally(() => timeout.mockRestore());
    expect(result).toMatchObject({ total: 0, note: expect.stringContaining("not complete"), notListed: [{ call: "elasticloadbalancing:DescribeLoadBalancers" }] });
  });

  it.each<[ExposureKind, object]>([
    ["ec2-instance", { MaxResults: 1000, IncludeManagedResources: true }],
    ["network-interface", { MaxResults: 1000, IncludeManagedResources: true }],
    ["ebs-snapshot", { MaxResults: 1000, OwnerIds: ["self"] }],
    ["ami", { Owners: ["self"], IncludeDisabled: true }],
    ["rds-snapshot", { SnapshotType: "manual" }],
    ["ssm-document", { Filters: [{ Key: "Owner", Values: ["Self"] }] }],
  ])("asks for all own resources, and Amazon EC2 for pages: %s", async (kind, input) => {
    expect((await listed(kind)).calls[0].input).toMatchObject(input);
  });

  it("shows in a row who gets an answer, three openings, and what was not read", () => {
    const openings = Array.from({ length: 60 }, (_, i) => ({ protocol: "tcp", fromPort: 443, toPort: 443, source: `198.51.100.${i}/32` }));
    const findings = { value: [{ step: "policy", verdict: LISTED, detail: "", openings } as const], missing: [{ call: "example", reason: "Throttling" }] };
    const { resources } = judgeAll("ec2-instance", { total: 1, checked: [{ kind: "ec2-instance", id: "i-a", readAt: null, findings }], notReached: [], missing: [] });
    const shown = [0, 1, 2].map((i) => `tcp 443 from 198.51.100.${i}/32`);
    expect(resources).toEqual([
      { id: "i-a", verdict: UNKNOWN, access: "the application decides", openings: [...shown, "and 47 more"], moreOpenings: 10, notRead: ["example: Throttling"] },
    ]);
  });

  it("reads a setting that all resources share once", async () => {
    const own = snapshots(numbered(20), () => [{ Group: "all" }]);
    const { calls } = await listAll("ebs-snapshot", own);
    expect(calls.filter((c) => c.command === "GetSnapshotBlockPublicAccessState")).toHaveLength(1);
  });

  it("tries a shared read again after it failed", async () => {
    let calls = 0;
    const own = snapshots(numbered(20), () => [{ Group: "all" }]);
    const GetSnapshotBlockPublicAccessState = () => (++calls > 1 ? { State: "unblocked" } : fail("RequestLimitExceeded")({}));
    const { result } = await listAll("ebs-snapshot", { ...own, GetSnapshotBlockPublicAccessState });
    const verdicts = new Set(result.resources.map((r) => r.verdict));
    expect(verdicts).toEqual(new Set(["shared with everyone", UNKNOWN]));
  });

  it("keeps the verdicts of a check with an ID", async () => {
    const answers = { ...LISTS["app-runner-service"].answers, DescribeService: () => ({ Service: { Status: "RUNNING", NetworkConfiguration: { IngressConfiguration: { IsPubliclyAccessible: true } } } }) };
    const { result } = await listAll("app-runner-service", answers);
    expect(new Set(result.resources.map((r) => r.verdict))).toEqual(new Set([ANY]));
    expect([UNKNOWN, CLOSED]).not.toContain(result.resources[0].verdict);
  });
});
