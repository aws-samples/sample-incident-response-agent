import { describe, it, expect } from "vitest";
import {
  judgeExposure,
  type AclRule,
  type Fact,
  type NetworkPath,
  type Opening,
  type Verdict,
} from "../exposure.js";
import { coversInternet } from "../ip.js";

const ANY: Verdict = "reachable from any address";
const LISTED: Verdict = "reachable from listed ranges";
const CLOSED: Verdict = "not exposed";
const UNKNOWN: Verdict = "unknown";

const is = <T>(value: T): Fact<T> => ({ value });
const refused = (action: string): { notRead: { call: string; action: string; reason: string } } => ({
  notRead: { call: action, action, reason: "UnauthorizedOperation" },
});
const open = (source: string, port = 443): Opening => ({ protocol: "tcp", fromPort: port, toPort: port, source });
const rule = (number: number, allow: boolean, source = "0.0.0.0/0", over: Partial<AclRule> = {}): AclRule => ({
  number,
  allow,
  protocol: "all",
  fromPort: 0,
  toPort: 65535,
  source,
  ...over,
});

const all = (source = "0.0.0.0/0"): Opening => ({ protocol: "all", fromPort: 0, toPort: 65535, source });
const ports: Opening = { ...open("0.0.0.0/0", 80), toPort: 443 };

/** A network path that is open to everybody, with the given changes applied. */
const path = (over: Partial<NetworkPath> = {}): NetworkPath => ({
  via: "subnet-0example",
  family: 4,
  internetRoute: is(true),
  blockPublicAccess: is(false),
  openings: is([open("0.0.0.0/0")]),
  filter: "sg-0example",
  networkAcl: is([rule(100, true)]),
  ...over,
});
const balancer = (...paths: NetworkPath[]) =>
  judgeExposure({ kind: "load-balancer", id: "web", readAt: null, paths: is(paths) });

describe("exposure of an EKS endpoint", () => {
  const endpoint = (publicAccess: boolean | undefined, cidrs?: string[]) =>
    judgeExposure({
      kind: "eks-endpoint",
      id: "shop-prod",
      readAt: "2026-09-14T15:00:00Z",
      endpoint: is({ publicAccess, cidrs }),
    });

  it.each<[string, boolean | undefined, string[] | undefined, Verdict]>([
    ["public access off, whatever the list says", false, ["0.0.0.0/0"], CLOSED],
    ["any address", true, ["0.0.0.0/0"], ANY],
    ["a value that is not a range", true, ["203.0.113.0/24", "office"], UNKNOWN],
    ["a range with a broken prefix", true, ["203.0.113.0/x"], UNKNOWN],
    ["a range with a prefix that is too long", true, ["203.0.113.0/33"], UNKNOWN],
    ["two halves of the address space", true, ["0.0.0.0/1", "128.0.0.0/1"], ANY],
    ["any IPv6 address only", true, ["::/0", "198.51.100.0/24"], ANY],
    ["one half", true, ["0.0.0.0/1"], LISTED],
    ["everything but multicast and reserved ranges", true, ["0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/3"], ANY],
    ["a list", true, ["198.51.100.7/32", "10.0.0.0/8"], LISTED],
    ["private ranges only", true, ["10.0.0.0/8"], CLOSED],
    ["shared address space only", true, ["100.64.0.0/10", "192.168.0.0/16"], CLOSED],
    ["ranges inside a network only", true, ["127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12"], CLOSED],
    ...["1.0.0.0/8", "11.0.0.0/8", "100.63.0.0/16", "126.0.0.0/8", "172.15.0.0/16", "100.128.0.0/16", "169.255.0.0/16", "172.32.0.0/16", "192.169.0.0/16", "2000::/4"].map(
      (range): [string, boolean, string[], Verdict] => [`the public range ${range}`, true, [range], LISTED],
    ),
    ["two halves in the other order", true, ["128.0.0.0/1", "0.0.0.0/1"], ANY],
    ["an empty list", true, [], UNKNOWN],
    ["a missing list", true, undefined, UNKNOWN],
    ["a missing setting", undefined, ["198.51.100.7/32"], UNKNOWN],
  ])("%s", (_name, publicAccess, cidrs, verdict) => {
    expect(endpoint(publicAccess, cidrs).verdict).toBe(verdict);
  });

  it("lists the public ranges, the time of the read, and the events that date a change", () => {
    const r = endpoint(true, ["198.51.100.7/32", "10.0.0.0/8"]);
    expect(r.openings.map((o) => o.source)).toEqual(["198.51.100.7/32"]);
    expect(r.readAt).toBe("2026-09-14T15:00:00Z");
    expect(r.changeEvents).toContain("UpdateClusterConfig");
  });

  it("names the permission that was missing", () => {
    const r = judgeExposure({ kind: "eks-endpoint", id: "x", readAt: null, endpoint: refused("eks:DescribeCluster") });
    expect(r.verdict).toBe(UNKNOWN);
    expect(r.notRead[0].action).toBe("eks:DescribeCluster");
  });
});

describe("exposure through a VPC", () => {
  it.each<[string, Partial<NetworkPath>, Verdict]>([
    ["everything open", {}, ANY],
    ["a security group with a list", { openings: is([open("198.51.100.0/24")]) }, LISTED],
    ["two halves on the same port", { openings: is([open("0.0.0.0/1"), open("128.0.0.0/1")]) }, ANY],
    ["two halves on different ports", { openings: is([open("0.0.0.0/1", 22), open("128.0.0.0/1")]) }, LISTED],
    [
      "two halves on port ranges that overlap",
      { openings: is([{ ...open("0.0.0.0/1", 80), toPort: 100 }, { ...open("128.0.0.0/1", 90), toPort: 110 }]) },
      ANY,
    ],
    ["a group for private ranges only", { openings: is([open("10.0.0.0/8")]) }, CLOSED],
    ["a group without rules", { openings: is([]) }, CLOSED],
    ["an IPv4 address written as IPv6", { family: 6, openings: is([open("::ffff:198.51.100.7/128")]), networkAcl: is([rule(100, true, "::/0")]) }, CLOSED],
    ["an IPv6 rule and no IPv6 address", { openings: is([open("::/0")]) }, CLOSED],
    ["an IPv6 rule and an IPv6 address", { family: 6, openings: is([open("::/0")]), networkAcl: is([rule(100, true, "::/0")]) }, ANY],
    ["no route to an internet gateway", { internetRoute: is(false) }, CLOSED],
    ["VPC Block Public Access", { blockPublicAccess: is(true) }, CLOSED],
    ["a network ACL without an allow rule", { networkAcl: is([]) }, CLOSED],
    ["a network ACL that denies first", { networkAcl: is([rule(200, true), rule(100, false)]) }, CLOSED],
    ["a network ACL that allows first", { networkAcl: is([rule(100, true), rule(200, false)]) }, ANY],
    ["a network ACL for another port", { networkAcl: is([rule(100, true, "0.0.0.0/0", { protocol: "tcp", fromPort: 22, toPort: 22 })]) }, CLOSED],
    ["a network ACL with a list", { networkAcl: is([rule(100, true, "198.51.100.0/24")]) }, LISTED],
    ["a network ACL that denies one range", { networkAcl: is([rule(90, false, "203.0.113.0/24"), rule(100, true)]) }, ANY],
    ["routes not read", { internetRoute: refused("ec2:DescribeRouteTables") }, UNKNOWN],
    ["groups not read", { openings: refused("ec2:DescribeSecurityGroups") }, UNKNOWN],
    ["network ACL not read", { networkAcl: refused("ec2:DescribeNetworkAcls") }, UNKNOWN],
    ["routes not read, and a group for private ranges", { internetRoute: refused("ec2:DescribeRouteTables"), openings: is([open("10.0.0.0/8")]) }, UNKNOWN],
    ["half on one port and half on all traffic", { openings: is([open("0.0.0.0/1"), all("128.0.0.0/1")]) }, ANY],
    ["half on tcp and half on udp", { openings: is([open("0.0.0.0/1"), { ...open("128.0.0.0/1"), protocol: "udp" }]) }, LISTED],
    ["a network ACL that denies udp first", { networkAcl: is([rule(90, false, "0.0.0.0/0", { protocol: "udp" }), rule(100, true)]) }, ANY],
    ["a network ACL that denies IPv6 first", { networkAcl: is([rule(90, false, "::/0"), rule(100, true)]) }, ANY],
    ["a network ACL for other ranges than the group", { openings: is([open("203.0.113.0/24")]), networkAcl: is([rule(100, true, "198.51.100.0/24")]) }, CLOSED],
    ["a network ACL for the single address of the group", { openings: is([open("203.0.113.7/32")]), networkAcl: is([rule(100, true, "203.0.113.7/32")]) }, LISTED],
    ["a network ACL for private ranges", { networkAcl: is([rule(100, true, "10.0.0.0/8")]) }, CLOSED],
    ["a network ACL for the ports above", { networkAcl: is([rule(100, true, "0.0.0.0/0", { protocol: "tcp", fromPort: 1024 })]) }, CLOSED],
    ["a group for all traffic and a network ACL that denies tcp", { openings: is([all()]), networkAcl: is([rule(90, false, "0.0.0.0/0", { protocol: "tcp" }), rule(100, true)]) }, ANY],
    ["a network ACL that denies the upper ports", { openings: is([ports]), networkAcl: is([rule(90, false, "0.0.0.0/0", { protocol: "tcp", fromPort: 100, toPort: 443 }), rule(100, true)]) }, ANY],
    ["a network ACL that denies the lower ports", { openings: is([ports]), networkAcl: is([rule(90, false, "0.0.0.0/0", { protocol: "tcp", toPort: 100 }), rule(100, true)]) }, ANY],
    ["an IPv6 route through a firewall", { family: 6, internetRoute: { notRead: { call: "route", reason: "x" } }, openings: is([open("::/0")]), networkAcl: is([rule(100, true, "::/0")]) }, UNKNOWN],
    ["routes not read, but blocked elsewhere", { internetRoute: refused("ec2:DescribeRouteTables"), openings: is([]) }, CLOSED],
  ])("%s", (_name, over, verdict) => {
    const r = balancer(path(over));
    expect(r.verdict).toBe(verdict);
    const missing = Object.values(over).filter((v) => typeof v === "object" && "notRead" in v);
    expect(r.notRead).toHaveLength(missing.length);
  });

  it("is unknown when a rule that can't be read could let more in", () => {
    const { notRead } = refused("ec2:GetManagedPrefixListEntries");
    const partly = (...known: Opening[]) => balancer(path({ openings: { value: known, missing: [notRead] } }));
    expect(partly().verdict).toBe(UNKNOWN);
    expect(partly(open("198.51.100.0/24")).verdict).toBe(UNKNOWN);
    expect(partly(open("0.0.0.0/0")).verdict).toBe(ANY);
  });

  it("names the protocol and ports that pass both the group and the network ACL", () => {
    const networkAcl = is([rule(100, true, "0.0.0.0/0", { protocol: "tcp", fromPort: 443, toPort: 443 })]);
    for (const o of [all(), { ...open("0.0.0.0/0", 0), toPort: 65535 }]) {
      expect(balancer(path({ openings: is([o]), networkAcl })).openings).toEqual([open("0.0.0.0/0")]);
    }
  });

  it("judges thousands of openings in a moment", () => {
    const many = Array.from({ length: 200 }, (_, i) => `198.51.${i}.0/24`).flatMap((s) => Array.from({ length: 50 }, (_, p) => open(s, p)));
    const start = Date.now();
    expect(balancer(path({ openings: is(many) })).verdict).toBe(LISTED);
    expect(balancer(path({ openings: is([...many, open("0.0.0.0/0")]) })).verdict).toBe(ANY);
    expect(Date.now() - start).toBeLessThan(3000);
  });

  it("applies a network ACL rule for all traffic to every port", () => {
    const allTraffic = rule(100, true, "0.0.0.0/0", { toPort: 0 });
    expect(balancer(path({ networkAcl: is([allTraffic]) })).verdict).toBe(ANY);
  });

  it("lets the most open path decide, and unknown wins over a list", () => {
    const closed = path({ internetRoute: is(false) });
    const listed = path({ openings: is([open("198.51.100.0/24")]) });
    const unread = path({ networkAcl: refused("ec2:DescribeNetworkAcls") });
    expect(balancer(closed, path(), unread).verdict).toBe(ANY);
    expect(balancer(closed, listed, unread).verdict).toBe(UNKNOWN);
    expect(balancer(closed, listed).verdict).toBe(LISTED);
    const half = (source: string) => path({ openings: is([open(source)]) });
    expect(balancer(half("0.0.0.0/1"), half("128.0.0.0/1")).verdict).toBe(ANY);
    expect(balancer(closed).verdict).toBe(CLOSED);
  });

  it("calls a step open for everybody, and limited for a list", () => {
    const results = (source: string) => balancer(path({ openings: is([open(source)]) })).paths[0].steps.map((s) => s.result);
    expect(results("0.0.0.0/0")).toEqual(["open", "open", "open", "open"]);
    expect(results("198.51.100.0/24")).toEqual(["open", "open", "limited", "limited"]);
  });

  it("names the step that blocks and what was not looked at", () => {
    const r = balancer(path({ blockPublicAccess: is(true) }));
    expect(r.paths[0].steps.filter((s) => s.result === "blocked").map((s) => s.step)).toEqual([
      "VPC Block Public Access",
    ]);
    expect(r.openings).toEqual([]);
    expect(r.notChecked.join()).toContain("peering");
  });

  it("is not exposed without a public address, and unknown without any path read", () => {
    const facts = { kind: "ec2-instance", id: "i-0example", readAt: null } as const;
    expect(judgeExposure({ ...facts, noPublicAddress: "no public address" }).verdict).toBe(CLOSED);
    expect(judgeExposure({ ...facts, paths: refused("ec2:DescribeInstances") }).verdict).toBe(UNKNOWN);
    expect(judgeExposure({ ...facts, paths: is([]) }).verdict).toBe(UNKNOWN);
  });
});

it("does not count a network ACL as a second lock when the groups let nothing in", () => {
  const { paths } = balancer(path({ openings: is([]) }));
  expect(paths[0].steps.map((s) => s.result)).toEqual(["open", "open", "blocked", "open"]);
});

it("sees that ranges cover the internet when one more lies behind it", () => {
  expect(coversInternet(["2000::/3", "fc00::/7"], 6)).toBe(true);
  expect(coversInternet(["2000::/4", "fc00::/7"], 6)).toBe(false);
});

describe("an answer from findings", () => {
  const judge = (over: object) => judgeExposure({ kind: "ec2-instance", id: "x", readAt: null, ...over });
  const finding = (verdict: Verdict, over: object = {}) => ({ step: "policy", verdict, detail: "", ...over });

  it.each<[Verdict, string]>([
    [ANY, "open"],
    ["shared with everyone", "open"],
    [UNKNOWN, "not read"],
    [LISTED, "limited"],
    ["shared with listed accounts", "limited"],
    [CLOSED, "blocked"],
  ])("with the verdict %s has a step that is %s, and names callers unless it is closed", (verdict, step) => {
    const r = judge({ findings: is([finding(verdict)]) });
    expect(r.paths[0].steps[0].result).toBe(step);
    expect("access" in r).toBe(verdict !== CLOSED);
  });

  it("is unknown when a read failed beside a setting that is closed", () => {
    expect(judge({ paths: refused("ec2:DescribeInstances"), findings: is([finding(CLOSED)]) }).verdict).toBe(UNKNOWN);
  });

  it("does not say that nobody gets an answer when another way in is open", () => {
    const nobody = finding(ANY, { access: { who: "nobody", reason: "" } });
    const lambda = (...findings: object[]) => judge({ kind: "lambda-function", findings: is(findings) }).access?.who;
    expect(lambda(nobody)).toBe("nobody");
    expect(lambda(nobody, finding("shared with everyone"))).toBeUndefined();
    expect(lambda(nobody, finding(LISTED, { access: { who: "anyone", reason: "" } }))).toBe("anyone");
  });

  it("names 50 openings and 50 failed reads, and counts the rest", () => {
    const openings = Array.from({ length: 60 }, (_, i) => open(`198.51.100.${i}/32`));
    const missing = openings.map((o) => ({ call: o.source, reason: "Throttling" }));
    const result = judge({ findings: { ...is([finding(LISTED, { openings })]), missing } });
    expect([result.openings.length, result.moreOpenings, result.notRead.length, result.moreNotRead]).toEqual([50, 10, 50, 10]);
  });
});

it("puts the broadest opening first, so that a cut leaves out the narrow ones", () => {
  const openings = [...Array.from({ length: 60 }, (_, i) => open(`198.51.100.${i}/32`)), open("0.0.0.0/0", 22), all()];
  const result = balancer(path({ openings: is(openings) }));
  expect(result.openings.slice(0, 2)).toEqual([all(), open("0.0.0.0/0", 22)]);
  expect(result.paths[0].steps.find((s) => s.step === "security groups")?.detail).toContain("sg-0example: all traffic from 0.0.0.0/0, tcp 22 from 0.0.0.0/0, ");
});
