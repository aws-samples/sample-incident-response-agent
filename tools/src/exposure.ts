/**
 * Decides whether a resource could be reached from the internet, or is shared outside its account.
 *
 * judgeExposure() evaluates network paths and public endpoints. For data and services, the code
 * that reads the resource evaluates each step. The most open result becomes the verdict, so the
 * agent doesn't have to work it out. A failed read is listed in the answer and never counts as "not
 * exposed".
 */

import { ACCESS, CHANGE_EVENTS, NOT_CHECKED, type Access, type ExposureKind } from "./exposure-kinds.js";
import { contains, coversInternet, familyOf, hasPublicAddress, overlaps, within } from "./ip.js";
import { throughWebAcl, type WebAcl } from "./waf.js";

export type { Access, ExposureKind } from "./exposure-kinds.js";

/**
 * A fact that the verdict needs and that is missing, because a read failed or this tool doesn't
 * follow that step.
 */
export interface NotRead {
  call: string;
  action?: string; // IAM action, when a read was refused or failed
  reason: string; // error name, or why it is not followed
}

/** A value, or the read that should have returned it. */
export type Fact<T> = { value: T } | { notRead: NotRead };

/** Traffic that a filter lets in. Protocol "all" covers every protocol and port. */
export interface Opening {
  protocol: string; // tcp | udp | icmp | all | an IP protocol number
  fromPort: number;
  toPort: number;
  source: string; // CIDR, or the ID of a security group
}

/** A list, and the reads that failed and could add more to it. */
export type Partly<T> = Fact<T> & { missing?: NotRead[] };

/** What a filter lets in. */
export type Openings = Partly<Opening[]>;

export interface AclRule extends Opening {
  number: number;
  allow: boolean;
}

/** An inbound path: one address family on one network interface or in one load balancer subnet. */
export interface NetworkPath {
  via: string;
  family: 4 | 6;
  /**
   * The route table sends internet traffic to an internet gateway. A missing fact without an IAM
   * action is a hop that this tool doesn't follow.
   */
  internetRoute: Fact<boolean>;
  /** VPC Block Public Access stops inbound traffic here, exclusions considered. */
  blockPublicAccess: Fact<boolean>;
  /** What the security groups let in, and which resource they belong to. */
  openings: Openings;
  filter: string;
  /** Inbound rules of the network ACL. */
  networkAcl: Fact<AclRule[]>;
  /** Application Load Balancers only. Null when none is attached. */
  webAcl?: Fact<WebAcl | null>;
}

/** The result for one setting or policy, for kinds that have no network path. */
export interface Finding {
  step: string;
  verdict: Verdict;
  detail: string;
  /**
   * The ports and sources that the service itself lets in. A source can also be a name that AWS
   * gives to its own ranges.
   */
  openings?: Opening[];
  /** Accounts and organizations that the resource is shared with. */
  accounts?: string[];
  /** Where it differs from the rule for the kind. */
  access?: Access;
}

export interface ExposureFacts {
  kind: ExposureKind;
  id: string;
  /** When the configuration was read. Null when an evidence bundle does not say. */
  readAt: string | null;
  /** What the state of the resource means for the verdict, when it is not in normal use. */
  note?: string;
  /** eks-endpoint only. */
  endpoint?: Fact<{ publicAccess?: boolean; cidrs?: string[] }>;
  /** Where it differs from the rule for the kind. */
  access?: Access;
  /** Other kinds: the reason why there is no inbound path, or the inbound paths. */
  noPublicAddress?: string;
  paths?: Partly<NetworkPath[]>;
  findings?: Partly<Finding[]>;
  /** Region whose CloudTrail records the changes, when it is not the Region of the server. */
  eventsRegion?: string;
  /** eks-endpoint only: load balancers tagged with the cluster name. They need their own check. */
  loadBalancers?: Partly<string[]>;
}

export interface ListedFacts {
  /** How many resources the list calls returned. */
  total: number;
  checked: ExposureFacts[];
  /** IDs beyond the limit or the time. */
  notReached: string[];
  /**
   * The ID to pass as `after` in the next call. Undefined if nothing is left, or if no check
   * finished in time.
   */
  next?: string;
  /** List calls that failed. More resources can exist. */
  missing: NotRead[];
}

/** The first one that applies decides. */
const VERDICTS = [
  "reachable from any address",
  "shared with everyone",
  "unknown",
  "reachable from listed ranges",
  "shared with listed accounts",
  "not exposed",
] as const;
export type Verdict = (typeof VERDICTS)[number];

export interface ExposureStep {
  step: string;
  result: "open" | "limited" | "blocked" | "not read";
  detail: string;
}

export interface ExposureResult {
  verdict: Verdict;
  /** Left out when nothing is open. */
  access?: Access;
  /** Accounts and organizations that the resource is shared with. The tool can't tell which ones are yours. */
  accounts?: string[];
  note?: string;
  readAt: string | null;
  /** Up to 50 public sources and the ports they can reach, the broadest first. */
  openings: Opening[];
  moreOpenings?: number;
  paths: { via: string; steps: ExposureStep[] }[];
  notRead: NotRead[];
  moreNotRead?: number;
  notChecked: string[];
  /** CloudTrail events that can date a change of this configuration. */
  changeEvents: string[];
  eventsRegion?: string;
  loadBalancers?: string[];
}

/** From the most open to the most closed. If several apply, the first one counts. */
const WHO: Access["who"][] = ["anyone", "unknown", "the application decides", "callers with credentials", "nobody"];

const value = <T>(fact: Fact<T> | undefined): T | undefined =>
  fact && "value" in fact ? fact.value : undefined;

const portsOf = (o: Opening) =>
  o.protocol === "all" ? "all traffic" : `${o.protocol} ${o.fromPort === o.toPort ? o.fromPort : `${o.fromPort}-${o.toPort}`}`;

/**
 * Sorts by the number of addresses, then by the number of ports, so that a shortened list leaves
 * out the narrowest openings.
 */
const broadestFirst = (openings: Opening[]) => {
  const prefixOf = ({ source }: Opening) => {
    const bits = { 4: 32, 6: 128 }[familyOf(source) ?? 4];
    return Number(source.split("/")[1] ?? bits) / bits;
  };
  return openings
    .map((o) => ({ o, prefix: prefixOf(o), ports: o.toPort - o.fromPort }))
    .sort((a, b) => a.prefix - b.prefix || b.ports - a.ports)
    .map(({ o }) => o);
};

export const describe = (openings: Opening[]) => {
  const text = broadestFirst(openings).slice(0, 10).map((o) => `${portsOf(o)} from ${o.source}`);
  return openings.length > 10 ? `${text.join(", ")}, and ${openings.length - 10} more` : text.join(", ");
};

/** True when, for at least one port, the sources together cover the internet. */
export function isAnyAddress(openings: Opening[]): boolean {
  // Each first port has to be tried only once. There can be thousands of openings.
  const starts = new Map(openings.map((o) => [`${o.protocol} ${o.fromPort} ${familyOf(o.source)}`, o]));
  return [...starts.values()].some((o) => {
    // If port ranges overlap, the first port of one of them lies in all of them.
    const samePorts = openings.filter(
      (p) =>
        p.protocol === "all" ||
        (p.protocol === o.protocol && p.fromPort <= o.fromPort && o.fromPort <= p.toPort),
    );
    const family = familyOf(o.source);
    return family !== null && coversInternet(samePorts.map((p) => p.source), family);
  });
}

/** Protocol "all" has no ports of its own, so it covers all of them. */
const withAllPorts = <T extends Opening>(o: T): T => (o.protocol === "all" ? { ...o, fromPort: 0, toPort: 65535 } : o);

/**
 * Apply network ACL rules, lowest number first, to what the security groups let in. A rule
 * that denies only a part leaves the opening in place, so when in doubt the answer is "open".
 */
function throughAcl(openings: Opening[], rules: AclRule[]): Opening[] {
  const sorted = [...rules].sort((a, b) => a.number - b.number);
  return openings.map(withAllPorts).flatMap((o) => {
    const admitted: Opening[] = [];
    for (const r of sorted.map(withAllPorts)) {
      const protocolCovers = r.protocol === "all" || r.protocol === o.protocol;
      const sharesPorts = r.fromPort <= o.toPort && o.fromPort <= r.toPort;
      if (!(protocolCovers || o.protocol === "all") || !sharesPorts) continue;
      if (familyOf(r.source) !== familyOf(o.source) || !overlaps(r.source, o.source)) continue;
      const coversAll =
        protocolCovers && r.fromPort <= o.fromPort && r.toPort >= o.toPort && contains(r.source, o.source);
      if (r.allow) {
        admitted.push({
          protocol: r.protocol === "all" ? o.protocol : r.protocol,
          fromPort: Math.max(r.fromPort, o.fromPort),
          toPort: Math.min(r.toPort, o.toPort),
          source: contains(r.source, o.source) ? o.source : r.source,
        });
      }
      if (coversAll) break;
    }
    return admitted;
  });
}

interface JudgedPath {
  verdict: Verdict;
  openings: Opening[];
  steps: ExposureStep[];
  notRead: NotRead[];
}

function judgePath(path: NetworkPath): JudgedPath {
  const steps: ExposureStep[] = [];
  const notRead: NotRead[] = [];
  const add = <T>(step: string, fact: Fact<T>, judge: (v: T) => Omit<ExposureStep, "step">) => {
    if ("value" in fact) {
      steps.push({ step, ...judge(fact.value) });
    } else {
      notRead.push(fact.notRead);
      steps.push({ step, result: "not read", detail: `${fact.notRead.call}: ${fact.notRead.reason}` });
    }
  };

  add("route", path.internetRoute, (v) =>
    v
      ? { result: "open", detail: "the route table has a route to an internet gateway" }
      : { result: "blocked", detail: "no route to an internet gateway that serves this address" },
  );
  // An unknown hop can change the source address, and it can sit in a subnet with an exclusion. So
  // the path is ruled out only if a security group or a network ACL lets nothing in at all.
  const throughHop = "notRead" in path.internetRoute;
  add("VPC Block Public Access", path.blockPublicAccess, (v) =>
    !v
      ? { result: "open", detail: "the block does not stop inbound traffic here" }
      : throughHop
        ? { result: "limited", detail: "the block is on, but the hop can be in a subnet with an exclusion" }
        : { result: "blocked", detail: "the block is on and no exclusion lets inbound traffic in" },
  );

  const isPublic = (o: Opening) => familyOf(o.source) === path.family && hasPublicAddress(o.source);
  let openings = (value(path.openings) ?? []).filter((o) => throughHop || isPublic(o));
  const missing = path.openings.missing ?? [];
  notRead.push(...missing);
  const result = () =>
    openings.length === 0 ? (missing.length ? "not read" : "blocked") : isAnyAddress(openings) ? "open" : "limited";
  const nothing = (detail: string) => (missing.length ? `${missing[0].call}: ${missing[0].reason}` : detail);
  add("security groups", path.openings, () => ({
    result: result(),
    detail: `${path.filter}: ${describe(openings) || nothing("nothing from outside gets in")}`,
  }));
  add("network ACL", path.networkAcl, (rules) => {
    if (!value(path.openings)) return { result: "open", detail: "read, but not judged without the security groups" };
    if (!openings.length && !missing.length) return { result: "open", detail: "read, but not judged, because the security groups let nothing in" };
    openings = throughHop
      ? throughAcl(openings.map((o) => ({ ...o, source: path.family === 4 ? "0.0.0.0/0" : "::/0" })), rules)
      : throughAcl(openings, rules).filter(isPublic);
    if (throughHop && openings.length) return { result: "limited", detail: "it lets some of this traffic in" };
    return { result: result(), detail: describe(openings) || nothing("it blocks everything that the security groups allow") };
  });

  const has = (r: ExposureStep["result"]) => steps.some((s) => s.result === r);
  // If the sources already cover the whole internet, another open rule changes nothing.
  const open = notRead.length === missing.length && isAnyAddress(openings);
  let verdict: Verdict = has("blocked")
    ? "not exposed"
    : open
      ? "reachable from any address"
      : notRead.length > 0
        ? "unknown"
        : "reachable from listed ranges";
  // A web ACL can only narrow what the network lets in, so a failed read changes no verdict.
  if (path.webAcl) {
    add("AWS WAF", path.webAcl, (acl) => {
      if (!acl) return { result: "open", detail: "no web ACL is attached" };
      notRead.push(...acl.notRead);
      const { everybody, ranges, detail } = throughWebAcl(acl, path.family);
      if (everybody) return { result: "open", detail };
      const answers = openings.length > 0 && !throughHop && verdict !== "not exposed";
      const shared = within(ranges);
      openings = openings.flatMap((o) => shared(o.source).map((source) => ({ ...o, source })));
      if (verdict === "reachable from any address" && !isAnyAddress(openings)) verdict = "reachable from listed ranges";
      const nobody = "No address gets through both the network and the web ACL. The port still answers, so this is not \"not exposed\"";
      return { result: "limited", detail: answers && !openings.length ? `${detail}. ${nobody}` : detail };
    });
  }
  return { verdict, openings: verdict === "not exposed" || throughHop ? [] : openings, steps, notRead };
}

/** The endpoint setting alone decides. No AWS page says that VPC Block Public Access applies to the endpoint. */
function judgeEndpoint(fact: Fact<{ publicAccess?: boolean; cidrs?: string[] }>): JudgedPath {
  const call = { call: "eks:DescribeCluster", action: "eks:DescribeCluster" };
  const unknown = (notRead: NotRead): JudgedPath => ({
    verdict: "unknown",
    openings: [],
    steps: [{ step: "endpoint access", result: "not read", detail: `${notRead.call}: ${notRead.reason}` }],
    notRead: [notRead],
  });
  if ("notRead" in fact) return unknown(fact.notRead);
  const { publicAccess, cidrs } = fact.value;
  if (publicAccess === false) {
    const detail = "public access is off, so the list of allowed ranges has no effect";
    return {
      verdict: "not exposed",
      openings: [],
      steps: [{ step: "endpoint access", result: "blocked", detail }],
      notRead: [],
    };
  }
  if (publicAccess === undefined) return unknown({ ...call, reason: "endpointPublicAccess is missing" });
  if (!cidrs?.length) return unknown({ ...call, reason: "publicAccessCidrs is missing" });
  if (!cidrs.every(familyOf)) return unknown({ ...call, reason: "publicAccessCidrs has a value that is not an address range" });
  const openings = cidrs
    .filter(hasPublicAddress)
    .map((source) => ({ protocol: "tcp", fromPort: 443, toPort: 443, source }));
  const any = isAnyAddress(openings);
  return {
    verdict: any
      ? "reachable from any address"
      : openings.length
        ? "reachable from listed ranges"
        : "not exposed",
    openings,
    steps: [
      { step: "endpoint access", result: "open", detail: "public access is on" },
      {
        step: "allowed ranges",
        result: any ? "open" : openings.length ? "limited" : "blocked",
        detail: cidrs.join(", "),
      },
    ],
    notRead: [],
  };
}

/** An IP set of AWS WAF can hold 10,000 ranges, and a target group 1,000 targets. */
const MAX_ITEMS = 50;

/** Returns the verdict for these facts. If there are several paths, the most open one counts. */
export function judgeExposure(facts: ExposureFacts): ExposureResult {
  const judged: ({ via: string } & JudgedPath)[] = [];
  const notRead: NotRead[] = [];
  const paths = value(facts.paths);
  if (facts.endpoint) {
    judged.push({ via: "public endpoint", ...judgeEndpoint(facts.endpoint) });
  }
  if (facts.noPublicAddress) {
    const step = { step: "public address", result: "blocked", detail: facts.noPublicAddress } as const;
    judged.push({ via: facts.id, verdict: "not exposed", openings: [], steps: [step], notRead: [] });
  }
  for (const p of paths ?? []) judged.push({ via: `${p.via} (IPv${p.family})`, ...judgePath(p) });
  for (const f of value(facts.findings) ?? []) {
    const result = f.verdict === "not exposed" ? "blocked" : f.verdict === "unknown" ? "not read" : /ranges|accounts/.test(f.verdict) ? "limited" : "open";
    judged.push({ via: facts.id, verdict: f.verdict, openings: f.openings ?? [], steps: [{ step: f.step, result, detail: f.detail }], notRead: [] });
  }
  for (const fact of [facts.paths, facts.findings, facts.loadBalancers]) {
    if (fact) notRead.push(...("notRead" in fact ? [fact.notRead] : (fact.missing ?? [])));
  }
  notRead.push(...judged.flatMap((j) => j.notRead));

  const found = new Set(judged.map((j) => j.verdict));
  if ([facts.paths, facts.findings].some((f) => f && ("notRead" in f || f.missing?.length))) found.add("unknown");
  // Two paths that each admit half of the internet together admit all of it.
  const together = judged.filter((j) => j.verdict === "reachable from listed ranges").flatMap((j) => j.openings);
  if (isAnyAddress(together)) found.add("reachable from any address");
  const verdict = VERDICTS.find((v) => found.has(v)) ?? "unknown";
  const findings = (value(facts.findings) ?? []).filter((f) => f.verdict !== "not exposed");
  const usual = facts.access ?? ACCESS[facts.kind];
  const answers = findings.map((f) => f.access ?? usual);
  // If nobody gets an answer on one path, somebody can still get one on another path.
  const known = answers.filter((a) => a !== undefined && (a.who !== "nobody" || answers.every((b) => b?.who === "nobody"))) as Access[];
  const best = known.sort((a, b) => WHO.indexOf(a.who) - WHO.indexOf(b.who))[0];
  const access = verdict === "not exposed" ? undefined : (best ?? (findings.length ? undefined : usual));
  const accounts = [...new Set(findings.flatMap((f) => f.accounts ?? []))];
  const distinct = <T>(items: T[]) => [...new Map(items.map((i) => [JSON.stringify(i), i])).values()];
  const failed = distinct(notRead);
  const openings = broadestFirst(distinct(judged.flatMap((j) => j.openings)));
  return {
    verdict,
    ...(access ? { access } : {}),
    ...(accounts.length ? { accounts } : {}),
    ...(facts.note ? { note: facts.note } : {}),
    readAt: facts.readAt,
    openings: openings.slice(0, MAX_ITEMS),
    ...(openings.length > MAX_ITEMS ? { moreOpenings: openings.length - MAX_ITEMS } : {}),
    paths: judged.map(({ via, steps }) => ({ via, steps })),
    notRead: failed.slice(0, MAX_ITEMS),
    ...(failed.length > MAX_ITEMS ? { moreNotRead: failed.length - MAX_ITEMS } : {}),
    notChecked: NOT_CHECKED[facts.kind],
    changeEvents: CHANGE_EVENTS[facts.kind],
    ...(facts.eventsRegion ? { eventsRegion: facts.eventsRegion } : {}),
    ...(value(facts.loadBalancers) ? { loadBalancers: value(facts.loadBalancers) } : {}),
  };
}

/** The first few, and a line for the rest. */
const few = (items: string[], n: number) => (items.length > n ? [...items.slice(0, n), `and ${items.length - n} more`] : items);

/** One short row for a resource. A check with its ID returns the details. */
function rowOf(facts: ExposureFacts) {
  const { verdict, access, accounts, note, openings, moreOpenings = 0, notRead, paths, eventsRegion, loadBalancers } = judgeExposure(facts);
  const reads = [...new Set(notRead.map((n) => `${n.call}: ${n.reason}`))];
  // If a setting was read but can't be judged, the reason is in a step.
  if (verdict === "unknown" && !reads.length) {
    reads.push(...paths.flatMap((p) => p.steps).filter((s) => s.result === "not read").map((s) => `${s.step}: ${s.detail}`));
  }
  return {
    id: facts.id,
    verdict,
    ...(access ? { access: access.who } : {}),
    ...(openings.length ? { openings: few(openings.map((o) => describe([o])), 3) } : {}),
    ...(moreOpenings ? { moreOpenings } : {}),
    ...(accounts ? { accounts: few(accounts, 5) } : {}),
    ...(reads.length ? { notRead: few(reads, 3) } : {}),
    ...(note ? { note } : {}),
    ...(eventsRegion ? { eventsRegion } : {}),
    ...(loadBalancers?.length ? { loadBalancers } : {}),
  };
}

/**
 * Judges all resources of a kind and returns the worst first. A resource that isn't exposed gets a
 * row only if there is a note, a gap, or a load balancer to report.
 */
export function judgeAll(kind: ExposureKind, { total, checked, notReached, next, missing }: ListedFacts) {
  // Every network interface has a note that names its owner. Listing all of them would fill the
  // answer, so an interface that has only this note is left out. A check of a single ID shows the
  // note.
  const isPlain = (r: ReturnType<typeof rowOf>) => !r.note || kind === "network-interface";
  const quiet = (r: ReturnType<typeof rowOf>) => r.verdict === "not exposed" && isPlain(r) && !r.notRead && !r.loadBalancers;
  const rows = checked.map(rowOf).sort((a, b) => VERDICTS.indexOf(a.verdict) - VERDICTS.indexOf(b.verdict));
  const notes = [
    ...(next ? ["More resources are left. Call again with `after` set to `next`, until an answer has no `next`."] : []),
    ...(missing.length || (notReached.length && !next) ? ["This list is not complete. What is missing in it is a visibility gap."] : []),
  ];
  return {
    // The oldest one. In a bundle, it is the time of the export.
    readAt: checked.map((f) => f.readAt).sort()[0] ?? null,
    total,
    resources: rows.filter((r) => !quiet(r)),
    notExposed: rows.filter(quiet).map((r) => r.id),
    notReached: few(notReached, MAX_ITEMS),
    notListed: missing,
    ...(next ? { next } : {}),
    ...(notes.length ? { note: notes.join(" ") } : {}),
    notChecked: NOT_CHECKED[kind],
    changeEvents: CHANGE_EVENTS[kind],
  };
}
