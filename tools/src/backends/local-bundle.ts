/**
 * Local-bundle evidence backend.
 *
 * Reads an evidence bundle (the bundled sample, or logs you export yourself) and
 * answers investigation queries entirely offline. It requires no AWS
 * credentials and makes no network calls.
 *
 * Expected bundle layout (paths relative to the bundle root):
 *   cloudtrail-mgmt.jsonl    one CloudTrail management event per line
 *   cloudtrail-data.jsonl    one CloudTrail data event per line       (optional)
 *   findings.json            array of GuardDuty-style findings          (optional)
 *   account-state.json       resource/identity snapshot                 (optional)
 *   dns-queries.jsonl        Route 53 Resolver query-log records        (optional)
 *   flow-logs.jsonl          VPC Flow Log records                       (optional)
 *   s3-access.jsonl          S3 server access log records               (optional)
 *   eks-audit.jsonl          Amazon EKS audit log, one cluster          (optional)
 *
 * JSONL records are raw CloudTrail event JSON (the shape delivered to S3). This
 * backend normalizes them to CloudTrailEvent.
 *
 * Each file is read once and kept in memory. It is read again when its modification
 * time or size changes, so a bundle that is still being filled gives current answers.
 */

import { readFileSync, existsSync, statSync } from "node:fs";
import { join } from "node:path";
import type {
  AggregationBucket,
  AggregationMode,
  CloudTrailEvent,
  DnsQuery,
  EksAuditEvent,
  EksAuditQuery,
  EksAuditResult,
  EventQuery,
  EvidenceBackend,
  FlowLog,
  LogQuery,
  LocalSource,
  ResourceRecord,
  S3AccessLog,
  SecurityFinding,
  SourceGaps,
} from "../types.js";
import { resolveWindow, inWindow, type TimeWindow } from "../time-window.js";
import { clusterAttributes } from "../eks-cluster.js";
import { issuedKey } from "../issued-key.js";
import {
  auditCoverage,
  auditEnabled,
  auditLogChange,
  filterEksAudit,
  normalizeEksAudit,
  type AuditLogChange,
} from "../eks-audit.js";
import type { ExposureFacts, ExposureKind, ListedFacts } from "../exposure.js";

interface RawCloudTrailRecord {
  eventTime?: string;
  eventSource?: string;
  eventName?: string;
  awsRegion?: string;
  sourceIPAddress?: string;
  userAgent?: string;
  eventCategory?: string;
  readOnly?: boolean;
  errorCode?: string;
  recipientAccountId?: string;
  userIdentity?: {
    type?: string;
    arn?: string;
    userName?: string;
    principalId?: string;
    accessKeyId?: string;
    sessionContext?: { sessionIssuer?: { arn?: string; userName?: string } };
  };
  [k: string]: unknown;
}

function principalOf(rec: RawCloudTrailRecord): string {
  const ui = rec.userIdentity ?? {};
  return (
    ui.arn ??
    ui.userName ??
    ui.sessionContext?.sessionIssuer?.arn ??
    ui.sessionContext?.sessionIssuer?.userName ??
    ui.principalId ??
    ui.type ??
    "unknown"
  );
}

function normalize(rec: RawCloudTrailRecord): CloudTrailEvent {
  return {
    eventTime: rec.eventTime ?? "",
    eventSource: rec.eventSource ?? "",
    eventName: rec.eventName ?? "",
    awsRegion: rec.awsRegion ?? "",
    sourceIPAddress: rec.sourceIPAddress ?? "",
    userAgent: rec.userAgent ?? "",
    eventCategory: (rec.eventCategory as CloudTrailEvent["eventCategory"]) ?? "Management",
    readOnly: typeof rec.readOnly === "boolean" ? rec.readOnly : null,
    errorCode: rec.errorCode ?? null,
    principal: principalOf(rec),
    accessKeyId: rec.userIdentity?.accessKeyId ?? null,
    recipientAccountId: rec.recipientAccountId ?? null,
    raw: rec as Record<string, unknown>,
  };
}

const ARN_ACCOUNT = /^arn:aws[a-z-]*:[^:]*:[^:]*:(\d{12}):/;

/** The account an event was recorded in: recipientAccountId, then the caller's account. */
function accountOf(ev: CloudTrailEvent): string | null {
  if (ev.recipientAccountId) return ev.recipientAccountId;
  const ui = (ev.raw.userIdentity ?? {}) as { accountId?: string; arn?: string };
  if (ui.accountId) return ui.accountId;
  return ARN_ACCOUNT.exec(ui.arn ?? "")?.[1] ?? null;
}

/** The files each source reads. */
const SOURCE_FILES: Record<LocalSource, string[]> = {
  cloudtrail: ["cloudtrail-mgmt.jsonl", "cloudtrail-data.jsonl"],
  findings: ["findings.json"],
  state: ["account-state.json"],
  dns: ["dns-queries.jsonl"],
  flow: ["flow-logs.jsonl"],
  s3: ["s3-access.jsonl"],
};

function matches(ev: CloudTrailEvent, q: EventQuery, w: TimeWindow): boolean {
  if (!inWindow(ev.eventTime, w)) return false;
  if (q.eventName && ev.eventName !== q.eventName) return false;
  if (q.eventSource && ev.eventSource !== q.eventSource) return false;
  if (q.region && ev.awsRegion !== q.region) return false;
  if (q.sourceIP && ev.sourceIPAddress !== q.sourceIP) return false;
  if (q.principal && !ev.principal.toLowerCase().includes(q.principal.toLowerCase())) return false;
  if (q.mutatingOnly === true && ev.readOnly === true) return false;
  if (q.mutatingOnly === false && ev.readOnly === false) return false;
  if (q.errorsOnly === true && !ev.errorCode) return false;
  if (q.contains) {
    const hay = `${ev.eventName} ${ev.principal} ${ev.userAgent} ${ev.sourceIPAddress} ${ev.accessKeyId} ${issuedKey(ev)}`.toLowerCase();
    if (!hay.includes(q.contains.toLowerCase())) return false;
  }
  return true;
}

export class LocalBundleBackend implements EvidenceBackend {
  readonly name: string;
  private events: CloudTrailEvent[] | null = null;
  private findings: SecurityFinding[] | null = null;
  private state: Record<string, unknown> | null = null;
  /** What each file read so far could not give. */
  private fileGaps = new Map<string, { missing: boolean; skippedLines: number; unreadable: boolean }>();

  constructor(private readonly bundleRoot: string) {
    this.name = `local-bundle:${bundleRoot}`;
  }

  /**
   * Read one JSONL file of the bundle. Lines that are not a JSON object are left out
   * and counted, and a missing file is noted, so the tools can say so.
   */
  private readLines(file: string): Record<string, unknown>[] {
    const path = join(this.bundleRoot, file);
    let skippedLines = 0;
    const records = readJsonlRaw(path, () => (skippedLines += 1));
    this.fileGaps.set(file, { missing: !existsSync(path), skippedLines, unreadable: false });
    return records;
  }

  /** Read one JSON file of the bundle, or return `empty` when it is missing or not JSON. */
  private readJson<T>(file: string, empty: T): T {
    const path = join(this.bundleRoot, file);
    const missing = !existsSync(path);
    let value = empty;
    let unreadable = false;
    if (!missing) {
      try {
        value = JSON.parse(readFileSync(path, "utf-8")) as T;
      } catch {
        unreadable = true;
      }
    }
    this.fileGaps.set(file, { missing, skippedLines: 0, unreadable });
    return value;
  }

  /** Files of a source that are missing or not JSON, and lines left out, as far as read. */
  sourceGaps(source: LocalSource): SourceGaps {
    const gaps: SourceGaps = { missing: [], unreadable: [], skippedLines: 0 };
    for (const file of SOURCE_FILES[source]) {
      const g = this.fileGaps.get(file);
      if (!g) continue;
      if (g.missing) gaps.missing.push(file);
      if (g.unreadable) gaps.unreadable.push(file);
      gaps.skippedLines += g.skippedLines;
    }
    return gaps;
  }

  private loadEvents(): CloudTrailEvent[] {
    if (!this.changed("events", ["cloudtrail-mgmt.jsonl", "cloudtrail-data.jsonl"]) && this.events) return this.events;
    const mgmt = this.readLines("cloudtrail-mgmt.jsonl") as RawCloudTrailRecord[];
    const data = this.readLines("cloudtrail-data.jsonl") as RawCloudTrailRecord[];
    this.events = [...mgmt, ...data]
      .map(normalize)
      .sort((a, b) => a.eventTime.localeCompare(b.eventTime));
    return this.events;
  }

  /** The most common account across the bundle's events, or "unknown". */
  async account(): Promise<string> {
    const counts = new Map<string, number>();
    for (const e of this.loadEvents()) {
      const a = accountOf(e);
      if (a) counts.set(a, (counts.get(a) ?? 0) + 1);
    }
    let best = "unknown";
    let max = 0;
    for (const [a, n] of counts) if (n > max) [best, max] = [a, n];
    return best;
  }

  /** Every account in the bundle's events with its number of events, the most events first. */
  async accounts(): Promise<{ account: string; events: number }[]> {
    const counts = new Map<string, number>();
    for (const e of this.loadEvents()) {
      const a = accountOf(e);
      if (a) counts.set(a, (counts.get(a) ?? 0) + 1);
    }
    return [...counts.entries()]
      .map(([account, events]) => ({ account, events }))
      .sort((x, y) => y.events - x.events || x.account.localeCompare(y.account));
  }

  async searchEvents(query: EventQuery): Promise<CloudTrailEvent[]> {
    const w = resolveWindow(query);
    const all = this.loadEvents().filter((e) => matches(e, query, w));
    return query.limit === undefined ? all : all.slice(0, query.limit);
  }

  async aggregateEvents(
    mode: AggregationMode,
    query: EventQuery,
  ): Promise<AggregationBucket[]> {
    const w = resolveWindow(query);
    const filtered = this.loadEvents().filter((e) => matches(e, query, w));
    const counts = new Map<string, number>();
    for (const e of filtered) {
      const key =
        mode === "eventName"
          ? e.eventName
          : mode === "principal"
            ? e.principal
            : mode === "sourceIP"
              ? e.sourceIPAddress
              : mode === "region"
                ? e.awsRegion
                : e.eventSource;
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    return [...counts.entries()]
      .map(([key, count]) => ({ key, count }))
      .sort((a, b) => b.count - a.count);
  }

  async listFindings(region?: string): Promise<SecurityFinding[]> {
    if (this.changed("findings", ["findings.json"]) || this.findings === null) {
      const raw = this.readJson<unknown>("findings.json", []);
      this.findings = (Array.isArray(raw) ? raw : []).map(normalizeFinding);
    }
    return region ? this.findings.filter((f) => f.region === region) : this.findings;
  }

  private loadState(): Record<string, unknown> {
    if (!this.changed("state", ["account-state.json"]) && this.state) return this.state;
    this.state = this.readJson<Record<string, unknown>>("account-state.json", {});
    return this.state;
  }

  async queryState(
    kind: string,
    selector?: string,
    _region?: string,
  ): Promise<ResourceRecord[]> {
    const state = this.loadState();
    // account-state.json is expected to be keyed by resource family, each an
    // array of { id, region?, attributes... } or a plain object map.
    const raw = state[kind];
    if (!raw) return [];
    const list: ResourceRecord[] = [];
    const items = Array.isArray(raw) ? raw : Object.entries(raw).map(([id, v]) => ({ id, ...(v as object) }));
    for (const item of items as Record<string, unknown>[]) {
      const id = String(item.id ?? item.name ?? "");
      // Access keys are selected by user name, EKS access records by cluster name.
      if (selector && ![id, item.userName, item.clusterName].includes(selector)) continue;
      list.push({
        kind,
        id,
        region: (item.region as string) ?? null,
        attributes: kind === "eks-clusters" ? clusterAttributes(item) : item,
      });
    }
    return list;
  }

  private dns: DnsQuery[] | null = null;
  private flows: FlowLog[] | null = null;
  private s3access: S3AccessLog[] | null = null;

  async searchDnsQueries(query: LogQuery): Promise<DnsQuery[]> {
    if (this.changed("dns", ["dns-queries.jsonl"]) || this.dns === null) {
      this.dns = this.readLines("dns-queries.jsonl").map(normalizeDns);
    }
    const w = resolveWindow(query);
    const out = this.dns.filter(
      (d) =>
        inWindow(d.queryTimestamp, w) &&
        (!query.sourceIP || d.srcAddr === query.sourceIP || d.srcInstance === query.sourceIP) &&
        (!query.contains || d.queryName.toLowerCase().includes(query.contains.toLowerCase())),
    );
    return query.limit === undefined ? out : out.slice(0, query.limit);
  }

  async searchFlowLogs(query: LogQuery): Promise<FlowLog[]> {
    if (this.changed("flows", ["flow-logs.jsonl"]) || this.flows === null) {
      this.flows = this.readLines("flow-logs.jsonl").map(normalizeFlow);
    }
    const w = resolveWindow(query);
    const needle = query.contains?.toLowerCase();
    const out = this.flows.filter(
      (f) =>
        inWindow(f.start, w) &&
        (!query.sourceIP || f.srcAddr === query.sourceIP || f.dstAddr === query.sourceIP) &&
        (!query.action || f.action.toUpperCase() === query.action.toUpperCase()) &&
        (!needle || `${f.srcAddr} ${f.dstAddr} ${f.dstPort}`.toLowerCase().includes(needle)),
    );
    return query.limit === undefined ? out : out.slice(0, query.limit);
  }

  async searchS3AccessLogs(query: LogQuery): Promise<S3AccessLog[]> {
    if (this.changed("s3access", ["s3-access.jsonl"]) || this.s3access === null) {
      this.s3access = this.readLines("s3-access.jsonl").map(normalizeS3Access);
    }
    const w = resolveWindow(query);
    const needle = query.contains?.toLowerCase();
    const out = this.s3access.filter(
      (s) =>
        inWindow(s.time, w) &&
        (!query.sourceIP || s.remoteIp === query.sourceIP) &&
        (!query.errorsOnly || (!!s.errorCode && s.errorCode !== "-")) &&
        (!needle || `${s.bucket} ${s.key} ${s.operation}`.toLowerCase().includes(needle)),
    );
    return query.limit === undefined ? out : out.slice(0, query.limit);
  }

  /** A bundle holds the endpoint settings of its clusters and no network configuration. */
  async exposureFacts(kind: ExposureKind, id: string): Promise<ExposureFacts | null> {
    if (kind !== "eks-endpoint") return null;
    const [cluster, another] = await this.queryState("eks-clusters", id);
    if (another) throw new Error("The bundle holds more than one cluster with this name. Keep only the one of the case.");
    const vpc = cluster?.attributes.resourcesVpcConfig as
      | { endpointPublicAccess?: boolean; publicAccessCidrs?: string[] }
      | undefined;
    if (!vpc) return null;
    return {
      kind,
      id,
      readAt: (cluster.attributes.readAt as string) ?? null,
      endpoint: { value: { publicAccess: vpc.endpointPublicAccess, cidrs: vpc.publicAccessCidrs } },
      loadBalancers: { notRead: { call: "load balancers of the cluster", reason: "not in the evidence bundle" } },
    };
  }

  async allExposureFacts(kind: ExposureKind): Promise<ListedFacts | null> {
    if (kind !== "eks-endpoint") return null;
    const ids = (await this.queryState("eks-clusters")).map((c) => c.id);
    // A bundle without clusters doesn't mean that the account has none.
    if (!ids.length) return null;
    const checked = await Promise.all(ids.map((id) => this.exposureFacts(kind, id)));
    return { total: ids.length, checked: checked.filter((f) => f !== null), notReached: ids.filter((_, i) => !checked[i]), missing: [] };
  }

  private eksAudit: EksAuditEvent[] | null = null;
  private eksAuditUnreadable = 0;
  /** Modification time and size of the files behind each cached source, when it was read. */
  private stamps = new Map<string, string>();

  /**
   * True when the files behind a cached source changed (or appeared, or went away) since
   * it was last read, so the source is read again. Records the new state.
   */
  private changed(key: string, files: string[]): boolean {
    const stamp = files
      .map((f) => {
        try {
          const s = statSync(join(this.bundleRoot, f));
          return `${s.mtimeMs}:${s.size}`;
        } catch {
          return "-";
        }
      })
      .join("|");
    if (this.stamps.get(key) === stamp) return false;
    this.stamps.set(key, stamp);
    return true;
  }

  async searchEksAudit(query: EksAuditQuery): Promise<EksAuditResult | null> {
    const path = join(this.bundleRoot, "eks-audit.jsonl");
    const clusters = await this.queryState("eks-clusters");
    const cluster = clusters.find((c) => c.id === query.cluster);
    if (!existsSync(path) || (clusters.length > 0 && !cluster)) return null;
    if (clusters.length > 1) {
      throw new Error("The bundle holds one audit log and more than one eks-clusters record. Keep only its cluster.");
    }
    if (this.changed("eksAudit", ["eks-audit.jsonl"])) {
      this.eksAudit = null;
      this.eksAuditUnreadable = 0;
    }
    this.eksAudit ??= readJsonlRaw(path, () => (this.eksAuditUnreadable += 1)).map(normalizeEksAudit);
    let held: { fromMs: number; toMs: number } | undefined;
    for (const e of this.eksAudit) {
      const t = Date.parse(e.time);
      if (Number.isNaN(t)) continue;
      held = { fromMs: Math.min(held?.fromMs ?? t, t), toMs: Math.max(held?.toMs ?? t, t) };
    }
    if (!held) return null;
    const w = resolveWindow(query);
    const from = w.sinceMs ?? held.fromMs;
    const to = w.untilMs ?? held.toMs;
    const coverage = auditCoverage(from, to, {
      held,
      clusterUnconfirmed: !cluster,
      unreadable: this.eksAuditUnreadable,
      enabledNow: cluster ? auditEnabled(cluster.attributes) : null,
      changes: this.loadEvents()
        .map((e) => auditLogChange(e.raw, query.cluster))
        .filter((c): c is AuditLogChange => c !== null),
    });
    const window = { start: new Date(from).toISOString(), end: new Date(to).toISOString() };
    return { window, ...(coverage ? { coverage } : {}), ...filterEksAudit(this.eksAudit, query, w) };
  }
}

/** Read a JSONL file into raw objects (skips blank/malformed lines). */
function readJsonlRaw(path: string, onMalformed?: () => void): Record<string, unknown>[] {
  if (!existsSync(path)) return [];
  const out: Record<string, unknown>[] = [];
  for (const line of readFileSync(path, "utf-8").split("\n")) {
    const t = line.trim();
    if (!t) continue;
    try {
      const record: unknown = JSON.parse(t);
      if (record && typeof record === "object") out.push(record as Record<string, unknown>);
      else onMalformed?.();
    } catch {
      onMalformed?.();
    }
  }
  return out;
}

/** Normalize a finding: accept both the normalized shape and raw GuardDuty JSON. */
function normalizeFinding(r: unknown): SecurityFinding {
  const f = r as Record<string, unknown>;
  const res = (f.Resource as Record<string, unknown>) ?? {};
  return {
    id: String(f.id ?? f.Id ?? ""),
    type: String(f.type ?? f.Type ?? ""),
    severity: Number(f.severity ?? f.Severity ?? 0),
    title: String(f.title ?? f.Title ?? ""),
    description: String(f.description ?? f.Description ?? ""),
    region: String(f.region ?? f.Region ?? ""),
    resource: (f.resource as string) ?? (res.ResourceType as string) ?? null,
    createdAt: (f.createdAt as string) ?? (f.CreatedAt as string) ?? null,
    raw: f,
  };
}

function normalizeDns(r: Record<string, unknown>): DnsQuery {
  const srcids = (r.srcids as Record<string, unknown>) ?? {};
  return {
    queryTimestamp: String(r.query_timestamp ?? ""),
    queryName: String(r.query_name ?? "").replace(/\.$/, ""),
    queryType: String(r.query_type ?? ""),
    rcode: String(r.rcode ?? ""),
    srcAddr: String(r.srcaddr ?? ""),
    srcInstance: (srcids.instance as string) ?? null,
    region: String(r.region ?? ""),
    raw: r,
  };
}

function toIso(epochSeconds: unknown): string {
  const n = Number(epochSeconds);
  return Number.isFinite(n) ? new Date(n * 1000).toISOString() : String(epochSeconds ?? "");
}

function normalizeFlow(r: Record<string, unknown>): FlowLog {
  const num = (v: unknown) => (Number.isFinite(Number(v)) ? Number(v) : null);
  return {
    start: toIso(r.start),
    end: toIso(r.end),
    interfaceId: String(r["interface-id"] ?? ""),
    srcAddr: String(r.srcaddr ?? ""),
    dstAddr: String(r.dstaddr ?? ""),
    srcPort: num(r.srcport),
    dstPort: num(r.dstport),
    protocol: String(r.protocol ?? ""),
    packets: num(r.packets),
    bytes: num(r.bytes),
    action: String(r.action ?? ""),
    logStatus: String(r["log-status"] ?? ""),
    raw: r,
  };
}

/** Parse S3 access-log time "[28/Aug/2026:16:11:22 +0000]" to ISO 8601. */
function s3TimeToIso(t: string): string {
  const m = /\[(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s/.exec(t ?? "");
  if (!m) return t ?? "";
  const months: Record<string, string> = {
    Jan: "01", Feb: "02", Mar: "03", Apr: "04", May: "05", Jun: "06",
    Jul: "07", Aug: "08", Sep: "09", Oct: "10", Nov: "11", Dec: "12",
  };
  const mm = months[m[2]] ?? "01";
  return `${m[3]}-${mm}-${m[1]}T${m[4]}:${m[5]}:${m[6]}Z`;
}

function normalizeS3Access(r: Record<string, unknown>): S3AccessLog {
  const num = (v: unknown) => (Number.isFinite(Number(v)) ? Number(v) : null);
  const err = String(r.error_code ?? "");
  return {
    time: s3TimeToIso(String(r.time ?? "")),
    bucket: String(r.bucket ?? "").replace(/-$/, ""),
    remoteIp: String(r.remote_ip ?? ""),
    requester: String(r.requester ?? ""),
    operation: String(r.operation ?? ""),
    key: String(r.key ?? ""),
    httpStatus: String(r.http_status ?? ""),
    errorCode: err && err !== "-" ? err : null,
    bytesSent: num(r.bytes_sent),
    userAgent: String(r.user_agent ?? ""),
    raw: r,
  };
}
