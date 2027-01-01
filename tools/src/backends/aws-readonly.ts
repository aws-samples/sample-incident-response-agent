/**
 * AWS read-only evidence backend.
 *
 * Answers investigation queries against a live AWS account using ONLY read APIs:
 *   - CloudTrail LookupEvents        (management-event history, last 90 days)
 *   - GuardDuty ListDetectors/Findings
 *   - IAM ListUsers/ListAccessKeys/ListRoles
 *   - EC2 DescribeInstances
 *   - S3 ListBuckets
 *   - EKS List and Describe calls     (clusters, access entries, pod identity associations)
 *   - CloudWatch Logs FilterLogEvents (EKS audit log)
 *   - Describe, Get and List calls of many services (exposure, see aws-exposure*.ts and docs/IAM-POLICY.md)
 *   - STS GetCallerIdentity          (which account the credentials belong to)
 *
 * This backend never calls a Create/Put/Delete/Update/Modify API. It is not an
 * enforcement boundary, though: what the server CAN do is limited only by the IAM
 * permissions of the credentials it runs with. Use a read-only policy.
 *
 * Important limitations (surfaced to the agent as visibility gaps elsewhere):
 *   - LookupEvents returns management events only. S3 and Bedrock DATA events are
 *     not retrievable here; they live in a trail's S3 logs or CloudTrail Lake, and
 *     this server reads them only from an offline bundle.
 *   - LookupEvents covers the last 90 days and is region-scoped. The configured region
 *     is searched, plus us-east-1, where global-service events are recorded.
 *   - EC2 instances and GuardDuty findings come from the configured region only.
 *     GuardDuty findings are paged up to SEC_GUARDDUTY_MAX_FINDINGS (default 2000).
 */

import {
  CloudTrailClient,
  LookupEventsCommand,
} from "@aws-sdk/client-cloudtrail";
import {
  GuardDutyClient,
  ListDetectorsCommand,
  ListFindingsCommand,
  GetFindingsCommand,
} from "@aws-sdk/client-guardduty";
import {
  IAMClient,
  ListAccessKeysCommand,
  paginateListUsers,
  paginateListRoles,
} from "@aws-sdk/client-iam";
import { EC2Client, paginateDescribeInstances } from "@aws-sdk/client-ec2";
import { S3Client, paginateListBuckets } from "@aws-sdk/client-s3";
import {
  EKSClient,
  DescribeAccessEntryCommand,
  DescribeClusterCommand,
  DescribePodIdentityAssociationCommand,
  ListAssociatedAccessPoliciesCommand,
  paginateListAccessEntries,
  paginateListClusters,
  paginateListPodIdentityAssociations,
} from "@aws-sdk/client-eks";
import { CloudWatchLogsClient, FilterLogEventsCommand } from "@aws-sdk/client-cloudwatch-logs";
import { STSClient, GetCallerIdentityCommand } from "@aws-sdk/client-sts";

import type {
  AggregationBucket,
  AggregationMode,
  CloudTrailEvent,
  EksAuditEvent,
  EksAuditQuery,
  EksAuditResult,
  EventQuery,
  EvidenceBackend,
  EvidenceCoverage,
  FindingList,
  ResourceRecord,
  SecurityFinding,
} from "../types.js";
import { resolveWindow, inWindow, type TimeWindow } from "../time-window.js";
import { clusterAttributes } from "../eks-cluster.js";
import { issuedKey } from "../issued-key.js";
import {
  AuditLines,
  AuditLogUnreadable,
  auditCoverage,
  auditEnabled,
  auditFilterPattern,
  auditLogChange,
  filterEksAudit,
  LARGE_EVENTS_PATTERN,
  longestGap,
  normalizeEksAudit,
  type AuditLogChange,
} from "../eks-audit.js";
import type { ExposureFacts, ExposureKind, ListedFacts } from "../exposure.js";
import { readExposureFacts } from "./aws-exposure-kinds.js";
import { readAllFacts } from "./aws-exposure-list.js";
import { Clients } from "./aws-read.js";

interface ClientConfig {
  region: string;
}

function principalOf(ui: Record<string, unknown> | undefined): string {
  if (!ui) return "unknown";
  const sc = ui.sessionContext as { sessionIssuer?: { arn?: string; userName?: string } } | undefined;
  return (
    (ui.arn as string) ??
    (ui.userName as string) ??
    sc?.sessionIssuer?.arn ??
    sc?.sessionIssuer?.userName ??
    (ui.principalId as string) ??
    (ui.type as string) ??
    "unknown"
  );
}

function normalizeLookup(ev: {
  CloudTrailEvent?: string;
  EventId?: string;
  EventName?: string;
  EventTime?: Date;
  Username?: string;
}): CloudTrailEvent {
  let parsed: Record<string, unknown> = {};
  try {
    parsed = ev.CloudTrailEvent ? (JSON.parse(ev.CloudTrailEvent) as Record<string, unknown>) : {};
  } catch {
    parsed = {};
  }
  const ui = parsed.userIdentity as Record<string, unknown> | undefined;
  return {
    eventTime: (parsed.eventTime as string) ?? ev.EventTime?.toISOString() ?? "",
    eventSource: (parsed.eventSource as string) ?? "",
    eventName: (parsed.eventName as string) ?? ev.EventName ?? "",
    awsRegion: (parsed.awsRegion as string) ?? "",
    sourceIPAddress: (parsed.sourceIPAddress as string) ?? "",
    userAgent: (parsed.userAgent as string) ?? "",
    eventCategory: (parsed.eventCategory as CloudTrailEvent["eventCategory"]) ?? "Management",
    readOnly: typeof parsed.readOnly === "boolean" ? (parsed.readOnly as boolean) : null,
    errorCode: (parsed.errorCode as string) ?? null,
    principal: principalOf(ui) === "unknown" ? (ev.Username ?? "unknown") : principalOf(ui),
    accessKeyId: (ui?.accessKeyId as string) ?? null,
    recipientAccountId: (parsed.recipientAccountId as string) ?? null,
    eventId: ev.EventId ?? (parsed.eventID as string) ?? null,
    raw: parsed,
  };
}

/**
 * Apply all query filters in memory, against the cached event window. This is the
 * same filter contract the local-bundle backend uses, so both backends behave
 * identically regardless of which fields a query combines.
 */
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

/** A loaded CloudTrail window plus how complete the load was. */
interface LoadedWindow {
  events: CloudTrailEvent[];
  requestedStart: string;
  requestedEnd: string;
  /** False when the page cap stopped the load before CloudTrail ran out of events. */
  complete: boolean;
  /** When the page cap was hit: the time from which every searched Region is complete. */
  loadedFrom?: string;
  /** Regions that could not be searched, in plain words. */
  gaps: string[];
}

/** The Region where CloudTrail records global-service events (IAM, STS, ConsoleLogin, CloudFront). */
const GLOBAL_EVENTS_REGION = "us-east-1";

/** Default cap on GuardDuty findings read by one list_findings call (40 ListFindings pages). */
const DEFAULT_MAX_FINDINGS = 2000;
/** Default lookback window for the one-time CloudTrail load (days). */
const DEFAULT_LOOKBACK_DAYS = 14;
/** Hard cap on pages fetched during the one-time load (50 events/page). */
const MAX_LOOKUP_PAGES = 200;
/**
 * How long a window that can still change is reused before it is reloaded to pick up
 * newer events. That is a window that ends at "now" (no `until`), or one that ended
 * less than SETTLED_MS before it was loaded.
 */
const OPEN_WINDOW_TTL_MS = 5 * 60 * 1000;
/**
 * CloudTrail event history shows most events within about 15 minutes of the call.
 * A window that ended at least this long before it was loaded is taken as final and
 * reused for the life of the process; a later window gets the TTL above.
 */
const SETTLED_MS = 15 * 60 * 1000;
/** Time after which an EKS audit search stops reading. Hosts often end a call after a minute. */
const MAX_AUDIT_SEARCH_MS = 40 * 1000;
/** Time limit for one answer of exposure_check, also for a list. */
const MAX_EXPOSURE_CHECK_MS = 40_000;
/** Start of the window that is checked for any event at all. A running cluster logs every few seconds. */
const AUDIT_PROBE_MS = 10 * 60 * 1000;
/** How far back LookupEvents reaches. */
const EVENT_HISTORY_MS = 90 * 24 * 60 * 60 * 1000;
/** Events reach the log up to about a minute after the request. */
const AUDIT_LOG_DELAY_MS = 2 * 60 * 1000;
/** Amazon EKS delivers events to the log group within a few minutes. */
const DELIVERY_MS = 5 * 60 * 1000;
/** FilterLogEvents works with the Standard log class only. The class of a log group can't be changed. */
const ESSENTIALS_LOG_CLASS =
  "The log group of this cluster has the Essentials (formerly Infrequent Access) log class, which this tool " +
  "can't read. A person can still search its events with CloudWatch Logs Insights. Report this as a visibility " +
  "gap until that is done.";
/** Default time window of an EKS audit search without `since`. */
const DEFAULT_AUDIT_WINDOW_MS = 60 * 60 * 1000;

export class AwsReadOnlyBackend implements EvidenceBackend {
  readonly name: string;
  private readonly region: string;
  private readonly lookbackDays: number;
  /** Most GuardDuty findings one list_findings call reads (SEC_GUARDDUTY_MAX_FINDINGS). */
  readonly maxFindings: number;
  private cloudtrail: CloudTrailClient;
  /** CloudTrail in us-east-1, when the configured Region is another one. */
  private globalCloudtrail: CloudTrailClient | null;
  private guardduty: GuardDutyClient;
  private iam: IAMClient;
  private ec2: EC2Client;
  private s3: S3Client;
  private sts: STSClient;
  private eks: EKSClient;
  private clientConfig: object;
  private logs: CloudWatchLogsClient;
  private accountPromise: Promise<string> | null = null;
  /**
   * Cached management-event window. Like the local-bundle backend, we fetch the
   * relevant CloudTrail window ONCE, normalize it, and answer every search and
   * aggregation from this in-memory copy. This is the key to fast live queries:
   * CloudTrail LookupEvents is a slow, rate-limited API that only supports one
   * server-side filter at a time, so re-querying it per search (and scanning
   * client-side for anything other than eventName) made unfiltered queries take
   * many minutes. Loading the window once turns every subsequent query into a
   * fast in-memory filter, identical to the offline backend.
   *
   * Keyed by the requested bounds, not the computed instants. A query scoped to the
   * incident window loads only that slice, and repeated queries over the same
   * window reuse the cache. A query with no `until` (or no bounds at all) ends at
   * "now"; its key uses "open" in place of the end time so repeated open-ended
   * queries share one load, refreshed after OPEN_WINDOW_TTL_MS. A window that ended
   * less than SETTLED_MS before its load is refreshed the same way, because CloudTrail
   * can still deliver events for it.
   */
  private windowCache = new Map<string, { loadedAt: number; settled: boolean; promise: Promise<LoadedWindow> }>();

  constructor(config: ClientConfig) {
    this.region = config.region;
    this.name = `aws:${config.region}`;
    const envDays = Number(process.env.SEC_LOOKBACK_DAYS);
    this.lookbackDays = Number.isFinite(envDays) && envDays > 0 ? envDays : DEFAULT_LOOKBACK_DAYS;
    const envMax = Number(process.env.SEC_GUARDDUTY_MAX_FINDINGS);
    this.maxFindings = Number.isInteger(envMax) && envMax > 0 ? envMax : DEFAULT_MAX_FINDINGS;
    // CloudTrail LookupEvents has a low request-rate limit (a few requests per
    // second) and throttles aggressively. The SDK's default "standard" retry mode
    // makes only ~3 attempts and does not pace requests, so a normal investigation
    // (which pages through results and runs several searches) surfaces hard
    // "Rate exceeded" errors. "adaptive" retry adds a client-side rate limiter that
    // paces outgoing requests to stay under the service limit and backs off on
    // throttling — the right fit for LookupEvents. Apply it to every client; the
    // extra attempts are harmless for the low-volume IAM/EC2/S3/GuardDuty calls.
    const c = { region: config.region, retryMode: "adaptive", maxAttempts: 8 };
    this.clientConfig = c;
    this.cloudtrail = new CloudTrailClient(c);
    // shortcut: only the aws partition has us-east-1; GovCloud and China Regions search
    // their own Region only. Add their global-event Region if that is needed.
    const commercial = !/^(us-gov-|cn-|us-iso)/.test(config.region);
    this.globalCloudtrail =
      commercial && config.region !== GLOBAL_EVENTS_REGION
        ? new CloudTrailClient({ ...c, region: GLOBAL_EVENTS_REGION })
        : null;
    this.guardduty = new GuardDutyClient(c);
    this.iam = new IAMClient(c);
    this.ec2 = new EC2Client(c);
    this.s3 = new S3Client(c);
    this.sts = new STSClient(c);
    this.eks = new EKSClient(c);
    this.logs = new CloudWatchLogsClient(c);
  }

  /**
   * The account the credentials belong to, from one STS GetCallerIdentity call
   * (cached). GetCallerIdentity needs no IAM permission. On failure (for example,
   * expired credentials) return "unknown" and retry on the next call.
   */
  account(): Promise<string> {
    if (!this.accountPromise) {
      this.accountPromise = this.sts
        .send(new GetCallerIdentityCommand({}), { abortSignal: AbortSignal.timeout(10_000) })
        .then((r) => r.Account ?? "unknown")
        .catch(() => {
          this.accountPromise = null;
          return "unknown";
        });
    }
    return this.accountPromise;
  }

  /**
   * Fetch a CloudTrail management-event window ONCE per distinct window and cache
   * it, then answer searches/aggregations from the in-memory copy.
   *
   * The window comes from the query's `since`/`until` when provided — these are
   * pushed to CloudTrail as StartTime/EndTime so only the relevant slice is
   * fetched server-side. Scoping a query to the incident window (e.g. a two-hour
   * span) makes the load a handful of pages instead of tens of thousands of events.
   * When no window is given, fall back to a rolling lookback (SEC_LOOKBACK_DAYS,
   * default 14). A hard page cap bounds any single load; if hit, results may be
   * partial and the fix is to scope the query with `since`/`until`.
   */
  private loadWindow(query: EventQuery): Promise<LoadedWindow> {
    // Parse bounds to instants (a date-only `until` means end of that day), so the
    // range sent to CloudTrail matches the range the in-memory filter applies.
    const w = resolveWindow(query);
    const now = Date.now();
    const openEnded = w.untilMs === undefined;
    const cacheKey =
      `${w.sinceMs !== undefined ? new Date(w.sinceMs).toISOString() : `lookback:${this.lookbackDays}d`}|` +
      `${openEnded ? "open" : new Date(w.untilMs as number).toISOString()}`;
    const cached = this.windowCache.get(cacheKey);
    if (cached && (cached.settled || now - cached.loadedAt < OPEN_WINDOW_TTL_MS)) {
      return cached.promise;
    }
    // Late events can still arrive for a window that ended a short time ago.
    const settled = !openEnded && (w.untilMs as number) <= now - SETTLED_MS;
    const start = new Date(w.sinceMs ?? now - this.lookbackDays * 24 * 60 * 60 * 1000);
    const end = new Date(w.untilMs ?? now);

    const p = (async () => {
      // Global-service events (IAM, STS, ConsoleLogin, CloudFront) are recorded in
      // us-east-1, so search it too. If it can't be read, the home Region still answers.
      const [home, global] = await Promise.all([
        this.lookup(this.cloudtrail, this.region, start, end),
        this.globalCloudtrail
          ? this.lookup(this.globalCloudtrail, GLOBAL_EVENTS_REGION, start, end).catch((err: Error) => err)
          : null,
      ]);
      const gaps: string[] = [];
      const loads = [home];
      if (global instanceof Error) {
        gaps.push(
          `CloudTrail in ${GLOBAL_EVENTS_REGION} could not be searched (${global.name}: ${global.message}), so ` +
            `global-service events such as IAM, STS, and ConsoleLogin are NOT included. Treat their absence as a ` +
            `visibility gap, and allow cloudtrail:LookupEvents in ${GLOBAL_EVENTS_REGION}.`,
        );
      } else if (global) loads.push(global);
      // The same event can be returned by both Regions; keep it once.
      const seen = new Set<string>();
      const events: CloudTrailEvent[] = [];
      for (const e of loads.flatMap((l) => l.events)) {
        const id = e.eventId;
        if (id && seen.has(id)) continue;
        if (id) seen.add(id);
        events.push(e);
      }
      const capped = loads.some((l) => l.capped);
      // When a load was capped, events older than its oldest loaded event are missing.
      const cappedFrom = loads
        .filter((l) => l.capped)
        .map((l) => l.events.reduce((m, e) => (e.eventTime < m ? e.eventTime : m), end.toISOString()))
        .sort()
        .at(-1);
      events.sort((a, b) => a.eventTime.localeCompare(b.eventTime));
      const scope = query.since || query.until ? "requested window" : `last ${this.lookbackDays}d`;
      // eslint-disable-next-line no-console
      console.error(
        `[tool-server] loaded ${events.length} CloudTrail management events ` +
          `(${scope}) into memory for fast querying.` +
          (capped
            ? ` NOTE: hit the ${MAX_LOOKUP_PAGES}-page cap; results may be partial — ` +
              `scope the query with since/until to the incident window.`
            : ""),
      );
      return {
        events,
        requestedStart: start.toISOString(),
        requestedEnd: end.toISOString(),
        complete: !capped,
        ...(cappedFrom ? { loadedFrom: cappedFrom } : {}),
        gaps,
      };
    })();
    const entry = { loadedAt: now, settled, promise: p };
    this.windowCache.set(cacheKey, entry);
    // Don't cache failures (e.g. expired credentials); the next query retries.
    p.catch(() => {
      if (this.windowCache.get(cacheKey) === entry) this.windowCache.delete(cacheKey);
    });
    return p;
  }

  /**
   * Report how complete the evidence behind a query is. CloudTrail returns the
   * newest events first, so when the page cap is hit the OLDEST part of the window
   * is missing. That's usually where an incident starts. Surfacing it lets the agent
   * treat "0 results" there as a visibility gap, not as proof nothing happened.
   */
  async coverage(query: EventQuery): Promise<EvidenceCoverage> {
    const lw = await this.loadWindow(query);
    const window = { requestedStart: lw.requestedStart, requestedEnd: lw.requestedEnd };
    if (lw.complete && !lw.gaps.length) return { complete: true, ...window };
    if (lw.complete) return { complete: false, ...window, note: lw.gaps.join(" ") };
    const loadedFrom = lw.loadedFrom ?? lw.events[0]?.eventTime ?? lw.requestedEnd;
    return {
      complete: false,
      ...window,
      loadedFrom,
      note: [
        `Partial evidence: the CloudTrail page cap was reached, so only events from ` +
          `${loadedFrom} to ${lw.requestedEnd} were loaded. Events between ` +
          `${lw.requestedStart} and ${loadedFrom} are NOT included. Treat missing results ` +
          `in that range as a visibility gap, and narrow since/until to cover it.`,
        ...lw.gaps,
      ].join(" "),
    };
  }

  /** Page through LookupEvents in one Region, up to the page cap. */
  private async lookup(
    client: CloudTrailClient,
    region: string,
    start: Date,
    end: Date,
  ): Promise<{ events: CloudTrailEvent[]; capped: boolean }> {
    const events: CloudTrailEvent[] = [];
    let nextToken: string | undefined;
    let pages = 0;
    do {
      const resp = await client.send(
        new LookupEventsCommand({ StartTime: start, EndTime: end, MaxResults: 50, NextToken: nextToken }),
      );
      for (const raw of resp.Events ?? []) events.push({ ...normalizeLookup(raw), lookupRegion: region });
      nextToken = resp.NextToken;
      pages += 1;
      if (pages >= MAX_LOOKUP_PAGES) return { events, capped: true };
    } while (nextToken);
    return { events, capped: false };
  }

  async searchEvents(query: EventQuery): Promise<CloudTrailEvent[]> {
    // Fetch the requested window once (cached), then filter in memory — same
    // filter contract as the local backend.
    const w = resolveWindow(query);
    const all = (await this.loadWindow(query)).events.filter((e) => matches(e, query, w));
    return query.limit === undefined ? all : all.slice(0, query.limit);
  }

  async aggregateEvents(
    mode: AggregationMode,
    query: EventQuery,
  ): Promise<AggregationBucket[]> {
    const w = resolveWindow(query);
    const events = (await this.loadWindow(query)).events.filter((e) => matches(e, query, w));
    const counts = new Map<string, number>();
    for (const e of events) {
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

  /**
   * Page through the findings of every detector, up to `maxFindings` in all. IDs come
   * 50 per ListFindings page, details 50 per GetFindings call (the API maximum).
   */
  async listFindings(): Promise<FindingList> {
    const detectors = await this.guardduty.send(new ListDetectorsCommand({}));
    const out: FindingList = [];
    for (const detectorId of detectors.DetectorIds ?? []) {
      const ids: string[] = [];
      let nextToken: string | undefined;
      do {
        const page = await this.guardduty.send(
          new ListFindingsCommand({ DetectorId: detectorId, MaxResults: 50, NextToken: nextToken }),
        );
        ids.push(...(page.FindingIds ?? []));
        nextToken = page.NextToken || undefined;
      } while (nextToken && out.length + ids.length < this.maxFindings);
      const room = this.maxFindings - out.length;
      if (ids.length > room || nextToken) out.capped = true;
      for (let i = 0; i < Math.min(ids.length, room); i += 50) {
        const batch = ids.slice(i, Math.min(i + 50, room));
        await this.addFindings(out, detectorId, batch);
      }
      if (out.capped) break;
    }
    return out;
  }

  /** Fetch the details of up to 50 findings and add them to `out`. */
  private async addFindings(out: SecurityFinding[], detectorId: string, ids: string[]): Promise<void> {
    const details = await this.guardduty.send(
      new GetFindingsCommand({ DetectorId: detectorId, FindingIds: ids }),
    );
    for (const f of details.Findings ?? []) {
      out.push({
        id: f.Id ?? "",
        type: f.Type ?? "",
        severity: f.Severity ?? 0,
        title: f.Title ?? "",
        description: f.Description ?? "",
        region: f.Region ?? this.region,
        resource: f.Resource?.ResourceType ?? null,
        createdAt: f.CreatedAt ?? null,
        raw: f as unknown as Record<string, unknown>,
      });
    }
  }

  /**
   * Search the audit log of one EKS cluster in CloudWatch Logs. Exact-match filters run on the
   * server. The shared filter then applies the whole query in memory.
   */
  async searchEksAudit(query: EksAuditQuery): Promise<EksAuditResult | null> {
    const w = resolveWindow(query);
    const to = w.untilMs ?? Date.now();
    const from = w.sinceMs ?? to - DEFAULT_AUDIT_WINDOW_MS;
    const probeEnd = Math.min(from + AUDIT_PROBE_MS, to);
    const filterPattern = auditFilterPattern(query);
    const abortSignal = AbortSignal.timeout(MAX_AUDIT_SEARCH_MS);
    const [loaded, probe, setting, large] = await Promise.all([
      this.loadAudit(query.cluster, from, to, { filterPattern, abortSignal }),
      this.loadAudit(query.cluster, from, probeEnd, { enough: 1, abortSignal }),
      this.auditLogSetting(query.cluster, from, abortSignal),
      // Without a filter, the first search returns the large events too.
      filterPattern
        ? this.loadAudit(query.cluster, from, to, { filterPattern: LARGE_EVENTS_PATTERN, abortSignal }).catch(() => null)
        : undefined,
    ]);
    if (!loaded || !probe) {
      const lastChange = setting.changes.sort((a, b) => a.time.localeCompare(b.time)).at(-1);
      throw new AuditLogUnreadable(
        `There is no log group /aws/eks/${query.cluster}/cluster in ${this.region}. ` +
          (setting.noCluster
            ? "No cluster of this name exists there now. Check the name and the Region."
            : setting.enabledNow === null
              ? "The log setting of the cluster could not be read."
              : setting.enabledNow || lastChange
                ? `The audit log is ${setting.enabledNow ? "on" : "off"} now, and the log group may have been deleted.`
                : setting.changesUnread || from < Date.now() - EVENT_HISTORY_MS
                  ? "The audit log is off, and CloudTrail could not show since when."
                  : "The audit log is off, and CloudTrail shows no change of it since the start of the window.") +
          (lastChange ? ` The log was switched ${lastChange.enabled ? "on" : "off"} at ${lastChange.time}.` : "") +
          " Treat as a visibility gap.",
      );
    }
    const unreadable = [...loaded.unreadable, ...(large?.unreadable ?? [])].sort((a, b) => a - b);
    const coverage = auditCoverage(from, to, {
      stoppedAt: loaded.stoppedAt,
      unreadable: unreadable.length,
      firstUnreadableMs: unreadable[0],
      largeUnsearched: large === null || !!large?.stoppedAt,
      gap: filterPattern || loaded.stoppedAt ? undefined : longestGap(loaded.events, from, Math.min(to, Date.now() - DELIVERY_MS)),
      silentUntilMs: probe.inside || probe.stoppedAt || probe.unreadable.length ? undefined : probeEnd,
      changesFromMs: Date.now() - EVENT_HISTORY_MS,
      ...setting,
    });
    const events = [...loaded.events, ...(large?.events ?? [])];
    const result = filterEksAudit(events, query, { sinceMs: from, untilMs: to }, probe.events);
    if (w.sinceMs === undefined) {
      const only = `No \`since\` was given, so only ${new Date(from).toISOString()} to ${new Date(to).toISOString()} was searched.`;
      result.notLogged = [...(result.notLogged ?? []), only];
    }
    if (to > Date.now() - DELIVERY_MS) {
      const late = "The log arrives with a delay of some minutes, so the newest events can be missing. Search again later.";
      result.notLogged = [...(result.notLogged ?? []), late];
    }
    const window = { start: new Date(from).toISOString(), end: new Date(to).toISOString() };
    return { window, ...(coverage ? { coverage } : {}), ...result };
  }

  /**
   * Load audit events, or return null when the cluster has no log group. The load ends after
   * `enough` events inside the window. `stoppedAt` is set when the time limit ended it.
   */
  private async loadAudit(
    cluster: string,
    from: number,
    to: number,
    opts: { filterPattern?: string; enough?: number; abortSignal: AbortSignal },
  ): Promise<{ events: EksAuditEvent[]; inside: number; unreadable: number[]; stoppedAt?: string } | null> {
    const events: EksAuditEvent[] = [];
    const deadline = Date.now() + MAX_AUDIT_SEARCH_MS;
    let lastRead = from;
    let inside = 0;
    const lines = new AuditLines(!!opts.filterPattern);
    let nextToken: string | undefined;
    try {
      do {
        const resp = await this.logs.send(
          new FilterLogEventsCommand({
            logGroupName: `/aws/eks/${cluster}/cluster`,
            logStreamNamePrefix: "kube-apiserver-audit-",
            startTime: from,
            // An event is logged a moment after the request that it describes.
            endTime: to + AUDIT_LOG_DELAY_MS,
            filterPattern: opts.filterPattern,
            nextToken,
          }),
          { abortSignal: opts.abortSignal },
        );
        for (const e of resp.events ?? []) {
          lastRead = Math.max(lastRead, e.timestamp ?? 0);
          const raw = lines.add(e.message ?? "", e.logStreamName ?? "", e.timestamp ?? 0);
          if (!raw) continue;
          const event = normalizeEksAudit(raw);
          events.push(event);
          if (inWindow(event.time, { sinceMs: from, untilMs: to })) inside += 1;
        }
        nextToken = resp.nextToken;
        if (inside >= (opts.enough ?? Infinity)) return { events, inside, unreadable: [] };
      } while (nextToken && Date.now() < deadline);
    } catch (err) {
      const { name, message } = err as Error;
      if (name === "ResourceNotFoundException") return null;
      if (name === "ValidationException" && /only supported on the Standard log class/i.test(message)) {
        throw new AuditLogUnreadable(ESSENTIALS_LOG_CLASS);
      }
      if (!opts.abortSignal.aborted) throw err;
      nextToken ??= "";
    }
    const stoppedAt = nextToken !== undefined ? new Date(lastRead).toISOString() : undefined;
    return { events, inside, unreadable: lines.unreadable(), stoppedAt };
  }

  /** The audit log setting today and its changes since `from`, as far as they can be read. */
  private async auditLogSetting(
    cluster: string,
    from: number,
    abortSignal: AbortSignal,
  ): Promise<{ enabledNow: boolean | null; changes: AuditLogChange[]; noCluster?: boolean; changesUnread?: boolean }> {
    const changes: AuditLogChange[] = [];
    let enabledNow: boolean;
    try {
      const { cluster: c } = await this.eks.send(new DescribeClusterCommand({ name: cluster }), { abortSignal });
      enabledNow = auditEnabled((c ?? {}) as Record<string, unknown>);
    } catch (err) {
      return { enabledNow: null, changes, noCluster: (err as Error).name === "ResourceNotFoundException" };
    }
    try {
      let nextToken: string | undefined;
      do {
        const resp = await this.cloudtrail.send(
          new LookupEventsCommand({
            LookupAttributes: [{ AttributeKey: "EventName", AttributeValue: "UpdateClusterConfig" }],
            StartTime: new Date(from),
            NextToken: nextToken,
          }),
          { abortSignal },
        );
        for (const e of resp.Events ?? []) {
          const change = auditLogChange(normalizeLookup(e).raw, cluster);
          if (change) changes.push(change);
        }
        nextToken = resp.NextToken;
      } while (nextToken);
      return { enabledNow, changes };
    } catch {
      return { enabledNow, changes, changesUnread: true };
    }
  }

  private exposureClients(): Clients {
    return new Clients(this.region, () => this.account(), this.clientConfig, AbortSignal.timeout(MAX_EXPOSURE_CHECK_MS));
  }

  exposureFacts(kind: ExposureKind, id: string): Promise<ExposureFacts> {
    return readExposureFacts(this.exposureClients(), kind, id);
  }

  allExposureFacts(kind: ExposureKind, after?: string): Promise<ListedFacts> {
    return readAllFacts(this.exposureClients(), kind, after);
  }

  async queryState(
    kind: string,
    selector?: string,
    _region?: string,
  ): Promise<ResourceRecord[]> {
    switch (kind) {
      // List calls are paginated so large accounts are not silently truncated
      // (IAM, for example, returns 100 items per page by default).
      case "iam-users": {
        const users = [];
        for await (const page of paginateListUsers({ client: this.iam }, {})) {
          users.push(...(page.Users ?? []));
        }
        return users
          .filter((u) => !selector || u.UserName === selector)
          .map((u) => ({
            kind: "iam-user",
            id: u.UserName ?? "",
            region: null,
            attributes: u as unknown as Record<string, unknown>,
          }));
      }
      case "iam-access-keys": {
        if (!selector) return [];
        const resp = await this.iam.send(new ListAccessKeysCommand({ UserName: selector }));
        return (resp.AccessKeyMetadata ?? []).map((k) => ({
          kind: "iam-access-key",
          id: k.AccessKeyId ?? "",
          region: null,
          attributes: k as unknown as Record<string, unknown>,
        }));
      }
      case "iam-roles": {
        const roles = [];
        for await (const page of paginateListRoles({ client: this.iam }, {})) {
          roles.push(...(page.Roles ?? []));
        }
        return roles
          .filter((r) => !selector || r.RoleName === selector)
          .map((r) => ({
            kind: "iam-role",
            id: r.RoleName ?? "",
            region: null,
            attributes: r as unknown as Record<string, unknown>,
          }));
      }
      case "ec2-instances": {
        const out: ResourceRecord[] = [];
        for await (const page of paginateDescribeInstances({ client: this.ec2 }, { IncludeManagedResources: true })) {
          for (const res of page.Reservations ?? []) {
            for (const inst of res.Instances ?? []) {
              if (selector && inst.InstanceId !== selector) continue;
              out.push({
                kind: "ec2-instance",
                id: inst.InstanceId ?? "",
                region: this.region,
                attributes: inst as unknown as Record<string, unknown>,
              });
            }
          }
        }
        return out;
      }
      case "s3-buckets": {
        const buckets = [];
        for await (const page of paginateListBuckets({ client: this.s3 }, {})) {
          buckets.push(...(page.Buckets ?? []));
        }
        return buckets
          .filter((b) => !selector || b.Name === selector)
          .map((b) => ({
            kind: "s3-bucket",
            id: b.Name ?? "",
            region: null,
            attributes: b as unknown as Record<string, unknown>,
          }));
      }
      case "eks-clusters": {
        const names: string[] = selector ? [selector] : [];
        if (!selector) {
          for await (const page of paginateListClusters({ client: this.eks }, { include: ["all"] })) {
            names.push(...(page.clusters ?? []));
          }
        }
        const out: ResourceRecord[] = [];
        for (const name of names) {
          const { cluster } = await this.eks.send(new DescribeClusterCommand({ name }));
          const attributes = clusterAttributes((cluster ?? {}) as Record<string, unknown>);
          out.push({ kind: "eks-cluster", id: name, region: this.region, attributes });
        }
        return out;
      }
      case "eks-access-entries": {
        if (!selector) throw new Error("Give the cluster name in selector.");
        const out: ResourceRecord[] = [];
        for await (const page of paginateListAccessEntries({ client: this.eks }, { clusterName: selector })) {
          for (const principalArn of page.accessEntries ?? []) {
            const key = { clusterName: selector, principalArn };
            const [entry, policies] = await Promise.all([
              this.eks.send(new DescribeAccessEntryCommand(key)),
              this.eks.send(new ListAssociatedAccessPoliciesCommand(key)),
            ]);
            out.push({
              kind: "eks-access-entry",
              id: principalArn,
              region: this.region,
              attributes: { ...entry.accessEntry, accessPolicies: policies.associatedAccessPolicies ?? [] },
            });
          }
        }
        return out;
      }
      case "eks-pod-identity-associations": {
        if (!selector) throw new Error("Give the cluster name in selector.");
        const out: ResourceRecord[] = [];
        for await (const page of paginateListPodIdentityAssociations(
          { client: this.eks },
          { clusterName: selector },
        )) {
          for (const { associationId } of page.associations ?? []) {
            // The list leaves out the role, so each association is described.
            const { association } = await this.eks.send(
              new DescribePodIdentityAssociationCommand({ clusterName: selector, associationId }),
            );
            out.push({
              kind: "eks-pod-identity-association",
              id: associationId ?? "",
              region: this.region,
              attributes: { ...association },
            });
          }
        }
        return out;
      }
      default:
        return [];
    }
  }
}
