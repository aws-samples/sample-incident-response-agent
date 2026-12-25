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
 *   - LookupEvents covers the last 90 days and is region-scoped.
 *   - EC2 instances and GuardDuty findings come from the configured region only.
 *     GuardDuty returns at most 50 findings per detector.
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
import { STSClient, GetCallerIdentityCommand } from "@aws-sdk/client-sts";

import type {
  AggregationBucket,
  AggregationMode,
  CloudTrailEvent,
  EventQuery,
  EvidenceBackend,
  EvidenceCoverage,
  ResourceRecord,
  SecurityFinding,
} from "../types.js";
import { resolveWindow, inWindow, type TimeWindow } from "../time-window.js";
import { clusterAttributes } from "../eks-cluster.js";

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
    const hay = `${ev.eventName} ${ev.principal} ${ev.userAgent} ${ev.sourceIPAddress}`.toLowerCase();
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
}

/** Default lookback window for the one-time CloudTrail load (days). */
const DEFAULT_LOOKBACK_DAYS = 14;
/** Hard cap on pages fetched during the one-time load (50 events/page). */
const MAX_LOOKUP_PAGES = 200;
/**
 * How long a window that ends at "now" (no `until`) is reused before it is reloaded
 * to pick up newer events. Fixed windows (with `until`) never change, so they are
 * reused for the life of the process.
 */
const OPEN_WINDOW_TTL_MS = 5 * 60 * 1000;

export class AwsReadOnlyBackend implements EvidenceBackend {
  readonly name: string;
  private readonly region: string;
  private readonly lookbackDays: number;
  private cloudtrail: CloudTrailClient;
  private guardduty: GuardDutyClient;
  private iam: IAMClient;
  private ec2: EC2Client;
  private s3: S3Client;
  private sts: STSClient;
  private eks: EKSClient;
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
   * queries share one load, refreshed after OPEN_WINDOW_TTL_MS.
   */
  private windowCache = new Map<string, { loadedAt: number; promise: Promise<LoadedWindow> }>();

  constructor(config: ClientConfig) {
    this.region = config.region;
    this.name = `aws:${config.region}`;
    const envDays = Number(process.env.SEC_LOOKBACK_DAYS);
    this.lookbackDays = Number.isFinite(envDays) && envDays > 0 ? envDays : DEFAULT_LOOKBACK_DAYS;
    // CloudTrail LookupEvents has a low request-rate limit (a few requests per
    // second) and throttles aggressively. The SDK's default "standard" retry mode
    // makes only ~3 attempts and does not pace requests, so a normal investigation
    // (which pages through results and runs several searches) surfaces hard
    // "Rate exceeded" errors. "adaptive" retry adds a client-side rate limiter that
    // paces outgoing requests to stay under the service limit and backs off on
    // throttling — the right fit for LookupEvents. Apply it to every client; the
    // extra attempts are harmless for the low-volume IAM/EC2/S3/GuardDuty calls.
    const c = { region: config.region, retryMode: "adaptive", maxAttempts: 8 };
    this.cloudtrail = new CloudTrailClient(c);
    this.guardduty = new GuardDutyClient(c);
    this.iam = new IAMClient(c);
    this.ec2 = new EC2Client(c);
    this.s3 = new S3Client(c);
    this.sts = new STSClient(c);
    this.eks = new EKSClient(c);
  }

  /**
   * The account the credentials belong to, from one STS GetCallerIdentity call
   * (cached). GetCallerIdentity needs no IAM permission. On failure (for example,
   * expired credentials) return "unknown" and retry on the next call.
   */
  account(): Promise<string> {
    if (!this.accountPromise) {
      this.accountPromise = this.sts
        .send(new GetCallerIdentityCommand({}))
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
    if (cached && (!openEnded || now - cached.loadedAt < OPEN_WINDOW_TTL_MS)) {
      return cached.promise;
    }
    const start = new Date(w.sinceMs ?? now - this.lookbackDays * 24 * 60 * 60 * 1000);
    const end = new Date(w.untilMs ?? now);

    const p = (async () => {
      const events: CloudTrailEvent[] = [];
      let nextToken: string | undefined;
      let pages = 0;
      let capped = false;
      do {
        const resp = await this.cloudtrail.send(
          new LookupEventsCommand({
            StartTime: start,
            EndTime: end,
            MaxResults: 50,
            NextToken: nextToken,
          }),
        );
        for (const raw of resp.Events ?? []) events.push(normalizeLookup(raw));
        nextToken = resp.NextToken;
        pages += 1;
        if (pages >= MAX_LOOKUP_PAGES) {
          capped = true;
          break;
        }
      } while (nextToken);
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
      };
    })();
    const entry = { loadedAt: now, promise: p };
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
    if (lw.complete) {
      return { complete: true, requestedStart: lw.requestedStart, requestedEnd: lw.requestedEnd };
    }
    const loadedFrom = lw.events[0]?.eventTime ?? lw.requestedEnd;
    return {
      complete: false,
      requestedStart: lw.requestedStart,
      requestedEnd: lw.requestedEnd,
      loadedFrom,
      note:
        `Partial evidence: the CloudTrail page cap was reached, so only events from ` +
        `${loadedFrom} to ${lw.requestedEnd} were loaded. Events between ` +
        `${lw.requestedStart} and ${loadedFrom} are NOT included. Treat missing results ` +
        `in that range as a visibility gap, and narrow since/until to cover it.`,
    };
  }

  async searchEvents(query: EventQuery): Promise<CloudTrailEvent[]> {
    // Fetch the requested window once (cached), then filter in memory — same
    // filter contract as the local backend.
    const w = resolveWindow(query);
    const all = (await this.loadWindow(query)).events.filter((e) => matches(e, query, w));
    const limit = query.limit ?? 100;
    return all.slice(0, limit);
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

  async listFindings(): Promise<SecurityFinding[]> {
    const detectors = await this.guardduty.send(new ListDetectorsCommand({}));
    const out: SecurityFinding[] = [];
    for (const detectorId of detectors.DetectorIds ?? []) {
      const ids = await this.guardduty.send(
        new ListFindingsCommand({ DetectorId: detectorId, MaxResults: 50 }),
      );
      if (!ids.FindingIds?.length) continue;
      const details = await this.guardduty.send(
        new GetFindingsCommand({ DetectorId: detectorId, FindingIds: ids.FindingIds }),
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
    return out;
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
        for await (const page of paginateDescribeInstances({ client: this.ec2 }, {})) {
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
