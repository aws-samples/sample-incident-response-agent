/**
 * Shared investigation types and the evidence-backend interface.
 *
 * The tool server is backend-agnostic: the same tools run against a local
 * scrubbed evidence bundle (the bundled sample or your own exported logs) or against a
 * customer's AWS account using read-only APIs. Both backends implement
 * `EvidenceBackend`.
 *
 * All backends are READ-ONLY. No method mutates AWS state or local data.
 */

import type { ExposureFacts, ExposureKind, ListedFacts } from "./exposure.js";

/** A normalized CloudTrail event (management or data). */
export interface CloudTrailEvent {
  eventTime: string; // ISO 8601
  eventSource: string; // e.g. "iam.amazonaws.com"
  eventName: string; // e.g. "CreateAccessKey"
  awsRegion: string;
  sourceIPAddress: string;
  userAgent: string;
  eventCategory: "Management" | "Data" | string;
  readOnly: boolean | null;
  errorCode: string | null;
  /** Principal identifier (ARN or username) extracted from userIdentity. */
  principal: string;
  /** Access key id used, if present. */
  accessKeyId: string | null;
  /** Account id the event was recorded in. */
  recipientAccountId: string | null;
  /** Live backend: CloudTrail's event ID, used to drop an event two Regions both return. */
  eventId?: string | null;
  /** Live backend: the Region whose CloudTrail event history returned the event. */
  lookupRegion?: string;
  /** Original raw record, backend-specific shape. */
  raw: Record<string, unknown>;
}

/** Filters for searching CloudTrail evidence. Fields combine with AND. */
export interface EventQuery {
  /** Only events at/after this ISO time. */
  since?: string;
  /** Only events at/before this ISO time. */
  until?: string;
  /** Match a specific eventName (exact). */
  eventName?: string;
  /** Match a specific eventSource (exact). */
  eventSource?: string;
  /** Match a principal substring (ARN/username contains). */
  principal?: string;
  /** Match a source IP (exact). */
  sourceIP?: string;
  /** Match a region (exact). */
  region?: string;
  /** Only mutating (write) events when true; only read events when false. */
  mutatingOnly?: boolean;
  /** Only events that failed (have an errorCode) when true. */
  errorsOnly?: boolean;
  /** Free-text substring matched against eventName/principal/userAgent/IP/access key ID (used or issued). */
  contains?: string;
  /** Max results to return. All matches when unset; the tools apply their own default. */
  limit?: number;
}

/** A GuardDuty-style finding. */
export interface SecurityFinding {
  id: string;
  type: string;
  severity: number; // GuardDuty numeric severity
  title: string;
  description: string;
  region: string;
  resource: string | null;
  createdAt: string | null;
  raw: Record<string, unknown>;
}

/** Findings, with `capped` set when a backend stopped reading at its limit and more exist. */
export type FindingList = SecurityFinding[] & { capped?: boolean };

/** A Route 53 Resolver DNS query-log record (normalized). */
export interface DnsQuery {
  queryTimestamp: string;
  queryName: string;
  queryType: string;
  rcode: string;
  srcAddr: string;
  srcInstance: string | null;
  region: string;
  raw: Record<string, unknown>;
}

/** A VPC Flow Log record (normalized; default v2 fields). */
export interface FlowLog {
  start: string; // ISO 8601
  end: string; // ISO 8601
  interfaceId: string;
  srcAddr: string;
  dstAddr: string;
  srcPort: number | null;
  dstPort: number | null;
  protocol: string;
  packets: number | null;
  bytes: number | null;
  action: string; // ACCEPT | REJECT
  logStatus: string;
  raw: Record<string, unknown>;
}

/** An S3 server access log record (normalized). */
export interface S3AccessLog {
  time: string; // ISO 8601
  bucket: string;
  remoteIp: string;
  requester: string;
  operation: string;
  key: string;
  httpStatus: string;
  errorCode: string | null;
  bytesSent: number | null;
  userAgent: string;
  raw: Record<string, unknown>;
}

/**
 * An Amazon EKS audit-log event, reduced to named fields. Values of environment
 * variables, tokens, and secrets are left out.
 */
export interface EksAuditEvent {
  time: string; // ISO 8601
  /** For pod sessions and calls through nodes/proxy: the time when they ended. */
  endTime: string | null;
  auditId: string;
  /** Kubernetes user name. Null when the caller was not authenticated (status 401). */
  user: string | null;
  /** IAM callers only: the ARN and access key ID that CloudTrail also records. */
  principalArn: string | null;
  /** The ARN of the IAM role or user, in the form that eks-access-entries returns. */
  roleArn: string | null;
  accessKeyId: string | null;
  /** Set when the caller acted as another user (kubectl --as), with the groups of that user. */
  impersonatedUser: string | null;
  /** Service account callers only: the pod the token was issued to, and the token's ID. */
  podName: string | null;
  credentialId: string | null;
  /** serviceaccounts/token only: the credentialId that the calls with the new token carry. */
  issuedCredentialId: string | null;
  /**
   * The last address is the one that connected. A client can set the ones before it to any value.
   */
  sourceIPs: string[];
  userAgent: string;
  verb: string;
  /** Resource with its subresource, e.g. "secrets" or "pods/exec". */
  resource: string | null;
  /** Null for the core group. */
  apiGroup: string | null;
  namespace: string | null;
  name: string | null;
  path: string;
  statusCode: number | null;
  /** True for a dry run, which changed nothing. */
  dryRun: true | null;
  decision: string | null; // allow | forbid
  /** The role binding or EKS access policy that allowed the call. */
  allowedBy: string | null;
  /** pods/exec and nodes/proxy only: the command, with most arguments withheld. */
  command: string | null;
  /** What a write set, without values that can hold a secret. */
  change: Record<string, unknown> | null;
}

/** Filters for the EKS audit log. All optional except cluster; AND-combined. */
export interface EksAuditQuery {
  cluster: string;
  since?: string;
  until?: string;
  /** Substring of the user name or ARN, or an access key ID. */
  principal?: string;
  sourceIP?: string;
  verb?: string;
  /** "pods/exec" for one subresource; "pods" for pods and all their subresources. */
  resource?: string;
  namespace?: string;
  mutatingOnly?: boolean;
  errorsOnly?: boolean;
  /** Substring of the object name, pod name, path, user agent, command, or change. */
  contains?: string;
  /** Also return the events that are otherwise set aside. */
  includeManaged?: boolean;
  limit?: number;
}

/** Events that matched the query but were not returned. */
export interface EksAuditSetAside {
  /** Routine events of EKS-managed identities, and kubelet heartbeats. */
  routine: number;
  healthChecks: number;
  /** Number of routine events for each user. */
  users: Record<string, number>;
}

/** One identity, access key, and address with the number of matching requests. */
export interface EksAuditCaller {
  user: string | null;
  principalArn: string | null;
  accessKeyId: string | null;
  sourceIP: string;
  count: number;
  first: string;
  last: string;
}

export interface EksAuditResult {
  /** The time range searched, as ISO 8601 UTC times. */
  window?: { start: string; end: string };
  coverage?: EvidenceCoverage;
  /** What the log cannot answer about the events found. */
  notLogged?: string[];
  setAside?: EksAuditSetAside;
  /** Matching requests, before `limit` is applied. */
  matched: number;
  /** Who made the matching requests, before `limit` is applied. */
  callers: EksAuditCaller[];
  /** For more than 100 callers: how many are left out between the busiest and the rarest. */
  callersOmitted?: number;
  events: EksAuditEvent[];
}

/** Filters for DNS / flow / S3-access queries. All optional; AND-combined. */
export interface LogQuery {
  since?: string;
  until?: string;
  /** Substring match: DNS query name, flow IP, or S3 bucket/key depending on tool. */
  contains?: string;
  /** Exact source IP (flow/S3) or source instance (DNS). */
  sourceIP?: string;
  /** Flow only: ACCEPT or REJECT. */
  action?: string;
  /** S3 only: only entries with an HTTP error (4xx/5xx) when true. */
  errorsOnly?: boolean;
  limit?: number;
}

/** A source of an offline evidence bundle. */
export type LocalSource = "cloudtrail" | "findings" | "state" | "dns" | "flow" | "s3";

/** What the files of one source could not give. */
export interface SourceGaps {
  /** Files that are not in the bundle. */
  missing: string[];
  /** JSON files that could not be parsed. */
  unreadable: string[];
  /** JSONL lines that are not a JSON object and were left out. */
  skippedLines: number;
}

/** A generic resource/state snapshot returned by state queries. */
export interface ResourceRecord {
  kind: string; // e.g. "iam-user", "iam-access-key", "s3-bucket", "ec2-instance"
  id: string;
  region: string | null;
  attributes: Record<string, unknown>;
}

/** Aggregation modes over CloudTrail evidence. */
export type AggregationMode = "eventName" | "principal" | "sourceIP" | "region" | "eventSource";

export interface AggregationBucket {
  key: string;
  count: number;
}

/** How complete the evidence behind a query is. */
export interface EvidenceCoverage {
  complete: boolean;
  requestedStart: string;
  requestedEnd: string;
  /** When incomplete: earliest event time actually loaded. */
  loadedFrom?: string;
  /** When incomplete: plain-language explanation for the agent. */
  note?: string;
}

/**
 * Read-only evidence backend. Implementations must never mutate state.
 */
export interface EvidenceBackend {
  /** Human-readable backend name, e.g. "local-bundle" or "aws:us-east-1". */
  readonly name: string;

  /**
   * Optional: report whether the evidence for a query was fully loaded. Backends
   * that can truncate (e.g. paged live APIs) implement this; others omit it.
   */
  coverage?(query: EventQuery): Promise<EvidenceCoverage>;

  /**
   * The AWS account ID the evidence comes from, or "unknown" if it cannot be
   * determined. Never throws.
   */
  account(): Promise<string>;

  /** Optional: every account the evidence holds, with its number of events, the most first. */
  accounts?(): Promise<{ account: string; events: number }[]>;

  /**
   * Optional, offline bundles: files of a source that are missing or not JSON, and
   * lines left out. Call it after a query of that source.
   */
  sourceGaps?(source: LocalSource): SourceGaps;

  /** Search CloudTrail evidence. */
  searchEvents(query: EventQuery): Promise<CloudTrailEvent[]>;

  /** Aggregate CloudTrail evidence by a field. */
  aggregateEvents(
    mode: AggregationMode,
    query: EventQuery,
  ): Promise<AggregationBucket[]>;

  /** List security findings (GuardDuty-style). Empty if unavailable. */
  listFindings(region?: string): Promise<FindingList>;

  /**
   * Search additional log sources. Optional: a backend that has no such source
   * (e.g. the live AWS backend today) omits these, and the tools report the
   * source as a visibility gap rather than erroring.
   */
  searchDnsQueries?(query: LogQuery): Promise<DnsQuery[]>;
  searchFlowLogs?(query: LogQuery): Promise<FlowLog[]>;
  searchS3AccessLogs?(query: LogQuery): Promise<S3AccessLog[]>;
  /** Resolves to null when the backend has no audit log for the cluster. */
  searchEksAudit?(query: EksAuditQuery): Promise<EksAuditResult | null>;

  /**
   * Optional: read the configuration that decides whether one resource can be reached
   * from the internet. Resolves to null when the backend holds no facts for it.
   */
  exposureFacts?(kind: ExposureKind, id: string): Promise<ExposureFacts | null>;
  /**
   * The same facts for all resources of a kind, starting after the ID in `after`. Stops at a limit
   * of resources or at the time limit.
   */
  allExposureFacts?(kind: ExposureKind, after?: string): Promise<ListedFacts | null>;

  /**
   * Query resource/identity state. `kind` selects the resource family:
   * "iam-users" | "iam-access-keys" | "iam-roles" |
   * "s3-buckets" | "ec2-instances" | "eks-clusters" | "eks-access-entries" |
   * "eks-pod-identity-associations". `selector` is an optional id/name; for the last
   * two it is the cluster name.
   */
  queryState(kind: string, selector?: string, region?: string): Promise<ResourceRecord[]>;
}
