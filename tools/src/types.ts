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
  /** Free-text substring matched against eventName/principal/userAgent/IP. */
  contains?: string;
  /** Max results to return. */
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

  /** Search CloudTrail evidence. */
  searchEvents(query: EventQuery): Promise<CloudTrailEvent[]>;

  /** Aggregate CloudTrail evidence by a field. */
  aggregateEvents(
    mode: AggregationMode,
    query: EventQuery,
  ): Promise<AggregationBucket[]>;

  /** List security findings (GuardDuty-style). Empty if unavailable. */
  listFindings(region?: string): Promise<SecurityFinding[]>;

  /**
   * Search additional log sources. Optional: a backend that has no such source
   * (e.g. the live AWS backend today) omits these, and the tools report the
   * source as a visibility gap rather than erroring.
   */
  searchDnsQueries?(query: LogQuery): Promise<DnsQuery[]>;
  searchFlowLogs?(query: LogQuery): Promise<FlowLog[]>;
  searchS3AccessLogs?(query: LogQuery): Promise<S3AccessLog[]>;

  /**
   * Query resource/identity state. `kind` selects the resource family:
   * "iam-users" | "iam-access-keys" | "iam-roles" |
   * "s3-buckets" | "ec2-instances" | "eks-clusters" | "eks-access-entries" |
   * "eks-pod-identity-associations". `selector` is an optional id/name; for the last
   * two it is the cluster name.
   */
  queryState(kind: string, selector?: string, region?: string): Promise<ResourceRecord[]>;
}
