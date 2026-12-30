/**
 * MCP tool definitions for the investigation server.
 *
 * All tools are read-only. They operate through an EvidenceBackend (local bundle
 * or live read-only AWS) and the public TTC catalog. Tool results are returned as
 * JSON text content. Every evidence result includes `account`: the AWS account ID
 * the evidence comes from, so the agent can check it against the case scope.
 */

import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type {
  AggregationMode,
  EksAuditQuery,
  EksAuditResult,
  EventQuery,
  EvidenceBackend,
  LocalSource,
  LogQuery,
} from "./types.js";
import { AuditLogUnreadable } from "./eks-audit.js";
import { EXPOSURE_KINDS } from "./exposure-kinds.js";
import { judgeAll, judgeExposure, type ExposureKind } from "./exposure.js";
import { resolveWindow, windowBounds } from "./time-window.js";
import {
  NO_MAPPING,
  techniquesForEvent,
  techniqueById,
  techniquesForTactic,
} from "../../catalog/load.js";

/**
 * Include a coverage warning only when the evidence was NOT fully loaded, so normal
 * results stay unchanged and a truncated window is impossible for the agent to miss.
 */
async function coverageField(backend: EvidenceBackend, q: EventQuery) {
  if (!backend.coverage) return {};
  const c = await backend.coverage(q);
  return c.complete ? {} : { coverage: c };
}

/**
 * The window a CloudTrail search covered, as ISO 8601 UTC times. On AWS it is the range
 * sent to CloudTrail, with the default lookback when there is no `since`. In a bundle,
 * null means no bound: the whole bundle on that side.
 */
async function windowField(backend: EvidenceBackend, q: EventQuery) {
  if (backend.coverage) {
    const c = await backend.coverage(q);
    return { window: { start: c.requestedStart, end: c.requestedEnd } };
  }
  return { window: windowBounds(resolveWindow(q)) };
}

/**
 * Fields every evidence result starts with: where the evidence comes from. When the
 * evidence holds more than one account, `accounts` lists them all; `account` stays the
 * one with the most events.
 */
async function source(backend: EvidenceBackend) {
  const base = { backend: backend.name, account: await backend.account() };
  const accounts = (await backend.accounts?.()) ?? [];
  if (accounts.length < 2) return base;
  return {
    ...base,
    accounts,
    accountsNote:
      `The evidence holds events from ${accounts.length} accounts. \`account\` is the one with the most ` +
      "events. Check each account against the case scope.",
  };
}

/**
 * What the files of an offline source could not give: missing or non-JSON files and
 * lines left out. Empty when nothing is missing, so normal results stay unchanged.
 */
function readGaps(backend: EvidenceBackend, kind: LocalSource, what: string) {
  const g = backend.sourceGaps?.(kind);
  if (!g) return {};
  const notes = [
    ...g.missing.map((f) => `${f} is not in the evidence bundle, so ${what} from it are not searched.`),
    ...g.unreadable.map((f) => `${f} could not be read as JSON, so ${what} from it are not searched.`),
    ...(g.skippedLines ? [`${g.skippedLines} line(s) could not be read and were left out.`] : []),
  ];
  if (!notes.length) return {};
  return {
    ...(g.skippedLines ? { skippedLines: g.skippedLines } : {}),
    note: `${notes.join(" ")} Treat what is missing as a visibility gap.`,
  };
}

/** Results a search returns when the query sets no `limit`. */
const DEFAULT_LIMIT = 100;

/**
 * Cut a result list to `limit`. `total` counts the matches before the cut, and
 * `truncated` says whether any were left out, so a short list is never read as complete.
 */
function cut<T>(all: T[], limit: number | undefined) {
  const items = all.slice(0, limit ?? DEFAULT_LIMIT);
  return { count: items.length, total: all.length, truncated: items.length < all.length, items };
}

function json(data: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(data, null, 2) }] };
}

const eventQueryShape = {
  since: z.string().optional().describe("Only events at/after this ISO 8601 time; a time without a zone is UTC. Without it the live backend searches the last SEC_LOOKBACK_DAYS days (default 14). `window` in the result shows the range searched"),
  until: z.string().optional().describe("Only events at/before this ISO 8601 time; a time without a zone is UTC"),
  eventName: z.string().optional().describe("Exact CloudTrail eventName, e.g. CreateAccessKey"),
  eventSource: z.string().optional().describe("Exact eventSource, e.g. iam.amazonaws.com"),
  principal: z.string().optional().describe("Substring match against principal ARN/username"),
  sourceIP: z.string().optional().describe("Exact source IP address"),
  region: z.string().optional().describe("Exact AWS region"),
  mutatingOnly: z.boolean().optional().describe("true = only write events; false = only read events"),
  errorsOnly: z.boolean().optional().describe("true = only events that failed (have an errorCode)"),
  contains: z.string().optional().describe("Free-text substring over eventName/principal/userAgent/IP/access key ID (the caller's, or one the call returned)"),
  limit: z.number().int().positive().max(1000).optional().describe("Max results (default 100). `total` and `truncated` show what was left out"),
};

/**
 * MCP tool annotations shared by every tool. All tools only read evidence, so they
 * advertise readOnlyHint=true. Hosts use this to decide approval behavior — e.g.
 * Codex's `default_tools_approval_mode = "writes"` prompts for any tool that is NOT
 * marked read-only. These are hints to the host, not an enforcement boundary; AWS
 * read-only access is enforced by the IAM policy on the supplied credentials.
 */
const READ_ONLY_TOOL = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
} as const;

export function registerTools(server: McpServer, backend: EvidenceBackend): void {
  // --- evidence_search -----------------------------------------------------
  server.registerTool(
    "evidence_search",
    {
      title: "Search CloudTrail evidence",
      description:
        "Search CloudTrail events (management and, for the local bundle, data events) " +
        "with combinable filters. Returns matching normalized events, plus the `account` " +
        "the evidence comes from (check it against the case scope). `total` counts all " +
        "matches and `truncated` is true when `limit` left some out. Read-only.",
      inputSchema: eventQueryShape,
      annotations: READ_ONLY_TOOL,
    },
    async (args) => {
      const { limit, ...query } = args as EventQuery;
      const { items, ...counts } = cut(await backend.searchEvents(query), limit);
      return json({
        ...(await source(backend)),
        ...(await windowField(backend, query)),
        ...(await coverageField(backend, query)),
        ...readGaps(backend, "cloudtrail", "CloudTrail events"),
        ...counts,
        events: items,
      });
    },
  );

  // --- evidence_aggregate --------------------------------------------------
  server.registerTool(
    "evidence_aggregate",
    {
      title: "Aggregate CloudTrail evidence",
      description:
        "Count CloudTrail events grouped by a field (eventName, principal, sourceIP, " +
        "region, or eventSource), with the same filters as evidence_search. Useful for " +
        "spotting bursts, enumeration, and anomalous principals. Read-only.",
      inputSchema: {
        mode: z
          .enum(["eventName", "principal", "sourceIP", "region", "eventSource"])
          .describe("Field to group by"),
        ...eventQueryShape,
      },
      annotations: READ_ONLY_TOOL,
    },
    async (args) => {
      const { mode, ...query } = args as { mode: AggregationMode } & EventQuery;
      const buckets = await backend.aggregateEvents(mode, query);
      return json({
        ...(await source(backend)),
        ...(await windowField(backend, query)),
        ...(await coverageField(backend, query)),
        ...readGaps(backend, "cloudtrail", "CloudTrail events"),
        mode,
        buckets,
      });
    },
  );

  // --- list_findings -------------------------------------------------------
  server.registerTool(
    "list_findings",
    {
      title: "List security findings",
      description:
        "List GuardDuty-style security findings, with optional filters to narrow a long " +
        "list (for example, to find the alert that opened a case). Returns an empty list " +
        "when no detector/findings are available (treat as a visibility gap, not 'clean'). " +
        "Read-only.",
      inputSchema: {
        region: z.string().optional().describe("Filter findings to a region (local bundle only)"),
        type: z.string().optional().describe("Substring match on the finding type, e.g. C&CActivity or S3"),
        minSeverity: z
          .number()
          .optional()
          .describe("Only findings with severity >= this (GuardDuty scale 1-8+)"),
        resourceType: z
          .string()
          .optional()
          .describe("Substring match on the affected resource type, e.g. Instance, AccessKey, S3Bucket"),
        contains: z.string().optional().describe("Substring match over type, title, and description"),
        limit: z.number().int().positive().max(1000).optional().describe("Max results (default 100)"),
      },
      annotations: READ_ONLY_TOOL,
    },
    async (args) => {
      const a = args as {
        region?: string;
        type?: string;
        minSeverity?: number;
        resourceType?: string;
        contains?: string;
        limit?: number;
      };
      const all = await backend.listFindings(a.region);
      const needle = a.contains?.toLowerCase();
      const filtered = all.filter(
        (f) =>
          (!a.type || f.type.toLowerCase().includes(a.type.toLowerCase())) &&
          (a.minSeverity === undefined || f.severity >= a.minSeverity) &&
          (!a.resourceType ||
            (f.resource ?? "").toLowerCase().includes(a.resourceType.toLowerCase())) &&
          (!needle ||
            `${f.type} ${f.title} ${f.description}`.toLowerCase().includes(needle)),
      );
      // Highest severity first, so the most important alerts surface at the top.
      filtered.sort((x, y) => y.severity - x.severity);
      const { items, ...counts } = cut(filtered, a.limit);
      return json({
        ...(await source(backend)),
        ...readGaps(backend, "findings", "findings"),
        ...counts,
        // The backend stopped at its cap: `total` counts only the findings it read.
        ...(all.capped
          ? {
              truncated: true,
              note:
                `Only the first ${all.length} findings were read (cap: SEC_GUARDDUTY_MAX_FINDINGS). ` +
                "More exist. Treat findings past the cap as a visibility gap, or raise the cap.",
            }
          : {}),
        findings: items,
      });
    },
  );

  // --- query_state ---------------------------------------------------------
  server.registerTool(
    "query_state",
    {
      title: "Query resource / identity state",
      description:
        "Query current resource and identity state. kinds: iam-users, iam-access-keys " +
        "(requires selector=username), iam-roles, ec2-instances, s3-buckets, eks-clusters " +
        "(endpoint access, log settings), eks-access-entries and eks-pod-identity-associations " +
        "(both require selector=cluster name). Read-only.",
      inputSchema: {
        kind: z
          .enum([
            "iam-users",
            "iam-access-keys",
            "iam-roles",
            "ec2-instances",
            "s3-buckets",
            "eks-clusters",
            "eks-access-entries",
            "eks-pod-identity-associations",
          ])
          .describe("Resource family to query"),
        selector: z.string().optional().describe("Optional id/name filter (username for iam-access-keys, cluster name for the eks kinds)"),
        region: z.string().optional().describe("Not used yet. Live EC2 results come from the server's configured AWS_REGION"),
      },
      annotations: READ_ONLY_TOOL,
    },
    async (args) => {
      const { kind, selector, region } = args as {
        kind: string;
        selector?: string;
        region?: string;
      };
      const records = await backend.queryState(kind, selector, region);
      const gaps = readGaps(backend, "state", "records");
      const base = { ...(await source(backend)), kind, count: records.length };
      if (!kind.startsWith("eks-")) return json({ ...base, ...gaps, records });
      const notes = [
        records.length
          ? ""
          : "No record was found. Check the name and the Region. An evidence bundle may not contain this kind.",
        kind === "eks-access-entries"
          ? "Only access entries are listed. The aws-auth ConfigMap, if authenticationMode includes CONFIG_MAP, and an " +
            "OIDC identity provider of the cluster can admit more users."
          : "",
      ];
      const note = notes.filter(Boolean).join(" ");
      return json({ ...base, ...(note ? { note } : {}), records });
    },
  );

  // --- catalog_lookup ------------------------------------------------------
  server.registerTool(
    "catalog_lookup",
    {
      title: "Look up threat techniques (TTC / MITRE)",
      description:
        "Map evidence to threat techniques using the public catalog. Provide exactly one " +
        "of: event (CloudTrail or Kubernetes audit event -> techniques), techniqueId, or tacticId " +
        "(e.g. TA0003). Returns technique id, name, tactics, events, detection/mitigation, and refs. " +
        "Several techniques for one event are candidates. `when` in `kubernetesEvents` says in which " +
        "case one applies.",
      inputSchema: {
        event: z
          .string()
          .optional()
          .describe(
            "CloudTrail event, e.g. iam:CreateAccessKey, or verb:resource of an eks_audit_search event, " +
              "e.g. create:clusterrolebindings or get:pods/exec",
          ),
        techniqueId: z.string().optional().describe("Technique id, e.g. T1496.A007"),
        tacticId: z.string().optional().describe("MITRE tactic id, e.g. TA0003"),
      },
      annotations: READ_ONLY_TOOL,
    },
    async (args) => {
      const { event, techniqueId, tacticId } = args as {
        event?: string;
        techniqueId?: string;
        tacticId?: string;
      };
      if (event) {
        const techniques = techniquesForEvent(event);
        return json({ query: { event }, ...(techniques.length ? {} : { note: NO_MAPPING }), techniques });
      }
      if (techniqueId) {
        const t = techniqueById(techniqueId);
        return json({ query: { techniqueId }, technique: t ?? null });
      }
      if (tacticId) return json({ query: { tacticId }, techniques: techniquesForTactic(tacticId) });
      return json({ error: "Provide exactly one of: event, techniqueId, tacticId" });
    },
  );

  // --- Shared filters for the additional log-source tools ------------------
  const logQueryShape = {
    since: z.string().optional().describe("Only records at/after this ISO 8601 time; a time without a zone is UTC"),
    until: z.string().optional().describe("Only records at/before this ISO 8601 time; a time without a zone is UTC"),
    contains: z.string().optional().describe("Substring filter (see each tool for what it matches)"),
    sourceIP: z.string().optional().describe("Exact source IP (flow/S3) or source instance id (DNS)"),
    limit: z.number().int().positive().max(1000).optional().describe("Max results (default 100). `total` and `truncated` show what was left out"),
  };

  /**
   * Run a log-source search when the backend provides it, or return a clear
   * visibility-gap note when it does not (e.g. the live AWS backend has no such
   * source today). An available source returns `total` and `truncated`, so the agent
   * can tell a complete empty result from a cut one.
   */
  async function logResult<T>(
    fn: ((q: LogQuery) => Promise<T[]>) | undefined,
    sourceName: string,
    kind: LocalSource,
    q: LogQuery,
  ) {
    const base = await source(backend);
    if (!fn) {
      return json({
        ...base,
        available: false,
        note: `${sourceName} is not available from this backend. Treat as a visibility gap.`,
        count: 0,
        total: 0,
        truncated: false,
        records: [],
      });
    }
    const { limit, ...query } = q;
    const all = await fn(query);
    // An offline bundle without the file of this source cannot answer for it.
    const missing = backend.sourceGaps?.(kind).missing ?? [];
    if (missing.length) {
      return json({
        ...base,
        available: false,
        note: `${missing.join(", ")} is not in the evidence bundle. Treat ${sourceName} as a visibility gap.`,
        count: 0,
        total: 0,
        truncated: false,
        records: [],
      });
    }
    const { items, ...counts } = cut(all, limit);
    const window = windowBounds(resolveWindow(query));
    const gaps = readGaps(backend, kind, `${sourceName} records`);
    return json({ ...base, available: true, window, ...gaps, ...counts, records: items });
  }

  // --- dns_search ----------------------------------------------------------
  server.registerTool(
    "dns_search",
    {
      title: "Search Route 53 Resolver DNS query logs",
      description:
        "Search VPC DNS resolver query logs. `contains` matches the query name " +
        "(e.g. a C2 domain); `sourceIP` matches the querying instance id or address. " +
        "Read-only. Empty or unavailable results are a visibility gap, not 'clean'.",
      inputSchema: logQueryShape,
      annotations: READ_ONLY_TOOL,
    },
    async (args) => logResult(backend.searchDnsQueries?.bind(backend), "DNS query logs", "dns", args as LogQuery),
  );

  // --- network_search ------------------------------------------------------
  server.registerTool(
    "network_search",
    {
      title: "Search VPC Flow Logs",
      description:
        "Search VPC Flow Logs for connections. `contains` matches src/dst IP or dst " +
        "port; `sourceIP` matches either endpoint; `action` filters ACCEPT or REJECT. " +
        "Read-only. Empty or unavailable results are a visibility gap, not 'clean'.",
      inputSchema: {
        ...logQueryShape,
        action: z.enum(["ACCEPT", "REJECT"]).optional().describe("Only ACCEPT or only REJECT flows"),
      },
      annotations: READ_ONLY_TOOL,
    },
    async (args) => logResult(backend.searchFlowLogs?.bind(backend), "VPC Flow Logs", "flow", args as LogQuery),
  );

  // --- s3_access_search ----------------------------------------------------
  server.registerTool(
    "s3_access_search",
    {
      title: "Search S3 server access logs",
      description:
        "Search S3 server access logs for object-level requests. `contains` matches " +
        "bucket, key, or operation; `sourceIP` matches the remote IP; `errorsOnly` keeps " +
        "only HTTP errors. Read-only. Empty or unavailable results are a visibility gap.",
      inputSchema: {
        ...logQueryShape,
        errorsOnly: z.boolean().optional().describe("Only requests that returned an HTTP error"),
      },
      annotations: READ_ONLY_TOOL,
    },
    async (args) => logResult(backend.searchS3AccessLogs?.bind(backend), "S3 server access logs", "s3", args as LogQuery),
  );

  // --- eks_audit_search ----------------------------------------------------
  server.registerTool(
    "eks_audit_search",
    {
      title: "Search the Amazon EKS audit log",
      description:
        "Search the Kubernetes audit log of one Amazon EKS cluster: who called the Kubernetes " +
        "API, from where, on what, and whether it was allowed. `accessKeyId` and `principalArn` " +
        "link a caller to CloudTrail. In `sourceIPs` only the last address is certain, because a " +
        "client can write the ones before it. `callers` lists who made the matching requests, also past " +
        "`limit`. If there are more than 100, it has the 50 busiest and the 50 rarest, and `callersOmitted` " +
        "counts the others. " +
        "Routine events of EKS-managed identities and health checks are only counted, in " +
        "`setAside`. Report what `notLogged` and `coverage` say as visibility gaps. Read-only. " +
        "Empty or unavailable results are a visibility gap, not 'clean'.",
      inputSchema: {
        cluster: z.string().regex(/^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/).describe("EKS cluster name"),
        since: z.string().optional().describe("Only events at/after this ISO 8601 time; a time without a zone is UTC (live default: one hour before until)"),
        until: z.string().optional().describe("Only events at/before this ISO 8601 time; a time without a zone is UTC"),
        principal: z
          .string()
          .optional()
          .describe("Substring match on the Kubernetes user name or IAM ARN, or an access key ID"),
        sourceIP: z.string().optional().describe("Exact source IP address"),
        verb: z.string().optional().describe("Exact verb, e.g. create, list, delete"),
        resource: z
          .string()
          .optional()
          .describe("Resource in lower case and plural, without its API group, e.g. secrets; pods/exec for one subresource"),
        namespace: z.string().optional().describe("Exact namespace"),
        mutatingOnly: z
          .boolean()
          .optional()
          .describe("true = only changes and sessions into pods (exec, attach, port-forward); false = only reads"),
        errorsOnly: z.boolean().optional().describe("true = only refused or failed requests (status 400 or higher)"),
        contains: z
          .string()
          .optional()
          .describe(
            "Substring over object name, pod name, credential ID, path, user agent, command, and change, " +
              "but not over what the answer withholds or cuts",
          ),
        includeManaged: z
          .boolean()
          .optional()
          .describe("true = also return the events that are otherwise only counted in setAside"),
        limit: z.number().int().positive().max(1000).optional().describe("Max results (default 100)"),
      },
      annotations: READ_ONLY_TOOL,
    },
    async (args) => {
      const query = args as EksAuditQuery;
      // The audit log has verbs and resource names in lower case.
      query.verb = query.verb?.trim().toLowerCase();
      query.resource = query.resource?.trim().toLowerCase();
      const base = { ...(await source(backend)), cluster: query.cluster };
      let note = "The EKS audit log is not available for this cluster. Treat as a visibility gap.";
      let result: EksAuditResult | null = null;
      try {
        result = (await backend.searchEksAudit?.(query)) ?? null;
      } catch (err) {
        if (!(err instanceof AuditLogUnreadable)) throw err;
        note = err.message;
      }
      if (!result) {
        return json({
          ...base,
          available: false,
          note,
          count: 0,
          events: [],
        });
      }
      // Empty fields are left out to keep long lists short.
      const events = result.events.map((e) =>
        Object.fromEntries(Object.entries(e).filter(([, v]) => v !== null)),
      );
      return json({
        ...base,
        available: true,
        ...result,
        count: events.length,
        total: result.matched,
        truncated: events.length < result.matched,
        events,
      });
    },
  );

  // --- exposure_check ------------------------------------------------------
  server.registerTool(
    "exposure_check",
    {
      title: "Check exposure to the internet",
      description:
        "Check whether a resource can be reached from the internet, who can use it then, and who data is " +
        "shared with. Returns a verdict, each step of the path and what it lets in, any reads that failed, " +
        "and what the tool doesn't check. The verdict describes the configuration at `readAt`, not at " +
        "the time of the incident. In an evidence bundle, that is the time of the export. An answer " +
        "without an ID has short rows, and a check with the ID has the steps. To date a change, count " +
        "the events by eventName with evidence_aggregate, and search each name that is also in " +
        "`changeEvents` with evidence_search. Set `since` in both to a time before the incident, and no " +
        "filter besides eventName and the time. If the answer names an `eventsRegion`, the events are " +
        "recorded there, and the live backend searches only its own AWS_REGION: an empty result from " +
        "another Region is a visibility gap. Read-only. The tool reads settings and tests no connection. " +
        "`unknown` is a visibility gap, never 'not exposed'.",
      inputSchema: {
        kind: z
          .enum(EXPOSURE_KINDS)
          .describe(
            "Kind of resource. resource-policy covers KMS keys, queues, topics, secrets, IAM roles, repositories, " +
              "file systems, and tables. network-interface also finds the owner of a public IP address",
          ),
        id: z
          .string()
          .min(1)
          .optional()
          .describe(
            "Name or ID. An ARN for resource-policy, msk-cluster, app-runner-service, and global-accelerator. " +
              "The full name for dns-record. Without it, the tool checks up to 200 resources of the kind in the Region, and buckets of all Regions",
          ),
        after: z.string().min(1).optional().describe("Without an ID only: the `next` of the answer before, to go on with the resources behind it"),
      },
      annotations: READ_ONLY_TOOL,
    },
    async (args) => {
      const { kind, id, after } = args as { kind: ExposureKind; id?: string; after?: string };
      const base = { ...(await source(backend)), kind, id };
      if (!id) {
        const all = await backend.allExposureFacts?.(kind, after);
        if (all) return json({ ...base, available: true, ...judgeAll(kind, all) });
      }
      const facts = (id && (await backend.exposureFacts?.(kind, id))) || null;
      if (!facts) {
        return json({
          ...base,
          available: false,
          verdict: "unknown",
          note: "This backend holds no configuration for the resource. Treat as a visibility gap.",
        });
      }
      return json({ ...base, available: true, ...judgeExposure(facts) });
    },
  );
}
