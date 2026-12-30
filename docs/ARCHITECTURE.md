# Architecture

Incident Response Agent is built as layers so the investigation behavior is portable: the same
core runs offline against bundled evidence or live against a read-only AWS account,
and any MCP-compatible agent host can drive it. The Kiro Crew and Codex adapters are
consumers, not the foundation.

## Layers

```
        Agent host
   Kiro Crew | Codex | any MCP client
                    |
                    v
          Workflow specification            (workflow/)
   six-phase system prompt + output schemas + comms rules
                    |
                    v
          Investigation tool server          (tools/)  — MCP, read-only
   evidence_search | evidence_aggregate | query_state | list_findings
   dns_search | network_search | s3_access_search | eks_audit_search
   exposure_check | catalog_lookup
                    |
        +-----------+-----------+
        v                       v
  Evidence backends        TTC catalog        (catalog/)
  local-bundle | aws        public TLP:CLEAR + MITRE
        |                       ^
        v                       |
  Evidence sources -------------+
  bundle (evidence/) | live read-only AWS APIs
```

- **Workflow** (`workflow/`) defines *how* the agent investigates: the six phases,
  the structured output schemas, and the communication guidelines. It is runtime-
  neutral text.
- **Tool server** (`tools/`) is an MCP server exposing ten read-only tools. It is
  backend-agnostic: the tools call an `EvidenceBackend` interface, not AWS directly.
- **Backends** implement that interface. `local-bundle` reads a scrubbed evidence
  export; `aws-readonly` calls live read APIs. Selection is environment-driven.
- **Catalog** (`catalog/`) maps CloudTrail and Kubernetes audit events to TTC / MITRE ATT&CK
  techniques with detection and mitigation guidance.
- **Adapters** (`adapters/kiro-crew/`, `adapters/codex/`) wire the tool server and
  the workflow prompt into a specific host.

## Data flow (one investigation)

1. An analyst describes a suspected event to the agent host.
2. The agent works the six phases, calling tools to gather and correlate evidence.
3. Each tool call goes through the selected backend to either the local bundle or
   live read-only AWS APIs.
   Every evidence result includes `account`, the AWS account ID the evidence comes
   from. When an evidence bundle holds more than one account, `accounts` also lists
   each one with its number of events. The agent checks them against the case scope
   before investigating. For an evidence bundle, a missing file makes its source
   `available: false`, and lines that could not be read are counted in `skippedLines`
   with a `note`.
4. `catalog_lookup` resolves observed events to techniques/tactics.
5. The agent produces a triage assessment against the output schemas, presented as a
   draft for analyst review.

## Backend selection

The tool server reads its backend from the environment (see `tools/`):

- `SEC_BACKEND=local` + `SEC_BUNDLE=<path>` — offline; reads an evidence bundle.
- `SEC_BACKEND=aws` + `AWS_REGION` (+ credentials) — live; read-only AWS APIs.

The server never silently reaches AWS: with nothing configured it errors and asks
for an explicit choice.

## Safety model

- **Read-only API calls.** The `aws-readonly` backend imports only read
  API commands (`LookupEvents`, `FilterLogEvents`, `BatchGetCollection`, `Describe*`, `List*`,
  `Get*`, and STS `GetCallerIdentity`). It has no code path that changes account state. The
  enforcement boundary is IAM: use the least-privilege read-only policy in
  [IAM-POLICY.md](./IAM-POLICY.md).
- **Analyst in the loop.** The agent recommends remediation and drafts assessments;
  it does not act on them. In the Kiro Crew adapter, the agent can use the five
  read-only tools and read local files; file writes and shell commands are denied.
- **No secrets in output.** The workflow forbids echoing secret values; the
  evaluation scorer penalizes any secret that appears in output.

## Evidence sources and their limits

The agent treats missing telemetry as a visibility gap, never as proof of a clean
environment. Known limits:

- **CloudTrail management events** — region-scoped via the live backend, ~90 days of
  history through `LookupEvents`. The configured Region is searched, plus us-east-1 for
  global-service events (IAM, AWS STS, `ConsoleLogin`); if us-east-1 can't be read, the
  result carries a `coverage` note. A single query loads at most 10,000 events per Region; if a
  window holds more, the result includes a `coverage` warning naming the time range
  that wasn't loaded. The offline bundle contains whatever was exported.
- **CloudTrail data events** (S3 object-level, Bedrock knowledge base) — only exist
  where a trail was configured to capture them, and are **not** retrievable through
  the live backend's event-history lookup. Investigate them from delivered logs (the
  bundle, CloudTrail Lake, or a log store).
- **Network telemetry (VPC Flow Logs)** — not read by the tool server. Treat network
  activity, such as data leaving the account, as a visibility gap unless you check it
  separately.
- **Amazon EKS audit log** — read from CloudWatch Logs. Amazon EKS writes it only while the
  cluster has the `audit` log type enabled. A search stops after 40 seconds; the result
  then includes a `coverage` note. The note also says when the log was off. The tool can't
  read a log group of the Essentials (formerly Infrequent Access) log class. A person can
  search it with CloudWatch Logs Insights. The tool returns named fields and leaves out
  request bodies, because these can hold environment variable values and tokens.
- **Exposure settings** (`exposure_check`) — read at the time of the call, so they can differ
  from the settings during the incident. Without an ID, a call checks up to 200 resources in
  the configured region, or buckets in all regions, and stops after 40 seconds. The answer
  lists what it did not check. The offline bundle has the settings of EKS endpoints only.
- **Automated findings** (`list_findings`) — empty if no GuardDuty detector is
  enabled. In live mode it pages through the findings of the configured region, up to
  `SEC_GUARDDUTY_MAX_FINDINGS` (default 2000); past the cap the result has
  `truncated: true` and a note.

## Sample data

The TTC catalog contains only public (TLP:CLEAR) content; see
[catalog/README.md](../catalog/README.md). The bundled sample evidence uses
placeholder and documentation-reserved identifiers only. See the README for the
full layout.
