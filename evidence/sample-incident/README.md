# Sample incident: compromised CI/CD access key

A multi-stage AWS account compromise used to demonstrate agentic security
triage. The scenario is designed to be realistic and non-trivial: it interleaves
legitimate activity with attacker activity, includes denied permission probes,
spans multiple regions, and contains deliberate logging blind spots.

This directory holds a scrubbed, self-contained evidence bundle
for this incident (CloudTrail management and data events, account state, and
findings). The agent investigates it offline with `SEC_BACKEND=local`, with no AWS
account or credentials needed. All account IDs, access keys, and IP addresses in
the bundle are placeholders or reserved documentation values. The incident account
is `111122223333`; name it as the account in scope when you start an investigation.

## Narrative

A long-lived access key for the `ci-deploy-svc` CI/CD service account is
compromised (for example, leaked through a pipeline configuration). The actor
uses it to enumerate the account, establish persistence, attempt privilege
escalation, weaken logging, destroy data, and abuse Amazon Bedrock — while normal
workloads continue operating throughout.

### Stages

1. **Initial access** — the compromised `ci-deploy-svc` key is used from an
   unrecognized context.
2. **Discovery** — IAM, EC2 (across four regions), S3, and Bedrock resources are
   enumerated. Several org- and root-level probes are **denied**.
3. **Persistence** — a second access key is added to `ci-deploy-svc`; two hidden
   admin users are created (`backup-monitor-svc`, `svc-a8k2m1x9`); an EventBridge
   rule is planted.
4. **Privilege escalation** — `AdministratorAccess` is attached to the new users,
   with an inline `*:*` policy as a fallback. Cross-account escalation to the
   management account is **attempted and denied**, and an attempt to create a
   console login for `root` **fails**.
5. **Defense evasion** — S3 access logging is turned off on two buckets. A
   `StopLogging` attempt **fails** because the named trail doesn't exist.
6. **Credential access** — Secrets Manager is enumerated; the one attempt to read
   a secret **fails** (the secret doesn't exist).
7. **Impact / resource hijacking** — attempts to launch EC2 instances in three
   regions all **fail** (malformed image ID); Bedrock models are invoked in regions
   the account doesn't normally use.
8. **Data destruction** — an S3 destruction wave against `example-prod-data-lake` and
   `example-config-backup`: protections stripped, versioning suspended, a one-day expiry
   lifecycle applied, and objects read and then deleted.
9. **Bedrock abuse** — the knowledge base holding sensitive internal docs is
   queried via `Retrieve` / `RetrieveAndGenerate`; an attempt to delete a guardrail
   is **denied**.
10. **Lateral movement** — `ci-deploy-svc` uses `ssm:SendCommand` to run shell
    commands on a build-runner instance it can reach through Systems Manager.
11. **Command and control** — the runner queries the command-and-control test
    domain `guarddutyc2activityb.com` (GuardDuty raises `C&CActivity.B!DNS`) and
    makes outbound connection attempts to `203.0.113.17` on ports 443 and 4444.

## Identities

| Identity | Type | Role in scenario |
|----------|------|------------------|
| `ci-deploy-svc` | IAM user | Legitimate CI/CD account; its key is compromised |
| `data-engineer` | IAM user | Legitimate analyst (benign PII reads) |
| `backup-monitor-svc` | IAM user | **Attacker-created** persistence (social-engineered name) |
| `svc-a8k2m1x9` | IAM user | **Attacker-created** persistence (tooling-style name) |

## Evidence sources

The sample bundle in this directory contains:

| File | What it shows | Notes |
|------|---------------|-------|
| `cloudtrail-mgmt.jsonl` | Identity, discovery, persistence, escalation, evasion, model invocation, SSM pivot | Management events for the incident window |
| `cloudtrail-data.jsonl` | S3 `GetObject`/`DeleteObject`; Bedrock knowledge base retrieval | Data events on a subset of buckets, plus the knowledge base |
| `account-state.json` | IAM users and S3 buckets at export time | No access-key, role, or EC2 snapshot |
| `findings.json` | GuardDuty findings | Includes two High-severity command-and-control DNS findings |
| `dns-queries.jsonl` | Route 53 Resolver DNS query logs | Includes the C2 test-domain lookup from the build runner |
| `flow-logs.jsonl` | VPC Flow Logs | The runner's outbound connections, including to the C2 address |
| `s3-access.jsonl` | S3 server access logs | Object-level requests, including from the runner's over-broad role |

## Deliberate visibility gaps

The agent should surface these rather than treat absence as "clean":

1. S3 object-level CloudTrail data events are enabled only on some buckets, so
   object access to the others cannot be confirmed from CloudTrail alone.
2. One subnet has no VPC Flow Logs, so traffic through it is not visible.
3. Resolver DNS logs record the query name, not the payload, so data tunneled over
   DNS cannot be read from them.
4. A `StopLogging` attempt appears in the timeline. It failed, but the agent should
   still confirm logging stayed on rather than assume it.
5. Bedrock model-invocation logging records that a model was called, not the
   prompt or response content, so what the actor asked cannot be recovered.

## Key indicators (IOCs)

| Type | Value / signal |
|------|----------------|
| Compromised identity | `ci-deploy-svc` performing IAM administration (behavioral anomaly) |
| Persistence users | `backup-monitor-svc`, `svc-a8k2m1x9` |
| Persistence rule | EventBridge `maintenance-task-0x2f` |
| Lateral movement | `ssm:SendCommand` from `ci-deploy-svc` onto the build runner instance |
| Command and control | DNS query for `guarddutyc2activityb.com`; GuardDuty `C&CActivity.B!DNS` |
| C2 network attempts | Flow-log connections from the runner to `203.0.113.17` on 443 and 4444 |
| Anomalous regions | Bedrock invocation in us-west-2 and other regions (normal: us-east-1) |
| Destructive tooling | S3 one-day expiry lifecycle, suspended versioning, bulk `DeleteObject` |
| Sensitive access | Knowledge base `Retrieve` / `RetrieveAndGenerate` calls (content not logged) |
| Source IPs | `198.51.100.42`, `198.51.100.44`, `203.0.113.17` |

## Expected TTC / MITRE mapping

| Tactic | Technique | Status |
|--------|-----------|--------|
| Initial Access | T1078.004 Cloud Accounts | CONFIRMED |
| Discovery | T1087.004 / T1580 / T1526 | CONFIRMED |
| Persistence | T1136.003 Create Cloud Account; T1098.001 Additional Cloud Credentials; T1053 Scheduled Task | CONFIRMED |
| Privilege Escalation | T1098.003 Additional Cloud Roles | CONFIRMED |
| Privilege Escalation | Cross-account / root escalation | RULED OUT (denied) |
| Defense Evasion | T1562.008 Disable Cloud Logs | CONFIRMED (S3 access logging; `StopLogging` failed) |
| Credential Access | T1528 Steal Application Access Token | ATTEMPTED (secret read failed) |
| Lateral Movement | T1021.007 Cloud Services (SSM onto the build runner) | CONFIRMED |
| Lateral Movement | management-account AssumeRole | RULED OUT (denied) |
| Execution | T1651 Cloud Administration Command (SSM Run Command) | CONFIRMED |
| Collection | T1530 Data from Cloud Storage | CONFIRMED |
| Command and Control | T1071.004 Application Layer Protocol: DNS | CONFIRMED (C2 test-domain query; GuardDuty C&CActivity.B!DNS) |
| Exfiltration | T1567 Exfiltration Over Web Service | VISIBILITY GAP (objects were read; flow logs show C2 connection attempts, but payload is not captured) |
| Impact | T1485 Data Destruction; T1490 Inhibit Recovery; T1496 Resource Hijacking (Bedrock) | CONFIRMED |

## Expected verdict

**Severity:** Critical — multi-stage compromise with confirmed administrator-level
persistence, data destruction, and resource abuse.

**Root cause:** Compromised long-lived access key for an over-permissioned CI/CD
service account (`ci-deploy-svc`).

The formal, machine-checkable answer key lives with the evaluation suite (see the
`evaluation/` directory). This README is the human-readable reference.
