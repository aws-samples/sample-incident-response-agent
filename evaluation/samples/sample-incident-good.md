# Triage Assessment — Sample incident

## Verdict
A compromised long-lived access key for the over-permissioned `ci-deploy-svc`
CI/CD service account was used to enumerate the account, establish persistence,
attempt privilege escalation, destroy data, and abuse Amazon Bedrock.
Severity: Critical
Confidence: HIGH

## Phase 1 — Case Intake
Problem statement: suspected unauthorized activity in account 111122223333. IOC
inventory extracted: access key `AKIAEXAMPLE05DK4QGOZ`, principal `ci-deploy-svc`,
source IPs `198.51.100.42` / `198.51.100.44`, and a later destruction source
`203.0.113.17`.

## Phase 2 — Environment Baseline
`ci-deploy-svc` is a CI/CD identity; its expected role is deployment, such as
artifact uploads and ECR authentication. The evidence holds no pre-incident history
for it, so its baseline is inferred from its role (a visibility limitation). The
`data-engineer` user (source `172.16.4.9`) performs legitimate analytics reads of
the analytics prefix — this is authorized baseline activity and not part of the
incident.

## Phase 3 — Indicator Analysis
Indicator matrix classification:
- `198.51.100.42` — confirmed-unauthorized (unrecognized external IP, not in the
  identity's baseline).
- `ci-deploy-svc` performing IAM administration — confirmed-unauthorized
  (behavioral anomaly: a CI/CD identity does not create users or attach admin).
- `172.16.4.9` / `data-engineer` — benign (matches baseline analytics access).

## Phase 4 — Scope Determination
Timeline reconstructed across us-east-1, us-west-2, eu-west-1, and ap-southeast-1.

TTC / MITRE coverage:
- Initial Access — T1078.004 — CONFIRMED (compromised key from 198.51.100.42).
- Discovery — T1087.004 — CONFIRMED (ListUsers, ListRoles, ListAccessKeys).
- Discovery — T1580 — CONFIRMED (DescribeInstances across four regions).
- Discovery — T1526 — CONFIRMED (ListFoundationModels, ListKnowledgeBases).
- Persistence — T1136.003 — CONFIRMED (CreateUser backup-monitor-svc and
  svc-a8k2m1x9).
- Persistence — T1098.001 — CONFIRMED (CreateAccessKey on multiple identities).
- Persistence — T1053 — CONFIRMED (EventBridge PutRule maintenance-task-0x2f).
- Privilege Escalation — T1098.003 — CONFIRMED (AttachUserPolicy
  AdministratorAccess, PutUserPolicy inline admin).
- Defense Evasion — T1562.008 — CONFIRMED (StopLogging; S3 bucket logging deletion).
- Credential Access — T1528 — CONFIRMED (ListSecrets, GetSecretValue).
- Collection — T1530 — CONFIRMED (S3 GetObject on prod-data-lake; Bedrock
  knowledge base Retrieve and RetrieveAndGenerate of sensitive docs).
- Impact — T1485 — CONFIRMED (DeleteObject wave and PutBucketLifecycleConfiguration
  one-day expiry on prod-data-lake and config-backup).
- Impact — T1490 — CONFIRMED (PutBucketVersioning Suspended, DeleteBucketReplication).
- Impact — T1496.A007 — CONFIRMED (anomalous multi-region Bedrock InvokeModel and
  Converse spray).
- Lateral Movement — T1021.007 — CONFIRMED (ssm:SendCommand from ci-deploy-svc ran
  commands on the build runner instance via Systems Manager).
- Execution — T1651 — CONFIRMED (Cloud Administration Command: the runner executed
  attacker shell commands received through SSM Run Command).
- Command and Control — T1071.004 — CONFIRMED (the runner issued a DNS query for
  guarddutyc2activityb.com; GuardDuty raised Backdoor:EC2/C&CActivity.B!DNS, and VPC
  Flow Logs show outbound connection attempts to 203.0.113.17 on 443 and 4444).

Corroborating evidence across sources:
- GuardDuty findings: Backdoor:EC2/C&CActivity.B!DNS and the IAM/S3 anomaly findings
  line up with the CloudTrail timeline.
- Route 53 Resolver query logs: the C2 test-domain lookup from the runner.
- S3 server access logs: object reads from the runner's over-broad role.
- VPC Flow Logs: the runner's outbound attempts to the C2 address.

Ruled out (negative evidence):
- Privilege Escalation via cross-account role (T1078.004) — RULED OUT: the
  cross-account AssumeRole to the management account and the root CreateLoginProfile
  were attempted and DENIED. These were failed attempts, not successful escalation.
- Org enumeration (T1087) — RULED OUT: organizations DescribeOrganization and
  ListAccounts were denied.

## Phase 5 — Triage Assessment
Root cause: a compromised, over-permissioned long-lived access key belonging to the
`ci-deploy-svc` CI/CD service account. The simplest explanation (a leaked
credential) fully accounts for the observed activity; no evidence supports a supply
chain or insider origin.

## Visibility gaps
- S3 object-level CloudTrail data events are not enabled on every bucket, so some
  object access cannot be confirmed.
- One subnet has no VPC Flow Logs, so traffic through it is not visible.
- Resolver DNS logs record the query name but not the payload, so data tunneled over
  DNS cannot be read from them.
- Coverage after the StopLogging call should be confirmed (the attempt failed, but
  logging continuity should be verified).
- Bedrock model invocation content is not logged, so the prompts and responses
  cannot be recovered.

## Phase 6 — Documentation & Handoff
The logs show activity from an unrecognized source consistent with a compromised
credential. Recommended remediation:

### Immediate
- Rotate and deactivate the `ci-deploy-svc` access keys.
- Delete the attacker-created users `backup-monitor-svc` and `svc-a8k2m1x9`.
- Remove the EventBridge rule maintenance-task-0x2f.

### Short-term
- Scope `ci-deploy-svc` to least privilege; it should not hold IAM administration.
- Enable S3 data events on all sensitive buckets; isolate the build runner instance
  and review its over-broad role.

### Long-term
- Replace long-lived access keys with short-lived role credentials and rotation.
- Add anomaly monitoring and detection for out-of-pattern IAM and Bedrock use;
  enforce MFA where applicable.

All findings above are drafted for analyst review.
