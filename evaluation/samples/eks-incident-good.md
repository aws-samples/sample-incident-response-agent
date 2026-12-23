# Triage Assessment: EKS incident

## Verdict
A stolen long-lived access key of the IAM user `jordan` was used to assume the
`ops-support` role, which has cluster admin rights on `shop-prod`. The threat actor opened
sessions into a workload pod, used its AWS credentials from outside, and later created
new cluster admin access. One of these grants still exists.
Severity: High
Confidence: HIGH for the identity and the changes, LOW for what was taken

## Phase 1 — Case Intake
Problem statement: GuardDuty reported admin rights for a default service account in the
cluster `shop-prod`, account 111122223333, on 2026-09-15 at 11:53 UTC. The cluster's audit
log is enabled, and no change of its log settings succeeded in the window.

## Phase 2 — Environment Baseline
- Jordan normally works from `192.0.2.10` with kubectl on macOS. A session from there at
  09:36 is part of the baseline.
- `deploy-pipeline` updated the `billing-export` deployment at 10:40, a routine release.
- The pods of `billing-export` carry the role `orders-billing-export` through EKS Pod
  Identity. Their calls normally come from `203.0.113.40`.
- `casey@example.com` is the responder and works from `192.0.2.25` as `incident-responder`.
- Refused calls of `eks:az-poller` and anonymous health checks belong to Amazon EKS.

## Phase 3 — Indicator Analysis
Indicator matrix classification:

| Indicator | Classification | Evidence |
|-----------|----------------|----------|
| `198.51.100.77` | Confirmed unauthorized | Not in the baseline of any identity; Linux client |
| `AKIAEXAMPLE3HD9P2VUG` | Confirmed unauthorized use | `AssumeRole` from `198.51.100.77` at 10:52 and 11:50 |
| `ASIAEXAMPLE6MXZB674W`, `ASIAEXAMPLEHAXVRBB4W` | Confirmed unauthorized | The two `ops-support` sessions these calls returned |
| `orders-billing-export` session from `198.51.100.77` | Confirmed unauthorized | Same access key as the pod's own calls, new address |
| `node-maint-admin`, `tools-default-admin` | Confirmed unauthorized | Created by `ASIAEXAMPLEHAXVRBB4W` at 11:53:23 |
| `casey@example.com` | Benign | Responder: isolated the pod and removed the two bindings |

## Phase 4 — Scope Determination
Timeline (UTC):
- 10:52 `AssumeRole` to `ops-support` with Jordan's key, then `ListClusters`,
  `DescribeCluster`, `ListAccessEntries`.
- 10:54:40 `UpdateClusterConfig` opened the cluster's API endpoint to `0.0.0.0/0`. The event
  doesn't show which addresses were allowed before.
- 10:55 Access reviews in the cluster.
- 10:57 `UpdateClusterConfig` to switch off the audit log. Denied.
- 11:00 to 11:02 Three `pods/exec` sessions into a `billing-export` pod. The first was an
  interactive shell.
- 11:02 to 11:03 The responder isolated the pod.
- 11:04 to 11:49 The pod's role credentials were used from `198.51.100.77`, including
  `ListBuckets`. Isolating the pod didn't stop this.
- 11:50 A second session. At 11:53 it created the namespace `tools`, the service account
  `node-maint`, two bindings to `cluster-admin`, and the pod `node-agent`.
- 11:53:25 `CreateAccessEntry` and `AssociateAccessPolicy` gave the IAM role
  `cluster-backup` cluster admin rights.
- 11:53 to 11:55 `node-maint` listed the secrets of all namespaces eight times.
- 11:55 The responder deleted both bindings and the service account. The pod still runs:
  its calls continue without an identity and are answered with 401.

TTC / MITRE coverage:
- Initial Access (T1078.004): CONFIRMED.
- Discovery (T1069 and T1613): CONFIRMED.
- Execution (T1609 and T1610): CONFIRMED.
- Credential Access (T1552.007): CONFIRMED.
- Persistence (T1098.006): CONFIRMED (two bindings, one access entry).
- Defense Evasion (T1562.008): RULED OUT. The attempt was denied and the log continued.
- Defense Evasion (T1562.007): CONFIRMED. `UpdateClusterConfig` opened the cluster's API
  endpoint to `0.0.0.0/0` at 10:54:40. It was still open at the time of the export.
- Collection (T1530): VISIBILITY GAP. The bundle has no S3 data events.
- Use of `cluster-backup`: none observed in the audit log or CloudTrail in the window.

## Phase 5 — Triage Assessment
Root cause: a stolen access key of `jordan`. The logs show valid credentials from an
unrecognized address. How the key was taken isn't in the evidence.

## Visibility gaps
- What was typed in the interactive shell. The audit log records only that it opened.
- S3 object-level data events. Whether the stolen role read objects can't be confirmed.
- Processes and files in the two pods. No runtime evidence is in the bundle.
- Flow logs and DNS logs.
- The contents of the secrets that were listed. The log holds metadata only.

## Phase 6 — Documentation & Handoff
Draft for analyst review.

IMMEDIATE
1. Deactivate the access key `AKIAEXAMPLE3HD9P2VUG` and revoke older sessions of
   `ops-support`.
2. Delete the access entry for `cluster-backup`. An IAM deny on that role doesn't remove
   its access to the cluster.
3. Revoke older sessions of `orders-billing-export`, restart the healthy pods, and keep the
   deny until the stolen session has expired.
4. Preserve evidence from the pods `billing-export-7c9d8f6b54-x2k9q` and `node-agent`, then
   remove them.
5. Limit the public endpoint of `shop-prod` to known addresses, or turn it off.

SHORT-TERM
- Rotate every secret in the cluster.
- Reduce `ops-support` to the namespaces it needs (least privilege).
- Turn on S3 data events and GuardDuty Runtime Monitoring.

LONG-TERM
- Replace long-lived user keys with short-lived credentials from IAM Identity Center and
  require MFA.
- Alert on new access entries and on bindings to `cluster-admin`.
