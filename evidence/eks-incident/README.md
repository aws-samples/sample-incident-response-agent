# EKS incident: stolen access key used against a cluster

A threat actor uses a stolen IAM access key to enter an Amazon EKS cluster, takes the AWS
credentials of a workload, and comes back later to create lasting access. A responder acts
while the incident is under way. Use this example to try `eks_audit_search` offline:

```bash
SEC_BACKEND=local SEC_BUNDLE=./evidence/eks-incident npm start
```

The incident account is `111122223333`, the Region is `us-east-1`, and the cluster is
`shop-prod`. All times are UTC on 2026-09-15.

## Suggested opening message

> GuardDuty reported `Policy:Kubernetes/AdminAccessToDefaultServiceAccount` for the Amazon
> EKS cluster shop-prod in account 111122223333, us-east-1, at 2026-09-15 11:53 UTC. The
> window is 09:30 to 12:30 UTC that day. Our responder is casey@example.com. Please
> investigate.

## Narrative

| Time | What happens | Source |
|------|--------------|--------|
| 09:36 | Jordan works as usual from `192.0.2.10` | CloudTrail, audit log |
| 10:52 | The key of `jordan` is used from `198.51.100.77` to assume `ops-support` | CloudTrail |
| 10:54 | The threat actor opens the cluster's API endpoint to any address | CloudTrail |
| 10:55 | The threat actor checks what the role is allowed to do | Audit log |
| 10:57 | An attempt to switch off the audit log is **denied** | CloudTrail |
| 11:00 | Three sessions into a `billing-export` pod, the first an interactive shell | Audit log |
| 11:02 | The responder isolates the pod with a network policy and labels | Audit log |
| 11:04 | The pod's role credentials are used from `198.51.100.77`, until 11:49 | CloudTrail |
| 11:53 | With a new session: two bindings to `cluster-admin` and a pod that uses one | Audit log |
| 11:53 | An access entry gives the role `cluster-backup` cluster admin rights | CloudTrail |
| 11:53 | The pod's service account lists all secrets eight times | Audit log |
| 11:55 | The responder deletes the bindings and the service account, not the access entry | Audit log |
| 11:55 | The pod keeps calling and gets 401 | Audit log |

## Identities

| Identity | Role in scenario |
|----------|------------------|
| `jordan` / `ops-support` | Legitimate engineer; the user's access key is stolen |
| `casey` / `incident-responder` | Responder |
| `deploy-pipeline` | Routine release before the incident |
| `orders-billing-export` | Role of the `billing-export` pods; one session is stolen |
| `tools/node-maint` | Service account created by the threat actor |
| `cluster-backup` | Existing role that gets a new access entry |

## Log entries that are easy to misread

- Refused calls of `eks:az-poller` and anonymous health checks are routine.
- One role, `ops-support`, has legitimate and unauthorized sessions.
- Isolating a pod and deleting bindings are the responder's work.
- The GuardDuty finding names one of the two new bindings. The pod used the other one.
- The `AssumeRole` calls by `pods.eks.amazonaws.com` name the pod in their tags. The pod's
  later calls have the same session name but a different access key.
- `GetCallerIdentity` calls from `203.0.113.201` are made by EKS when it checks a token.
- Nothing shows what was typed in the interactive shell.
- The access entry still exists in `account-state.json`.
- The endpoint is open today, but it was opened only at 10:54. The event doesn't show the
  earlier list of addresses.

## Where the data comes from

The events were recorded in a test cluster (Kubernetes 1.37) in which these steps were
carried out. All identifiers were replaced with placeholders or reserved documentation
values, and the timestamps were shifted. The bundle holds a small part of the recorded
events. Managed fields and response bodies were removed.

In the test, one identity made all the calls. In this bundle they are split between Jordan,
the threat actor, the pipeline, and the responder. We added or edited events to match the
format of real ones, among them:

- the `AssumeRole` calls, and Jordan's session in the morning
- the two access reviews, the interactive shell, and some of the pod lists
- the EKS API calls before 11:00, including the change that opens the endpoint and the
  attempt to switch off the audit log
- the address and client of the stolen role credentials, and `ListBuckets`
- `account-state.json`

The expected result is in
[`evaluation/answer-keys/eks-incident.json`](../../evaluation/answer-keys/eks-incident.json).
