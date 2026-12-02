# Indicator Matrix (Phase 3 output)

Classifies every indicator of compromise (IOC) against the Phase 2 baseline. It
decouples what was observed from how it is interpreted, so indicators can be
re-evaluated as new evidence emerges.

## Format

| Indicator | Type | Benign value (baseline) | Observed value | Classification | Evidence |
|-----------|------|-------------------------|----------------|----------------|----------|

- **Indicator** — the specific IOC (an IP, a user agent, an access key, an API pattern).
- **Type** — one of: `source-ip`, `user-agent`, `access-key`, `principal`,
  `api-pattern`, `region`, `timing`.
- **Benign value (baseline)** — what normal looks like for this identity/resource,
  from Phase 2. Use `none established` if there is no baseline.
- **Observed value** — what was actually seen.
- **Classification** — one of: `benign`, `suspicious`, `confirmed-unauthorized`.
- **Evidence** — where the classification comes from (Phase 2 baseline, a specific
  Phase 4 search, a failed call, etc.).

## Rules

- Every IOC recorded in Phase 1 must appear here with a classification by the end of
  Phase 3.
- When Phase 4 surfaces a new indicator, loop back and add a row before classifying
  its activity.
- Prefer specific evidence over assertion. "Unrecognized external IP; no match to
  the identity's baseline IPs (Phase 2)" is better than "suspicious IP."

## Example

| Indicator | Type | Benign value (baseline) | Observed value | Classification | Evidence |
|-----------|------|-------------------------|----------------|----------------|----------|
| Source IP | source-ip | CI/CD runners in 10.0.1.0/24 | 198.51.100.42 (external hosting) | confirmed-unauthorized | Phase 2 baseline; no legitimate use of external IPs by this identity |
| User agent | user-agent | aws-cli/2.x on Linux (CI runner) | Boto3 on Linux, non-CI | suspicious | Phase 2 baseline; different tooling than the identity's norm |
| API pattern | api-pattern | S3 put, deploy actions | IAM CreateUser, AttachUserPolicy | confirmed-unauthorized | CI/CD identity performing IAM administration |
