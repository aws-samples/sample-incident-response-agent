# Authenticating for Live Investigation

When you run Incident Response Agent in **live mode** (`SEC_BACKEND=aws`), the tool server calls
read-only AWS APIs and needs credentials for the account under investigation. This
document explains **how to obtain those credentials** so they are short-lived,
least-privilege, read-only, and scoped to the account you are investigating.

The offline mode (`SEC_BACKEND=local`, bundled evidence) needs no credentials at all.
Everything here applies only to live mode.

> **Permissions are enforced by the credentials you supply. We recommend read-only
> credentials.** AWS denies every request by default and allows only what a policy
> explicitly permits. So the IAM permissions on the credentials you supply, not the
> application code, decide what the agent can do. We recommend a dedicated,
> least-privilege read-only role scoped by the policy in
> [`IAM-POLICY.md`](./IAM-POLICY.md) /
> [`iam-readonly-policy.json`](./iam-readonly-policy.json). With that policy, a write
> is denied at the service even if a bug, a compromised dependency, or a future code
> change were to attempt one. The agent does not inspect its own permissions or refuse
> to start, so if you supply write-capable (for example, administrator) credentials,
> nothing in the tool prevents a write.
>
> A good pattern is to sign in as yourself, then assume a dedicated read-only role in
> the account under investigation for the duration of the case.

---

## How credentials reach the tool server

Two rules, and they are the whole security story for credentials:

1. **The agent file never contains credential values.** The generated Crew agent (or
   the Codex `config.toml`) carries only `AWS_REGION` and, optionally, `AWS_PROFILE`.
   No access keys, no session tokens.
2. **The AWS SDK credential chain resolves credentials at runtime**, from the
   environment the tool server is launched in — a named profile in `~/.aws/config`,
   environment-variable credentials, an instance or container role, and so on.
   Credentials are never passed through the chat conversation.

Because the SDK reads `~/.aws/config` and `~/.aws/credentials`, the tool server must
be launched with a `HOME` that points at your user directory. The shared launcher
(`bin/sec-tools-server.sh`) repairs this automatically when the host strips `HOME`.

Some hosts also pass only a fixed set of environment variables to MCP servers. Codex,
for example, forwards `HOME`, `PATH`, and a few shell basics, plus what you set in
the server's `env` block. **AWS credentials exported as environment variables
(`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`) are not passed
through unless you list them.** In Codex, add them to the server's `env_vars` list
(see [`adapters/codex/config.toml`](../adapters/codex/config.toml)). A named profile
(`AWS_PROFILE` plus `~/.aws`) needs no extra setup.

Confirm which account and identity a profile resolves to **before** you point the
agent at it:

```bash
aws sts get-caller-identity --profile <your-profile>
```

---

## Credential models, in order of preference

Whichever model you choose, we recommend the same thing: **give the principal the
agent runs as read-only permissions only** (the policy in `iam-readonly-policy.json`,
or an equivalent such as the AWS managed `ReadOnlyAccess` / `SecurityAudit` policy;
`SecurityAudit` needs `logs:FilterLogEvents` in addition for the Amazon EKS audit log).
For `exposure_check`, `SecurityAudit` lacks a few more actions, which
[IAM-POLICY.md](./IAM-POLICY.md#what-exposure_check-needs-for-each-kind) lists, and
`ReadOnlyAccess` lacks `elasticloadbalancing:GetLoadBalancerWebACL`.
The models below differ in how you obtain and refresh credentials.

### 1. Assume a dedicated read-only investigation role (recommended)

Authenticate as yourself, then assume a role in the target account that has **only**
the read-only investigation policy attached. This keeps the blast radius minimal: the
credentials the agent uses can do nothing but the reads it needs.

These one-time setup steps need IAM permissions in the target account (see
[Who needs which permissions](#who-needs-which-permissions)). Run them from the
repository root.

1. Save a trust policy that lets principals in the account assume the role. To limit
   it further, replace the account root with the ARN of the specific role or user your
   investigators sign in with.

   ```bash
   cat > trust-policy.json <<'EOF'
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Effect": "Allow",
         "Principal": { "AWS": "arn:aws:iam::<account-id>:root" },
         "Action": "sts:AssumeRole"
       }
     ]
   }
   EOF
   ```

2. Create the role, create the read-only policy from
   [`iam-readonly-policy.json`](./iam-readonly-policy.json), and attach it:

   ```bash
   aws iam create-role \
     --role-name Incident Response Agent \
     --assume-role-policy-document file://trust-policy.json

   aws iam create-policy \
     --policy-name IncidentResponseReadOnly \
     --policy-document file://docs/iam-readonly-policy.json

   aws iam attach-role-policy \
     --role-name Incident Response Agent \
     --policy-arn arn:aws:iam::<account-id>:policy/IncidentResponseReadOnly
   ```

Then define a profile that assumes that role, sourcing your own credentials from a
base profile:

```ini
# ~/.aws/config
[profile investigation]
role_arn = arn:aws:iam::<account-id>:role/IncidentResponseAgent
# my-identity is a base profile you already sign in with
source_profile = my-identity
region = us-east-1
```

The SDK calls `sts:AssumeRole` for you when the profile is selected and caches the
temporary credentials. Point the agent at it with `AWS_PROFILE=investigation`.
See the AWS docs on
[using an IAM role in the AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-role.html)
and the
[assume-role credential provider](https://docs.aws.amazon.com/sdkref/latest/guide/access-assume-role.html).

### 2. AWS IAM Identity Center (SSO) — self-refreshing, best for people

If your organization uses AWS IAM Identity Center, configure an SSO profile. The SDK
acquires short-lived credentials from your access-portal session and refreshes them
automatically, so you are not managing long-lived keys.

```bash
aws configure sso            # interactive: sets up an [sso-session] + profile
aws sso login --profile <your-profile>
```

The resulting config looks like this (the profile references a named `sso-session`
block):

```ini
# ~/.aws/config
[profile investigation]
sso_session = my-sso
sso_account_id = <account-id>
sso_role_name = <read-only-permission-set>
region = us-east-1

[sso-session my-sso]
sso_region = us-east-1
sso_start_url = https://<your-domain>.awsapps.com/start
sso_registration_scopes = sso:account:access
```

Point the agent at it with `AWS_PROFILE=investigation`. The AWS SDK for JavaScript v3
resolves SSO profiles natively — no extra packages required. When the session
expires, run `aws sso login --profile <your-profile>` again; no re-install of the
agent is needed.

References:
[configuring IAM Identity Center authentication with the AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html),
[token provider configuration with automatic refresh](https://docs.aws.amazon.com/cli/latest/userguide/sso-configure-profile-token.html),
[SDK for JavaScript v3 — SDK authentication](https://docs.aws.amazon.com/sdk-for-javascript/v3/developer-guide/getting-your-credentials.html).

### 3. `aws login` (console sign-in credentials)

If you do not have SSO configured, `aws login` performs a browser-based
authentication flow using your existing AWS Management Console sign-in and generates
temporary credentials that the CLI and the SDK can use. Use a **named** profile so it
does not conflict with a `default` profile that already holds static keys:

```bash
aws login --profile <your-profile>
aws sts get-caller-identity --profile <your-profile>   # confirm account + identity
```

Point the agent at it with `AWS_PROFILE=<your-profile>`. These are session
credentials and expire; re-run `aws login --profile <your-profile>` to refresh, then
retry — no re-install needed. See
[Login for AWS local development using console credentials](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sign-in.html).

### 4. Static access keys (least preferred)

Long-lived IAM user access keys work but are the least safe option — they do not
expire on their own and must be rotated and protected. Prefer any of the temporary
models above. If you must:

```ini
# ~/.aws/credentials
[investigation]
aws_access_key_id = ...
aws_secret_access_key = ...
```

Attach the read-only policy to that IAM user, restrict the keys tightly, and rotate
them. Never commit them; never paste them into chat.

---

## Least-privilege policy

Whichever model you choose, the principal Incident Response Agent runs as should carry **only** the
read-only actions the tool server calls. The exact policy — one CloudTrail read, three
GuardDuty reads, three IAM `List*` reads, one EC2 describe, one S3 list, seven Amazon
EKS reads, one CloudWatch Logs read, and the reads of `exposure_check` — is documented and provided as an attachable JSON
file:

- [`IAM-POLICY.md`](./IAM-POLICY.md) — the policy, the tool→API→action mapping, and
  boundaries (data events, region scope, and the extra us-east-1 `LookupEvents` call
  for global-service events).
- [`iam-readonly-policy.json`](./iam-readonly-policy.json) — the standalone file for
  `aws iam create-policy`.

If you see `AccessDenied` in live mode, attach that policy — **do not** widen to write
permissions to make an error go away. The agent never needs write, delete, or modify
access.

---

## Who needs which permissions

Two distinct sets of permissions are involved; keep them separate:

- **The agent's runtime principal** (the role/profile in `AWS_PROFILE`): only the
  read-only investigation policy above. This is what actually calls AWS.
- **You, setting it up**: permission to create the policy and role and, if using
  assume-role, permission to assume the investigation role (`sts:AssumeRole` allowed by
  the role's trust policy). Creating IAM resources requires IAM admin on the account;
  a separate person from the investigator can perform the one-time setup.

Separating "who sets up the read-only role" from "what the agent can do" is what makes
this a safe, scoped investigation model rather than a standing grant of broad access.

---

## Live investigation behavior

Two properties of live mode are worth knowing before a real run:

- **CloudTrail is slow and rate-limited — scope to the incident window.** The live
  backend reads history via CloudTrail `LookupEvents`, a slow, rate-limited API. To
  keep queries fast, the backend fetches the relevant **time window once**, caches it
  in memory, and answers every subsequent search and aggregation from that cache — so
  cost is paid once per window, not per query. A window with no end time (no `until`)
  ends at "now"; it is reused for five minutes, then reloaded to pick up newer events.
  CloudTrail can deliver events up to about 15 minutes late, so a window that ended
  less than 15 minutes before it was loaded is also reloaded after five minutes; an
  older window is final and is fetched once and reused for the life of the server. It also uses the AWS SDK's **adaptive
  retry** mode to pace requests under the service limit. The single biggest speed
  lever is the **time window**: scoping a query with `since`/`until` to the incident
  window (for example a one- or two-hour span) fetches a small slice and returns in
  seconds. Without a window, the backend falls back to a rolling lookback
  (`SEC_LOOKBACK_DAYS`, default 14), shown in the `window` field of each result,
  bounded by a page cap; a broad, unscoped scan over
  a busy account can be slow and may hit that cap. When it does, the results include a
  `coverage` warning naming the time range that wasn't loaded, so the agent can narrow
  its search instead of treating missing events as absent. **Recommendation: state the
  incident timeframe in your prompt** so the investigation stays fast and finds the right
  events regardless of how long ago the incident occurred.

- **Credentials must outlive the investigation.** The SDK resolves credentials at the
  time of each call. **SSO and assumed-role profiles refresh automatically**, so a
  long investigation keeps working. **Session-style logins that do not auto-refresh**
  (short-lived console/CLI logins) can expire mid-run — earlier calls succeed while a
  later call fails with an expired-token error. For long or unattended runs, prefer
  SSO or an assumed role. If a session-style login expires mid-run, refresh it in a
  separate terminal and re-ask the last question; because credentials are resolved per
  call, the server picks up the refreshed session without a restart.

  A practical way to keep a run inside a short credential window is to **scope the
  investigation to a specific timeframe** in your prompt (for example, "focus on
  2026-08-28 16:00–16:30 UTC"), which bounds the searches and shortens the run.

## Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| `Could not load credentials from any providers` | No profile resolved (e.g. `HOME` unset in the host subprocess, `AWS_PROFILE` not set, or a `credential_process`/login profile whose helper binary is not on `PATH`) | Confirm `aws sts get-caller-identity --profile <name>` works; ensure the agent was installed with `--profile`; the launcher (`bin/sec-tools-server.sh`) repairs `HOME` and puts the `aws` CLI on `PATH` automatically |
| `The security token included in the request is expired` (often only on some calls in a long run) | Session credentials lapsed mid-investigation | Refresh: SSO → `aws sso login --profile <name>`; `aws login` → `aws login --profile <name>`; then re-ask the last question. Prefer SSO/assume-role for long runs so credentials auto-refresh |
| `Rate exceeded` on searches | CloudTrail `LookupEvents` throttling on a very large scan | Narrow the time window (`since`/`until`); the backend already applies adaptive retry/backoff |
| `AccessDenied` on a read call | Read-only policy not attached to the runtime principal | Attach `iam-readonly-policy.json`; do not grant write |
| Live account ID differs from a bundled scenario's account ID | The offline sample uses a placeholder account ID (111122223333); live mode reports your real one | Treat the account `aws sts get-caller-identity` reports as authoritative for live runs |

