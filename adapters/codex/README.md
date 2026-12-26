# Codex Adapter

Run Incident Response Agent's AWS security investigation in the
[OpenAI Codex CLI](https://github.com/openai/codex). Codex drives the same read-only
MCP tool server (`tools/`) and six-phase methodology (`workflow/`) as the other
adapters. It uses the standard Codex setup:

- **Instructions:** `AGENTS.md` at the repo root. Codex loads it automatically when
  you run `codex` from your clone.
- **Tools:** an `[mcp_servers.sec_tools]` entry in `~/.codex/config.toml`.

## Prerequisites

- Node.js 22 or later
- Codex CLI, installed and signed in. Follow the
  [official install instructions](https://github.com/openai/codex#quickstart), for
  example `npm install -g @openai/codex` or `brew install --cask codex`, then run
  `codex` and sign in.
- For live investigation only: read-only AWS credentials (see
  [docs/AUTHENTICATION.md](../../docs/AUTHENTICATION.md))

## Set up

1. **Build the tool server.** From the repo root:

   ```bash
   npm install
   npm run build
   ```

2. **Add the MCP server to Codex.** Open [`config.toml`](./config.toml) in this
   folder, copy one `[mcp_servers.sec_tools]` block into `~/.codex/config.toml`, and
   replace `/ABSOLUTE/PATH/TO/REPO` with the absolute path to your clone (run `pwd`
   from the repo root to get it).

   - **Option 1, offline:** investigates the bundled sample incident. No AWS needed.
     Start here.
   - **Option 2, live:** investigates a real AWS account through an AWS profile.
     Credentials are resolved from the AWS credential chain and are never written
     into the config. The agent can do whatever the credentials allow, so we
     recommend a least-privilege read-only role. Codex passes only a fixed set of
     environment variables to MCP servers. A named profile works as-is; if you use
     credentials exported as environment variables, uncomment the `env_vars` line in
     that block so Codex forwards them. See
     [docs/AUTHENTICATION.md](../../docs/AUTHENTICATION.md) and
     [docs/IAM-POLICY.md](../../docs/IAM-POLICY.md).

3. **Start Codex from the repo root, in a read-only sandbox.**

   ```bash
   cd /path/to/your/clone
   codex --sandbox read-only
   ```

   Unlike the Kiro Crew adapter, Codex can run shell commands. `AGENTS.md` tells it not to
   change anything, and `--sandbox read-only` enforces that for the commands it
   runs: it can read files (such as the output schemas under `workflow/`) but can't
   write them. The sandbox covers shell commands, not MCP tools; the investigation
   tools are read-only on their own, and AWS access is limited by your IAM policy.

4. **Check the tools are connected.** Type `/mcp` in Codex. You should see
   `sec_tools` with ten tools: `evidence_search`, `evidence_aggregate`,
   `list_findings`, `query_state`, `exposure_check`, `dns_search`,
   `network_search`, `s3_access_search`, `eks_audit_search`, and `catalog_lookup`.

## Run an investigation

Start a new `codex` session for each investigation. Describe the suspected event:
what was reported, the time window, and the account in scope. Name the account the
tool server is connected to (`111122223333` for the bundled sample, or your live
profile's account); otherwise the agent stops at Phase 1 and asks about scope. Codex works through the six phases, calls the `mcp__sec_tools__*` tools for
evidence, and stops at the end of each phase for you to review before it continues.

To try it on the bundled sample (Option 1), see the scenario description in
[evidence/sample-incident/README.md](../../evidence/sample-incident/README.md)
for a starting report.

For live investigations, give a narrow time window (for example a one- to two-hour
span). That keeps the CloudTrail load small and the run fast.

## How approvals work

All ten tools are read-only and say so to Codex (they set the MCP `readOnlyHint`
annotation). With `default_tools_approval_mode = "writes"`, Codex runs them without
asking and would still ask before running any tool that is not read-only. This
controls prompting only. Read-only access to AWS is enforced by IAM, not by this
setting.

## Notes

- **Repo-wide instructions.** `AGENTS.md` applies to every Codex session started in
  this repo. If you open the repo in Codex to work on the code itself, the agent
  will still have the investigator instructions loaded.
- **Methodology adherence.** Codex follows `AGENTS.md` as project instructions rather
  than a bound agent prompt, so it may follow the six-phase pacing slightly less
  strictly than the Kiro Crew adapter. A specific opening request helps.

## For maintainers: keeping AGENTS.md in sync

The root `AGENTS.md` is generated from `workflow/system-prompt.md` plus the
Codex-specific preamble in [`agents-preamble.md`](./agents-preamble.md). After
changing either file, regenerate it and commit the result:

```bash
./adapters/codex/compose-agents.sh
```

Do not edit `AGENTS.md` by hand; the compose step overwrites it.
