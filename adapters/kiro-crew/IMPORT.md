# Importing Incident Response Agent into Kiro Crew

[Kiro Crew](https://kiro.dev/docs/crew/) loads custom agents from the global folder
`~/.kiro/agents/` and shows them in the session agent picker. Agent files there need
**absolute** paths. Crew may also start the MCP tool server with a reduced
environment; in our testing it started the server without `HOME`, so the AWS SDK
couldn't find `~/.aws`. This adapter ships two pieces that handle both:

- **`install.sh`** — writes Crew-ready agent copies into `~/.kiro/agents/` with
  **absolute** paths derived from *this* clone, `model: auto`, and the MCP server
  pointed at the launcher below.
- **[`bin/sec-tools-server.sh`](../../bin/sec-tools-server.sh)** — the shared
  launcher (used by every adapter). It resolves a usable `node` under Crew's minimal
  `PATH`, and repairs `HOME` / AWS config file locations before exec'ing the server,
  so live-AWS credential lookup works even when Crew starts it with no `HOME`.

You never hand-edit an agent JSON, and **no credentials are ever written into it**.

---

## Prerequisites

1. Build the tool server:

   ```bash
   npm install
   npm run build
   ```

2. Make sure Python 3 is installed (`python3 --version`); `install.sh` uses it to
   write the agent files. On macOS, running `python3` for the first time offers to
   install it with the Xcode Command Line Tools. Otherwise, see
   [python.org/downloads](https://www.python.org/downloads/).
3. Install Kiro Crew and sign in. Follow the
   [Kiro Crew installation guide](https://kiro.dev/docs/crew/installation/). On first
   launch the dashboard walks you through installing the Kiro CLI and completing
   sign-in with your own account; finish that before importing the agent. The
   desktop app starts its own Gateway. If you install the CLI instead:

   ```bash
   curl -fsSL https://download.crew.kiro.dev/cli.sh | sh
   kirocrew setup
   kirocrew doctor          # confirm the install is healthy
   kirocrew gateway         # starts the Gateway (default http://localhost:5476)
   ```

---

## Install the agent(s)

Run from the repo root **after `npm run build`**. After an update of this repository, repeat
`npm install`, `npm run build`, and the same `install.sh` command. Pick the mode that matches
your use:

```bash
# Offline only — bundled evidence, no AWS. The default; works with no network
# and no credentials.
./adapters/kiro-crew/install.sh

# Both picker entries — offline + live, so you can switch backends without
# touching a terminal.
./adapters/kiro-crew/install.sh --both --region us-east-1 --profile <your-profile>

# Live read-only AWS only.
./adapters/kiro-crew/install.sh --aws --region us-east-1 --profile <your-profile>
```

Flags:

| Flag | Meaning |
|------|---------|
| *(none)* | Offline agent only (`incident-response-investigator`). |
| `--both` | Install offline **and** online agents (two picker entries). |
| `--aws` / `--online` | Online agent only (`incident-response-investigator-online`). |
| `--region <r>` | AWS region for live mode (default `us-east-1`). |
| `--profile <name>` | AWS profile name to pass as `AWS_PROFILE` for live mode. Optional; omit to use the ambient credential chain. |

What the script writes into `~/.kiro/agents/`:

- **Offline** → `incident-response-investigator.json`, env
  `SEC_BACKEND=local` + `SEC_BUNDLE=<abs path to the sample incident bundle>`.
- **Online** → `incident-response-investigator-online.json`, env
  `SEC_BACKEND=aws` + `AWS_REGION` (+ `AWS_PROFILE` if you passed `--profile`).
  **No credential values** — the AWS SDK credential chain resolves them at runtime.

Both entries set `model: auto` (Crew's own agents use `auto`; a pinned model may not
resolve on another machine's Crew) and point `command` at `bin/sec-tools-server.sh`.

---

## Two-picker setup

`--both` gives you two entries in the Crew agent picker:

- **`incident-response-investigator`** — offline, bundled evidence. Zero dependencies;
  a fallback if network access or credentials are unavailable.
- **`incident-response-investigator-online`** — live, read-only AWS.

Switching backends is just picking the other entry — no terminal, no config
edit. After running `install.sh`, start a new session and choose from the picker.
Use a new chat with memory mode **Temporary** for each investigation, so Crew memory
from earlier cases doesn't influence this one
([Memory modes](https://kiro.dev/docs/crew/chat/sessions/)). If
the agent doesn't appear, use **Dashboard → Apply & Restart** (or run
`kirocrew restart`), then open a new session.

---

## Run Incident Response Agent as a bot (autonomous, multi-worker)

The agent above runs one phase per turn with you driving. Incident Response Agent can also run as
a **bot** that works an investigation on its own: it runs the six phases, opens a
worker per task (in parallel where the tasks are independent), merges their results,
and stops only to unblock, to ask a judgment call, or to have you approve the final
write-up. This is the setup for working several investigations at once.

**Run the bot on the Kiro agent harness.** The investigator agent defines read-only
permission rules. Kiro Crew only applies an agent's permissions on a harness that
supports them — the default Kiro agent backend. On another model backend (for example
an OpenAI harness), Crew won't apply the rules and blocks the `sec-tools` tools,
reporting that the agent sets permissions the backend can't apply. Keep the bot's
harness set to **Kiro** (Settings → Agent Harness). Other harnesses still work for the
single-agent flow. See the Kiro Crew docs on
[agent backends](https://kiro.dev/docs/crew/features/agent-backends/).

Importing a bot carries its name, description, and rules, but **not** its MCP server,
its investigator ability, or its approval mode. So the setup is an import plus a few
one-time dashboard steps:

1. **Install the agents first** (above). The bot's workers run the
   `incident-response-investigator` or `incident-response-investigator-online` agent you just installed.
2. **Import the bot.** In Kiro Crew: **Bots → Import from file**, choose
   `adapters/kiro-crew/bot/incident-response-agent.kirobot`, tick **I understand this widens
   permissions**, and select **Import Bot**. (Rebuild the file first with
   `python3 adapters/kiro-crew/bot/build-bot.py` if you edited the rules.)
3. **Add the investigator ability.** Open the bot (pencil → **Abilities →
   Add abilities**) and choose `incident-response-investigator` (offline) or
   `incident-response-investigator-online` (live). The ability is added as soon as
   you select it — there is no separate save step. This is what gives the bot's
   workers the `sec-tools` investigation tools.
4. **Remove any other MCP servers** the bot picked up from your own Kiro settings
   (Abilities list). A bot inherits the MCP servers configured on your machine; keep
   only `sec-tools` so an investigation can't reach unrelated tools.
5. **Set the approval mode.** Profile card → **Settings → Permissions**. Every tool
   the bot can reach is read-only, so the most automatic mode your build offers (for
   example Trust) is safe here and lets the parallel workers run without a prompt on
   each call — the right choice for an autonomous run. A more interactive mode also
   works but asks before each tool call, which makes a multi-worker run slow.
6. **Leave Heartbeat off.** The bot acts when you message it; it needs no schedule.

To investigate: open the bot, click **Fresh start** to clear any earlier conversation,
then describe the event (report, time window, account in scope). The bot opens workers
and reports progress; open **Profile card → Sessions** to watch the workers.

> **Approval mode and speed.** The bot dispatches many parallel workers, each making
> many read-only tool calls. In an interactive approval mode the bot asks before those
> calls, which makes an autonomous run slow and prompt-heavy. Because every tool this
> bot can reach is read-only (the agent denies file writes, shell, and reading `~/.aws`,
> and all ten `sec-tools` are read-only), it is safe to run the bot in the most
> automatic approval mode your build offers so the investigation flows without
> per-call prompts.file card → Sessions** to watch the workers.

> **Approval mode and speed.** The bot dispatches many parallel workers, each making
> many read-only tool calls. In an interactive approval mode the bot asks before those
> calls, which makes an autonomous run slow and prompt-heavy. Because every tool this
> bot can reach is read-only (the agent denies file writes, shell, and reading `~/.aws`,
> and all ten `sec-tools` are read-only), it is safe to run the bot in the most
> automatic approval mode your build offers so the investigation flows without
> per-call prompts.

> **Note.** Bot workers share the bot's memory, so they can't use Temporary mode. For
> an investigation with no memory retention, use the standalone agent in a Temporary
> chat instead. The bot's rules tell it not to save case facts to memory.

---

## Evidence sources

Both the agent and the bot investigate through the read-only `sec-tools` tools over
whatever the backend holds:

- **CloudTrail** management and data events (`evidence_search`, `evidence_aggregate`).
- **IAM / EC2 / S3 / EKS state** (`query_state`).
- **GuardDuty findings** (`list_findings`).
- **Route 53 Resolver DNS query logs** (`dns_search`).
- **VPC Flow Logs** (`network_search`).
- **S3 server access logs** (`s3_access_search`).
- **Amazon EKS audit log** (`eks_audit_search`).
- **Settings that open a resource to the internet or share it** (`exposure_check`).
- **Technique catalog** mapping events to TTC / MITRE ATT&CK (`catalog_lookup`).

The bundled sample incident includes all of these except EC2 state, EKS state, and the
Amazon EKS audit log. The EKS data is in `evidence/eks-incident/`. In live mode, DNS query
logs, VPC Flow Logs, and S3 server access logs always return "not available", even if the
account has them. The agent treats that as a visibility gap.
The sample incident has no settings for `exposure_check` either. `evidence/eks-incident/`
has the endpoint settings of its cluster.

---

## Live read-only AWS — credentials

Live mode reads credentials from an AWS profile, never from chat. The agent file
carries only `AWS_PROFILE` and `AWS_REGION`; the AWS SDK resolves the actual
credentials from your AWS config when the server starts. We recommend read-only
credentials.

**See [`docs/AUTHENTICATION.md`](../../docs/AUTHENTICATION.md)** for how to get
credentials (an assumed read-only role, AWS IAM Identity Center, or `aws login`), and
[`docs/IAM-POLICY.md`](../../docs/IAM-POLICY.md) for the least-privilege policy.

Quick version, once you have a working profile:

```bash
# Confirm the profile resolves to the account you intend to investigate.
aws sts get-caller-identity --profile <your-profile>

# Install the online agent bound to that profile.
./adapters/kiro-crew/install.sh --aws --region <region> --profile <your-profile>
```

The launcher handles Crew's stripped environment: if Crew spawns the server without
`HOME`, `sec-tools-server.sh` resolves your home directory and points the SDK at
`~/.aws/config` / `~/.aws/credentials`, so `AWS_PROFILE` resolves correctly. Without
that, live mode fails with *"Could not load credentials from any providers"* even
though the profile is valid.

> **Session-based credentials expire.** If live queries start returning an
> expired-token error, refresh the credentials in the profile (for SSO:
> `aws sso login --profile <name>`; for `aws login`: `aws login --profile <name>`),
> then retry in Crew. No re-install needed — the launcher re-reads the profile.

---

## Approval posture

The agent definition allows the five read-only investigation tools and local file
reading, and denies file writes and shell commands. Crew's own security settings sit
above the agent definition: an agent can narrow what's allowed but can't loosen
Crew's ceiling.

- **Automatic** (Crew's default approval mode): tool calls that pass Crew's deny,
  governance, and sandbox checks run without a prompt.
- **Interactive**: Crew asks before each tool call that needs approval.
- **Unattended runs** (headless channels, scheduled runs): calls that need approval
  are denied, and per-session trust doesn't carry over to scheduled runs. See
  [Kiro Crew security](https://kiro.dev/docs/crew/security/) for the approval
  options. Grant automatic approval only to the five read-only tools.

---

## Verify the import

1. In the session, confirm the agent lists its tools (`evidence_search`,
   `evidence_aggregate`, `list_findings`, `query_state`, `catalog_lookup`).
2. **Offline:** ask it to "search for CreateUser events." You should get the
   persistence events from the sample incident bundle
   (`backup-monitor-svc`, `svc-a8k2m1x9`).
3. **Online:** ask it to "query current IAM users, then search live CloudTrail for
   CreateUser events." You should get live results from your account.

> **Note on account IDs.** Every evidence result reports the account it comes from.
> The offline sample bundle uses the placeholder account `111122223333`; live mode
> reports your real account (what `aws sts get-caller-identity` returns for the
> profile). Name that account as in scope in your opening message. If you name a
> different one, the agent stops at Phase 1 and asks you to reconnect or change the
> scope.

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| Agent not in the picker | `install.sh` not run, or Crew hasn't reloaded | Run `install.sh`, then **Dashboard → Apply & Restart** (or `kirocrew restart`) and open a new session |
| MCP server fails to start | `dist/` not built | `npm run build`, then re-run `install.sh` |
| `node: command not found` in server logs | Crew's minimal `PATH` | The launcher handles this; if it still fails, install Node 22+ in a standard location (Homebrew/nvm/Volta/asdf) |
| "Could not load credentials from any providers" | Crew spawned the server with no `HOME`, or `AWS_PROFILE` not set | The launcher repairs `HOME`; confirm you installed with `--profile`, and that `aws sts get-caller-identity --profile <name>` works |
| "The security token ... is expired" | Session credentials lapsed | Refresh the profile (`aws sso login` / `aws login --profile <name>`), retry in Crew |
| Live mode can't find your profile although `aws sts get-caller-identity` works | Crew's sandbox is in `strict` mode, which hides `~/.aws` | Use Crew's default sandbox mode (`auto`) for live investigations |
| `AccessDenied` on live AWS | Read-only policy not attached | Attach `docs/iam-readonly-policy.json`; do **not** grant write to resolve it |
| `AccessDenied` on live AWS | Read-only policy not attached | Attach `docs/iam-readonly-policy.json`; do **not** grant write to resolve it |
| Bot reports the agent "sets permissions this backend can't apply," tools blocked | The bot is on a non-Kiro model harness, which can't apply the agent's read-only permission rules | Set the bot's harness to **Kiro** (**Settings → Agent Harness**), then re-add the investigator ability |
| Bot worker has no `sec-tools` tools | Investigator ability not added, or the `sec-tools` tools disabled in Capabilities | Bot → **Abilities → Add abilities** → `incident-response-investigator`/`incident-response-investigator-online`, ensure every `sec-tools` tool is enabled, and set an automatic approval mode (for example Trust) |
| Bot lists an unexpected MCP server | Bot inherited a server from your Kiro settings on import | Bot → **Abilities**, remove every server except `sec-tools` |
| Bot stops at every phase | A worker hit a blocker, or the bot needs a decision from you | Read the bot's message; answer it or fix the blocker (often a wrong account in the opening prompt) |
| Bot's worker says it has no `sec-tools` / investigation tools | The investigator ability wasn't added, the `sec-tools` tools are disabled, or the bot is on a non-Kiro harness | Confirm the bot's harness is **Kiro**; open the bot → **Abilities → Add abilities** → `incident-response-investigator`/`incident-response-investigator-online` with the `sec-tools` tools enabled; use an automatic approval mode |
| Bot lists an unexpected MCP server | The bot inherited an MCP server from your Kiro settings on import | Open the bot → **Abilities**, remove every server except `sec-tools` |
| Bot stops at every phase instead of running on its own | A worker hit a blocker, or the bot is waiting on a decision you must make | Read the bot's message; answer the question or fix the blocker (often a wrong account in the opening prompt) |
