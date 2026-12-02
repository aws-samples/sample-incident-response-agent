#!/usr/bin/env bash
# Install this agent into Kiro Crew.
#
# Kiro Crew loads custom agents from ~/.kiro/agents/ and shows them in the session
# agent picker. Agents there need absolute paths, so this script reads the template
# (adapters/kiro-crew/agent.json) and writes Crew-ready copies with ABSOLUTE paths
# derived from THIS clone. It points the MCP server at the shared launcher
# (bin/sec-tools-server.sh) so the server starts even with a reduced PATH or no HOME.
#
# Modes:
#   offline  -> agent "incident-response-investigator"         (bundled evidence, no AWS)
#   online   -> agent "incident-response-investigator-online"  (live, read-only AWS)
#
# Usage (from the repo root, after `npm run build`):
#   ./adapters/kiro-crew/install.sh                 # offline only (customer default)
#   ./adapters/kiro-crew/install.sh --both          # both picker entries (offline + live)
#   ./adapters/kiro-crew/install.sh --aws \
#       [--region us-east-1] [--profile NAME]        # online only
#
# Credentials are NEVER written into the agent file. Online mode relies on the
# standard AWS credential chain (AWS_PROFILE / ambient creds). Only the region and
# optional profile NAME are passed as env.

set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SRC="${REPO_ROOT}/adapters/kiro-crew/agent.json"
LAUNCHER="${REPO_ROOT}/bin/sec-tools-server.sh"
DEST_DIR="${HOME}/.kiro/agents"

if ! command -v python3 >/dev/null 2>&1; then
  echo "install.sh needs Python 3 (python3) to write the agent files. Install Python 3, then re-run." >&2
  exit 1
fi

MODE="offline"
REGION="us-east-1"
PROFILE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --both) MODE="both"; shift ;;
    --aws|--online) MODE="online"; shift ;;
    --offline) MODE="offline"; shift ;;
    --region) REGION="$2"; shift 2 ;;
    --profile) PROFILE="$2"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ ! -f "${REPO_ROOT}/dist/tools/src/index.js" ]]; then
  echo "ERROR: tool server not built. Run 'npm run build' first." >&2
  exit 1
fi
chmod +x "$LAUNCHER" 2>/dev/null || true
mkdir -p "$DEST_DIR"

# gen_agent <agent-name> <backend>  (backend = local | aws)
gen_agent() {
  local name="$1" backend="$2"
  local dest="${DEST_DIR}/${name}.json"
  REPO_ROOT="$REPO_ROOT" SRC="$SRC" LAUNCHER="$LAUNCHER" \
  AGENT_NAME="$name" BACKEND="$backend" REGION="$REGION" PROFILE="$PROFILE" \
  python3 - "$dest" <<'PY'
import json, os, sys

repo = os.environ["REPO_ROOT"]
a = json.load(open(os.environ["SRC"]))

a["name"] = os.environ["AGENT_NAME"]
# Portable model: Crew's own agents use "auto"; a pinned model may not resolve on
# a customer's Crew.
a["model"] = "auto"

# Absolute prompt + resource paths for THIS clone.
a["prompt"] = f"file://{repo}/adapters/kiro-crew/prompt.md"
a["resources"] = [
    r.replace("file://", f"file://{repo}/")
    if r.startswith("file://") and not r.startswith("file:///") else r
    for r in a.get("resources", [])
]

# MCP server: launch via the PATH-resilient launcher; pass backend via env.
srv = a["mcpServers"]["sec-tools"]
srv["command"] = os.environ["LAUNCHER"]
srv["args"] = []
backend = os.environ["BACKEND"]
if backend == "aws":
    env = {"SEC_BACKEND": "aws", "AWS_REGION": os.environ["REGION"]}
    if os.environ.get("PROFILE"):
        env["AWS_PROFILE"] = os.environ["PROFILE"]
    # NOTE: no credentials here — the AWS SDK credential chain resolves them.
    a["description"] = (
        "AWS security investigation agent (LIVE, read-only AWS). " + a["description"]
    )
else:
    env = {
        "SEC_BACKEND": "local",
        "SEC_BUNDLE": f"{repo}/evidence/sample-incident",
    }
    a["description"] = (
        "AWS security investigation agent (OFFLINE bundled evidence). " + a["description"]
    )
srv["env"] = env

json.dump(a, open(sys.argv[1], "w"), indent=2)
open(sys.argv[1], "a").write("\n")
print(f"  wrote {sys.argv[1]}")
PY
}

echo "Installing Kiro Crew agent(s) [mode: ${MODE}] ..."
case "$MODE" in
  offline) gen_agent "incident-response-investigator" "local" ;;
  online)  gen_agent "incident-response-investigator-online" "aws" ;;
  both)
    gen_agent "incident-response-investigator" "local"
    gen_agent "incident-response-investigator-online" "aws"
    ;;
esac

echo ""
echo "Done. In Kiro Crew: start a new session and pick the agent from the picker."
case "$MODE" in
  offline) echo "  -> incident-response-investigator            (offline, bundled evidence)" ;;
  online)  echo "  -> incident-response-investigator-online     (live read-only AWS, region ${REGION})" ;;
  both)
    echo "  -> incident-response-investigator            (offline fallback)"
    echo "  -> incident-response-investigator-online     (live read-only AWS, region ${REGION})"
    echo "  Switch backends by picking the other entry."
    ;;
esac
