#!/usr/bin/env bash
# Launcher for the sec-tools MCP server. Use it as the MCP server `command` in any
# host (Kiro Crew, Codex, or another MCP client) instead of a bare `node`.
#
# Many hosts start MCP servers with a reduced environment. Desktop apps on macOS
# get a minimal PATH that excludes Homebrew, nvm, and Volta, and some hosts omit
# HOME entirely. This script finds a supported `node` (version 22 or later),
# restores HOME and the AWS config file locations, and puts the `aws` CLI on PATH
# for profiles that use credential_process. Then it execs the built tool server.
#
# Backend env (SEC_BACKEND / SEC_BUNDLE / AWS_REGION / AWS_PROFILE) is passed
# through from the host's MCP server env block.

set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVER="${REPO_ROOT}/dist/tools/src/index.js"

if [[ ! -f "$SERVER" ]]; then
  echo "[sec-tools] built server not found at $SERVER — run 'npm run build'." >&2
  exit 1
fi

# Some MCP hosts (e.g. Kiro Crew) spawn the server subprocess with a stripped
# environment that omits HOME. Without HOME, node-version discovery below and
# the AWS SDK's default-config lookup (~/.aws/config, ~/.aws/credentials) both
# fail — the SDK then reports "Could not load credentials from any providers"
# even though AWS_PROFILE is set. Resolve HOME ourselves so the server is
# self-sufficient regardless of how the host launches it.
if [[ -z "${HOME:-}" || ! -d "${HOME:-/nonexistent}" ]]; then
  RESOLVED_HOME=""
  if [[ -n "${USER:-}" ]]; then
    # `eval echo ~user` expands the login directory from the password database.
    RESOLVED_HOME="$(eval echo "~${USER}" 2>/dev/null || true)"
    if [[ -z "$RESOLVED_HOME" || ! -d "$RESOLVED_HOME" ]] && command -v getent >/dev/null 2>&1; then
      RESOLVED_HOME="$(getent passwd "$USER" 2>/dev/null | cut -d: -f6)"
    fi
    if [[ -z "$RESOLVED_HOME" || ! -d "$RESOLVED_HOME" ]] && [[ -d "/Users/$USER" ]]; then
      RESOLVED_HOME="/Users/$USER"
    fi
  fi
  if [[ -n "$RESOLVED_HOME" && -d "$RESOLVED_HOME" ]]; then
    export HOME="$RESOLVED_HOME"
    echo "[sec-tools] HOME was unset; resolved to $HOME" >&2
  else
    echo "[sec-tools] warning: HOME is unset and could not be resolved; AWS profile lookup may fail." >&2
  fi
fi

# Explicitly point the AWS SDK at the standard config/credentials files (relative
# to the resolved HOME) unless the host already set them. This makes the online
# backend's AWS_PROFILE lookup independent of how the host derives HOME.
if [[ -n "${HOME:-}" ]]; then
  [[ -z "${AWS_CONFIG_FILE:-}" && -f "$HOME/.aws/config" ]] && export AWS_CONFIG_FILE="$HOME/.aws/config"
  [[ -z "${AWS_SHARED_CREDENTIALS_FILE:-}" && -f "$HOME/.aws/credentials" ]] && export AWS_SHARED_CREDENTIALS_FILE="$HOME/.aws/credentials"
fi

# Some profiles resolve credentials by shelling out to a helper binary rather than
# reading keys straight from the config/credentials files: notably profiles using
# `credential_process` (a standard, documented AWS mechanism for short-lived creds),
# and the AWS CLI's own login-session profiles. For those, the AWS SDK invokes the
# `aws` CLI during credential resolution — which fails under a host's minimal PATH if
# `aws` is not discoverable, surfacing as "Could not load credentials from any
# providers". Ensure the `aws` CLI's directory is on PATH so such profiles resolve.
# This is harmless for profiles that resolve natively (SSO, assume-role, static keys):
# they never invoke the helper.
ensure_aws_on_path() {
  command -v aws >/dev/null 2>&1 && return 0
  local c dir
  for c in \
    /usr/local/bin/aws \
    /opt/homebrew/bin/aws \
    /usr/bin/aws \
    "$HOME/.local/bin/aws"; do
    if [[ -x "$c" ]]; then
      dir="$(dirname "$c")"
      export PATH="$dir:$PATH"
      echo "[sec-tools] added $dir to PATH for AWS credential-helper resolution" >&2
      return 0
    fi
  done
  echo "[sec-tools] note: 'aws' CLI not found on PATH; profiles that use credential_process or a login session may fail to resolve credentials." >&2
  return 0
}
ensure_aws_on_path

# Find a node that meets the minimum supported version. Checks PATH first, then
# common install locations (Homebrew, nvm, Volta, asdf), and skips any node that is
# too old, so an older default node on PATH does not shadow a supported one.
MIN_NODE_MAJOR=22

node_major() {
  "$1" -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0
}

find_node() {
  local c n candidates=()
  command -v node >/dev/null 2>&1 && candidates+=("$(command -v node)")
  candidates+=(
    /opt/homebrew/bin/node
    /usr/local/bin/node
    /opt/homebrew/opt/node@26/bin/node
    /opt/homebrew/opt/node@24/bin/node
    /opt/homebrew/opt/node@22/bin/node
    /usr/local/opt/node@26/bin/node
    /usr/local/opt/node@24/bin/node
    /usr/local/opt/node@22/bin/node
    "$HOME/.volta/bin/node"
    "$HOME/.asdf/shims/node"
  )
  # nvm: installed versions, newest first
  if [[ -d "$HOME/.nvm/versions/node" ]]; then
    while IFS= read -r n; do
      candidates+=("$HOME/.nvm/versions/node/$n/bin/node")
    done < <(ls -1 "$HOME/.nvm/versions/node" 2>/dev/null | sort -rV)
  fi
  for c in "${candidates[@]}"; do
    if [[ -x "$c" ]] && (( $(node_major "$c") >= MIN_NODE_MAJOR )); then
      echo "$c"
      return 0
    fi
  done
  return 1
}

NODE_BIN="$(find_node || true)"
if [[ -z "${NODE_BIN:-}" ]]; then
  echo "[sec-tools] could not find Node ${MIN_NODE_MAJOR} or later. Install Node ${MIN_NODE_MAJOR}+ or add it to PATH." >&2
  exit 1
fi

exec "$NODE_BIN" "$SERVER"
