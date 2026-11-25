#!/usr/bin/env bash
# Compose the Kiro Crew agent prompt from the canonical workflow system prompt.
#
# The workflow system prompt (workflow/system-prompt.md) is the single source of
# truth for agent behavior. This script prepends a short Crew-specific operational
# preamble and writes adapters/kiro-crew/prompt.md, which install.sh points the
# installed Crew agents at.
#
# Re-run this whenever workflow/system-prompt.md changes so the adapter stays in sync.
#
# Usage:  ./adapters/kiro-crew/compose-prompt.sh   (run from the repo root)

set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SRC="${REPO_ROOT}/workflow/system-prompt.md"
PREAMBLE="${REPO_ROOT}/adapters/kiro-crew/prompt-preamble.md"
OUT="${REPO_ROOT}/adapters/kiro-crew/prompt.md"

mkdir -p "$(dirname "$OUT")"

{
  cat "$PREAMBLE"
  printf '\n\n---\n\n'
  cat "$SRC"
} > "$OUT"

echo "Wrote ${OUT} ($(wc -l < "$OUT") lines)"
