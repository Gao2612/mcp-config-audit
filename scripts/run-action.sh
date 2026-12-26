#!/usr/bin/env bash
# Called by action.yml. Inputs arrive as environment variables, so nothing in them is run as shell code.
set -euo pipefail

args=("${INPUT_TARGET:-.}" --format "${INPUT_FORMAT:-sarif}" --output "${INPUT_OUTPUT:-mcp-config-audit.sarif}")
if [ -n "${INPUT_FAIL_ON:-}" ]; then
  args+=(--fail-on "$INPUT_FAIL_ON")
fi
# One path per line.
while IFS= read -r line || [ -n "$line" ]; do
  if [ -n "$line" ]; then
    args+=(--exclude "$line")
  fi
done <<< "${INPUT_EXCLUDE:-}"

node "$CLI" "${args[@]}"
