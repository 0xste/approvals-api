#!/usr/bin/env bash
# Fail if a file every repo needs is missing or empty.
set -u
status=0
for file in README.md LICENSE CONTRIBUTING.md AGENTS.md; do
  [ -s "$file" ] || { echo "missing or empty: $file" >&2; status=1; }
done
grep -qx '@AGENTS.md' CLAUDE.md 2>/dev/null || { echo "CLAUDE.md must import @AGENTS.md" >&2; status=1; }
exit $status
