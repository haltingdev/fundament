#!/usr/bin/env bash
# Once per clone: turns on the git hooks in .githooks and installs the check
# tools (scripts/tools.sh). Running it again changes nothing.
set -euo pipefail

cd "$(dirname "$0")/.."

current="$(git config --get core.hooksPath || true)"
if [ -z "$current" ]; then
  git config core.hooksPath .githooks
elif [ "$current" != .githooks ]; then
  echo "setup: core.hooksPath is already $current; .githooks stays off" >&2
fi
scripts/tools.sh
