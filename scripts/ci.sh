#!/usr/bin/env bash
# The checks CI runs:
#   scripts/ci.sh               # all of them
#   scripts/ci.sh fmt clippy    # some: fmt | clippy | test | deny | unused | secrets | workflows | shell | staged
# The workflows in .github/workflows call the same steps, so a green local
# run means a green pipeline. The tools come from scripts/tools.sh.
set -euo pipefail

cd "$(dirname "$0")/.."

step_fmt() {
  cargo fmt --all --check
}

# Lints, warnings included (levels in Cargo.toml). Silence one where it's
# wrong with `#[expect(..., reason = "...")]`.
step_clippy() {
  cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
}

step_test() {
  cargo test --workspace --all-features --locked
}

# Known vulnerabilities, licences, sources and bans of every dependency
# (deny.toml). Needs the network for the advisory database.
step_deny() {
  local deny
  deny="$(scripts/tools.sh path cargo-deny)"
  "$deny" --all-features --locked check
}

# Dependencies no code uses. A false alarm goes into that crate's
# [package.metadata.cargo-machete] with a reason.
step_unused() {
  local machete
  machete="$(scripts/tools.sh path cargo-machete)"
  "$machete" .
}

# Secrets in the whole history (.gitleaks.toml holds the exceptions).
step_secrets() {
  local gitleaks
  gitleaks="$(scripts/tools.sh path gitleaks)"
  "$gitleaks" git . --redact --no-banner --verbose
}

# Workflows: mistakes (actionlint) and security (zizmor: actions pinned by
# commit, least permissions, no injected expressions).
step_workflows() {
  local actionlint zizmor shellcheck
  actionlint="$(scripts/tools.sh path actionlint)"
  zizmor="$(scripts/tools.sh path zizmor)"
  shellcheck="$(scripts/tools.sh path shellcheck)"
  "$actionlint" -shellcheck "$shellcheck" -ignore SC2129
  "$zizmor" --offline --no-progress .github
}

# Every shell script, found by its first line.
step_shell() {
  local shellcheck
  shellcheck="$(scripts/tools.sh path shellcheck)"
  git grep -lIE --untracked '^#!.*[/ ](ba)?sh$' -- ':!*.md' | xargs "$shellcheck" --severity=warning
}

# The pre-commit hook: only what takes seconds.
step_staged() {
  local gitleaks
  gitleaks="$(scripts/tools.sh path gitleaks)"
  "$gitleaks" git . --staged --redact --no-banner --verbose
  if ! git diff --cached --quiet --diff-filter=d -- '*.rs'; then
    step_fmt
  fi
}

if [ $# -eq 0 ]; then
  set -- fmt clippy test deny unused secrets workflows shell
fi
for step in "$@"; do
  case "$step" in
    fmt | clippy | test | deny | unused | secrets | workflows | shell | staged) "step_$step" ;;
    *) echo "unknown step: $step (fmt | clippy | test | deny | unused | secrets | workflows | shell | staged)" >&2; exit 2 ;;
  esac
done
