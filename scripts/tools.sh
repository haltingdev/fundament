#!/usr/bin/env bash
# The check tools at fixed versions, the same on a laptop and in CI:
#   scripts/tools.sh                 # install all of them
#   scripts/tools.sh path gitleaks   # install one if needed, print its path
# Each is a release archive from GitHub, checked against the SHA-256 below
# before anything in it runs, and kept in ~/.cache/dev-tools (DEV_TOOLS_DIR
# moves it). To update one: change version and sums together, taking the
# sums from the release's own checksum file where it has one.
set -euo pipefail

CACHE="${DEV_TOOLS_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/dev-tools}"
ALL="gitleaks cargo-deny cargo-machete actionlint zizmor shellcheck"
GH=https://github.com

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) platform=linux-x64 ;;
  Linux-aarch64 | Linux-arm64) platform=linux-arm64 ;;
  Darwin-arm64) platform=macos-arm64 ;;
  *) echo "tools: no pinned downloads for $(uname -s) $(uname -m); add them to scripts/tools.sh" >&2; exit 1 ;;
esac

# Sets version, url and sha for a tool on this platform.
describe() {
  local target
  case "$1" in
    gitleaks)
      version=8.30.1
      case $platform in
        linux-x64) target=linux_x64 sha=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb ;;
        linux-arm64) target=linux_arm64 sha=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080 ;;
        macos-arm64) target=darwin_arm64 sha=b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5 ;;
      esac
      url=$GH/gitleaks/gitleaks/releases/download/v$version/gitleaks_${version}_$target.tar.gz ;;
    cargo-deny)
      version=0.22.3
      case $platform in
        linux-x64) target=x86_64-unknown-linux-musl sha=f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c ;;
        linux-arm64) target=aarch64-unknown-linux-musl sha=7058ed596d0c395c793f8b9da2a5f9c1701bcf80988bead0e3774b30fc15b68d ;;
        macos-arm64) target=aarch64-apple-darwin sha=be9bf38764d7b87998a27cd1897e507161bd6ac18fca12609cb292b6853ba4c9 ;;
      esac
      url=$GH/EmbarkStudios/cargo-deny/releases/download/$version/cargo-deny-$version-$target.tar.gz ;;
    cargo-machete)
      version=0.10.1
      case $platform in
        linux-x64) target=x86_64-unknown-linux-musl sha=785d381985140ffa172246d82089adeb7f2eb9c774d961c48f77a4494023afb5 ;;
        linux-arm64) target=aarch64-unknown-linux-musl sha=32271da65eee1b52af60aad7ed34c0466d05b58988fbaeadda510bcef5765282 ;;
        macos-arm64) target=aarch64-apple-darwin sha=0659860970e26179d730d1a2e99fc6513e41fea122ad5451d7ae43234fc1ebab ;;
      esac
      url=$GH/bnjbvr/cargo-machete/releases/download/v$version/cargo-machete-v$version-$target.tar.gz ;;
    actionlint)
      version=1.7.12
      case $platform in
        linux-x64) target=linux_amd64 sha=8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8 ;;
        linux-arm64) target=linux_arm64 sha=325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6 ;;
        macos-arm64) target=darwin_arm64 sha=aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f ;;
      esac
      url=$GH/rhysd/actionlint/releases/download/v$version/actionlint_${version}_$target.tar.gz ;;
    zizmor)
      version=1.33.1
      case $platform in
        linux-x64) target=x86_64-unknown-linux-gnu sha=3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43 ;;
        linux-arm64) target=aarch64-unknown-linux-gnu sha=aa487c792a7cbbe86e4f8dccd3b66de33b3b51813c090aaa0842d7ea08a3fc35 ;;
        macos-arm64) target=aarch64-apple-darwin sha=68516d45723aac36e9c87c47d56e8418009fcb919c6ceb44514d85b9d0c1c011 ;;
      esac
      url=$GH/zizmorcore/zizmor/releases/download/v$version/zizmor-$target.tar.gz ;;
    shellcheck)
      version=0.12.0
      case $platform in
        linux-x64) target=linux.x86_64 sha=11b3672390576d2dc9d7172d52d51a90f917100b07e0f840a1a96bcc6bc9294e ;;
        linux-arm64) target=linux.aarch64 sha=67c620344c90f87fe229844d537bc45499c9e6bb93efeb136d0ccf05b6f51aed ;;
        macos-arm64) target=darwin.aarch64 sha=c014f7e5f766d68c9ce6f2cd322f8c2b7e531dc7ad7f008b30ec76b6d606a307 ;;
      esac
      url=$GH/koalaman/shellcheck/releases/download/v$version/shellcheck-v$version.$target.tar.gz ;;
    *) echo "tools: unknown tool $1 ($ALL)" >&2; return 2 ;;
  esac
}

sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

# Installs a tool unless it is there, and prints its path.
path() {
  local version url sha dir tmp got
  describe "$1"
  dir="$CACHE/$1-$version-$platform"
  if [ ! -x "$dir/$1" ]; then
    echo "tools: installing $1 $version" >&2
    mkdir -p "$CACHE"
    tmp="$(mktemp -d "$CACHE/.tmp.XXXXXX")"
    curl -fsSL --retry 3 --max-time 120 -o "$tmp/archive" "$url" || { rm -rf "$tmp"; return 1; }
    got="$(sha256 "$tmp/archive")"
    if [ "$got" != "$sha" ]; then
      echo "tools: $1 $version has SHA-256 $got, expected $sha; not installed" >&2
      rm -rf "$tmp"
      return 1
    fi
    mkdir "$tmp/x"
    tar -xzf "$tmp/archive" -C "$tmp/x"
    # Moved into place in one step, so a second run never sees half a tool.
    mkdir -p "$dir"
    mv -f "$(find "$tmp/x" -type f -name "$1" | head -n 1)" "$dir/$1"
    rm -rf "$tmp"
  fi
  echo "$dir/$1"
}

case "${1:-all}" in
  all) for tool in $ALL; do path "$tool" >/dev/null; done ;;
  path) path "${2:?which tool? ($ALL)}" ;;
  *) echo "usage: scripts/tools.sh [path <tool>]" >&2; exit 2 ;;
esac
