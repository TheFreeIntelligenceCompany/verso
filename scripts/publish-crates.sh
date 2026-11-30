#!/usr/bin/env bash
# Publish all 7 Verso workspace crates to crates.io in topological dependency order.
#
# Idempotent: queries crates.io API before each crate and skips versions already published.
# Usage:
#   scripts/publish-crates.sh [--dry-run] [--version <X.Y.Z>]

set -euo pipefail

DRY_RUN=0
VERSION=""

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --version) VERSION="${2#v}"; shift 2 ;;
    -h|--help)
      echo "Usage: scripts/publish-crates.sh [--dry-run] [--version <X.Y.Z>]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [ -z "$VERSION" ]; then
  VERSION="$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml","rb"))["workspace"]["package"]["version"])')"
fi

# Strict topological dependency order across all 7 workspace crates
CRATES=(
  verso-policy
  verso-sys
  verso-vfs
  verso-net
  verso-vm
  verso-runtime
  verso-cli
)

is_published() {
  local crate="$1"
  local ver="$2"
  local code
  code="$(curl -sS -A "verso-publish/${ver}" -o /dev/null -w '%{http_code}' "https://crates.io/api/v1/crates/${crate}/${ver}" || true)"
  [ "$code" = "200" ]
}

for crate in "${CRATES[@]}"; do
  echo "==> Crate: ${crate} v${VERSION}"
  if [ "$DRY_RUN" = "1" ]; then
    echo "    [dry-run] cargo package --list -p ${crate}"
    cargo package --list -p "${crate}" --allow-dirty >/dev/null
    continue
  fi

  if is_published "$crate" "$VERSION"; then
    echo "    Already published on crates.io — skipping."
    continue
  fi

  cargo publish --locked -p "${crate}"

  # Wait for crates.io sparse index visibility before publishing downstream dependents
  echo "    Waiting for ${crate} v${VERSION} to appear on crates.io..."
  for _ in $(seq 1 30); do
    if is_published "$crate" "$VERSION"; then
      break
    fi
    sleep 5
  done
done

echo "Done (${#CRATES[@]} crates processed for v${VERSION})."
