#!/usr/bin/env bash
# Repeatable builder for an optional dev-toolchain ext4 rootfs (`rootfs.ext4`)
# for Verso Tier-2 MicroVMs (contains git, node, npm, python3, bash, ripgrep,
# curl, ca-certificates, and optionally `@anthropic-ai/claude-code`).
#
# Output (NEVER committed to Git!):
#   ~/.cache/verso/vm/<arch>/rootfs.ext4
#   (and updates ~/.cache/verso/vm/<arch>/manifest.json with `rootfs_sha256` if present)
#
# Usage:
#   ./scripts/build-vm-dev-rootfs.sh [--size-mb 1024] [--with-claude-code]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
UNAME_M="${VERSO_VM_ARCH:-$(uname -m)}"
SIZE_MB=1024
WITH_CLAUDE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --size-mb)
      SIZE_MB="${2:-}"
      shift 2
      ;;
    --with-claude-code)
      WITH_CLAUDE=1
      shift
      ;;
    -h|--help)
      cat <<'USAGE'
Usage: scripts/build-vm-dev-rootfs.sh [OPTIONS]

Build a reproducible Alpine Linux ext4 dev-toolchain rootfs for Verso Tier-2 MicroVMs.
Includes: verso-guest-init (/init), bash, git, nodejs, npm, python3, ripgrep, curl, ca-certificates.

Options:
  --size-mb <MB>       ext4 image size in MiB (default: 1024)
  --with-claude-code   Also install @anthropic-ai/claude-code globally inside the rootfs
  -h, --help           Show this help message
USAGE
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

case "$UNAME_M" in
  arm64|aarch64) ARCH="aarch64"; DOCKER_PLATFORM="linux/arm64" ;;
  x86_64|amd64)  ARCH="x86_64";  DOCKER_PLATFORM="linux/amd64" ;;
  *) echo "Unsupported architecture: $UNAME_M" >&2; exit 1 ;;
esac

if ! command -v docker >/dev/null 2>&1; then
  echo "[verso-vm-dev-rootfs] ERROR: docker is required to build rootfs.ext4." >&2
  exit 1
fi

CACHE_DIR="${VERSO_VM_CACHE_DIR:-$HOME/.cache/verso/vm/$ARCH}"
mkdir -p "$CACHE_DIR"

echo "[verso-vm-dev-rootfs] Building dev rootfs (${ARCH}, ${SIZE_MB} MiB, claude=${WITH_CLAUDE}) -> ${CACHE_DIR}/rootfs.ext4"

docker run --rm --platform "$DOCKER_PLATFORM" \
  -v "$REPO_ROOT:/src:ro" \
  -v "$CACHE_DIR:/out" \
  -e "VERSO_ARCH=$ARCH" \
  -e "VERSO_ROOTFS_MB=$SIZE_MB" \
  -e "VERSO_WITH_CLAUDE=$WITH_CLAUDE" \
  rust:1.89-alpine3.21 \
  sh -euxc '
    apk add --no-cache musl-dev e2fsprogs apk-tools ca-certificates

    # 1. Build static musl `verso-guest-init` PID 1 binary
    mkdir -p /build/src
    cp /src/Cargo.toml /src/Cargo.lock /build/src/
    cp -r /src/crates /build/src/
    cd /build/src
    TARGET="${VERSO_ARCH}-unknown-linux-musl"
    RUSTFLAGS="-C target-feature=+crt-static" cargo build --locked --release --target "$TARGET" -p verso-vm --bin verso-guest-init
    GUEST_BIN="/build/src/target/$TARGET/release/verso-guest-init"
    strip "$GUEST_BIN" || true

    # 2. Populate Alpine 3.21 rootfs tree with dev toolchains
    ROOT="/build/rootfs"
    mkdir -p "$ROOT/etc/apk" "$ROOT/proc" "$ROOT/sys" "$ROOT/dev" "$ROOT/tmp" "$ROOT/workspace"
    cp /etc/apk/repositories "$ROOT/etc/apk/repositories"
    cp -r /etc/apk/keys "$ROOT/etc/apk/keys"

    apk --root "$ROOT" --initdb --no-cache add \
      alpine-baselayout \
      busybox \
      bash \
      git \
      nodejs \
      npm \
      python3 \
      ripgrep \
      curl \
      ca-certificates \
      libstdc++

    if [ "$VERSO_WITH_CLAUDE" = "1" ]; then
      cp /etc/resolv.conf "$ROOT/etc/resolv.conf"
      chroot "$ROOT" /usr/bin/npm install -g @anthropic-ai/claude-code --no-audit --no-fund
      rm -f "$ROOT/etc/resolv.conf"
    fi

    cp "$GUEST_BIN" "$ROOT/init"
    chmod 0755 "$ROOT/init"
    rm -rf "$ROOT/var/cache/apk"/*

    # 3. Create ext4 image cleanly without needing privileged loop mounts (`mke2fs -d`)
    IMG="/out/.rootfs.ext4.tmp"
    rm -f "$IMG"
    truncate -s "${VERSO_ROOTFS_MB}M" "$IMG"
    mke2fs -t ext4 -d "$ROOT" -L verso-dev -F "$IMG"
    mv -f "$IMG" /out/rootfs.ext4
    ls -lh /out/rootfs.ext4
  '

# Update manifest.json with rootfs_sha256 if manifest.json already exists in CACHE_DIR
python3 - "$CACHE_DIR" <<'PY'
import hashlib, json, sys
from pathlib import Path

cache = Path(sys.argv[1])
rootfs = cache / "rootfs.ext4"
h = hashlib.sha256()
with rootfs.open("rb") as f:
    for chunk in iter(lambda: f.read(1024 * 1024), b""):
        h.update(chunk)
digest = h.hexdigest()
print(f"[verso-vm-dev-rootfs] rootfs.ext4 sha256={digest}")

manifest_path = cache / "manifest.json"
if manifest_path.is_file():
    m = json.loads(manifest_path.read_text(encoding="utf-8"))
    m["rootfs_sha256"] = digest
    manifest_path.write_text(json.dumps(m, indent=2) + "\n", encoding="utf-8")
    print(f"[verso-vm-dev-rootfs] Updated {manifest_path} with rootfs_sha256")
PY

echo ""
echo "Ready! Run Tier-2 MicroVM with your dev rootfs:"
echo "  VERSO_VM_ROOTFS=\"${CACHE_DIR}/rootfs.ext4\" verso run --tier microvm -d . -- /bin/bash -c 'git --version && node -v && python3 --version'"
