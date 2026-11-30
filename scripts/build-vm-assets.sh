#!/usr/bin/env bash
# Reproducible builder for optional Verso Tier-2 MicroVM guest assets.
#
# Produces into ~/.cache/verso/vm/<arch>/ (NEVER committed to Git!):
#   - verso-vm-macos       (macOS only: compiled & ad-hoc signed Virtualization.framework helper)
#   - Image / vmlinux      (minimal uncompressed Linux virt kernel from Alpine linux-virt)
#   - initramfs.cpio.gz    (minimal Alpine busybox + curl + static musl `verso-guest-init` PID 1)
#   - manifest.json        (SHA-256 checksums verified before boot)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
UNAME_S="$(uname -s)"
UNAME_M="${VERSO_VM_ARCH:-$(uname -m)}"

case "$UNAME_M" in
  arm64|aarch64) ARCH="aarch64"; DOCKER_PLATFORM="linux/arm64" ;;
  x86_64|amd64)  ARCH="x86_64";  DOCKER_PLATFORM="linux/amd64" ;;
  *) echo "Unsupported architecture: $UNAME_M" >&2; exit 1 ;;
esac

CACHE_DIR="${VERSO_VM_CACHE_DIR:-$HOME/.cache/verso/vm/$ARCH}"
mkdir -p "$CACHE_DIR"

echo "[verso-vm] Target arch=$ARCH cache=$CACHE_DIR"

# 1. On macOS, compile & ad-hoc sign the dedicated Virtualization.framework helper binary
if [[ "$UNAME_S" == "Darwin" ]]; then
  HELPER_DST="$CACHE_DIR/verso-vm-macos"
  echo "[verso-vm] Building & signing macOS Virtualization.framework helper -> $HELPER_DST"
  /usr/bin/swiftc -O -framework Virtualization \
    "$REPO_ROOT/crates/verso-vm/helpers/verso-vm-macos.swift" \
    -o "$HELPER_DST"
  /usr/bin/codesign --force --sign - \
    --entitlements "$REPO_ROOT/crates/verso-vm/helpers/verso-vm-macos.entitlements" \
    "$HELPER_DST"
  chmod 0755 "$HELPER_DST"
fi

# 2. Build static musl `verso-guest-init` + minimal Alpine Linux virt kernel & initramfs via Docker
if ! command -v docker >/dev/null 2>&1; then
  echo "[verso-vm] ERROR: docker is required to build the Linux guest kernel + initramfs." >&2
  exit 1
fi

echo "[verso-vm] Building static musl verso-guest-init + minimal Alpine Linux kernel & initramfs..."
docker run --rm --platform "$DOCKER_PLATFORM" \
  -v "$REPO_ROOT:/src:ro" \
  -v "$CACHE_DIR:/out" \
  -e "VERSO_ARCH=$ARCH" \
  rust:1.89-alpine3.21 \
  sh -euxc '
    apk add --no-cache musl-dev linux-virt cpio gzip zstd xz grep busybox-static curl ca-certificates findutils

    # Copy workspace sources into container scratch so host repo stays untouched
    mkdir -p /build/src
    cp /src/Cargo.toml /src/Cargo.lock /build/src/
    cp -r /src/crates /build/src/
    cd /build/src

    # Build static musl `verso-guest-init` PID 1 binary (pass --target so proc-macros stay dynamic!)
    TARGET="${VERSO_ARCH}-unknown-linux-musl"
    RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --target "$TARGET" -p verso-vm --bin verso-guest-init
    GUEST_BIN="/build/src/target/$TARGET/release/verso-guest-init"
    strip "$GUEST_BIN" || true

    # Extract uncompressed Linux kernel:
    # - aarch64 Apple Virtualization.framework requires raw uncompressed arm64 Image.
    # - x86_64 Firecracker requires an uncompressed ELF vmlinux (NOT a compressed bzImage!).
    if [ -f /boot/vmlinuz-virt ]; then
      if [ "$VERSO_ARCH" = "aarch64" ]; then
        # Handle Linux EFI zboot ("MZ\0\0zimg" with payload offset@8, size@12, comp_type@24) or raw gzip
        MAGIC4="$(od -An -j4 -N4 -tc /boot/vmlinuz-virt | tr -d " \n")"
        if [ "$MAGIC4" = "zimg" ]; then
          OFF="$(od -An -j8 -N4 -tu4 /boot/vmlinuz-virt | tr -d " \n")"
          SZ="$(od -An -j12 -N4 -tu4 /boot/vmlinuz-virt | tr -d " \n")"
          COMP="$(tail -c +25 /boot/vmlinuz-virt | head -c 8 | tr -d "\0")"
          case "$COMP" in
            gzip*) tail -c +"$((OFF + 1))" /boot/vmlinuz-virt | head -c "$SZ" | gzip -dc > /out/Image ;;
            zstd*) tail -c +"$((OFF + 1))" /boot/vmlinuz-virt | head -c "$SZ" | zstd -dc > /out/Image ;;
            *)     echo "ERROR: unsupported zboot compression type: $COMP" >&2; exit 1 ;;
          esac
        elif od -An -N2 -tx1 /boot/vmlinuz-virt | grep -q "1f 8b"; then
          gzip -dc /boot/vmlinuz-virt > /out/Image
        else
          cp /boot/vmlinuz-virt /out/Image
        fi
        KERNEL_FILE="/out/Image"
      else
        # Extract uncompressed ELF vmlinux from x86_64 bzImage (scans embedded gzip/xz/zstd payloads)
        if [ "$(od -An -N4 -tx1 /boot/vmlinuz-virt | tr -d " \n")" = "7f454c46" ]; then
          cp /boot/vmlinuz-virt /out/vmlinux
        else
          EXTRACTED=0
          for spec in "1f8b08:gzip -dc" "fd377a585a00:xz -dc --single-stream" "28b52ffd:zstd -dc"; do
            SIG="${spec%%:*}"
            CMD="${spec#*:}"
            for pos in $(od -An -tx1 -v /boot/vmlinuz-virt | tr -d " \n" | { grep -bo "$SIG" || true; } | cut -d: -f1); do
              if [ $((pos % 2)) -eq 0 ]; then
                BYTE_OFF=$((pos / 2))
                rm -f /tmp/vmlinux.cand
                tail -c +"$((BYTE_OFF + 1))" /boot/vmlinuz-virt | $CMD > /tmp/vmlinux.cand 2>/dev/null || true
                if [ -s /tmp/vmlinux.cand ] && [ "$(od -An -N4 -tx1 /tmp/vmlinux.cand 2>/dev/null | tr -d " \n")" = "7f454c46" ]; then
                  mv /tmp/vmlinux.cand /out/vmlinux
                  EXTRACTED=1
                  break 2
                fi
              fi
            done
          done
          if [ "$EXTRACTED" -ne 1 ]; then
            echo "ERROR: could not extract uncompressed ELF vmlinux from /boot/vmlinuz-virt" >&2
            exit 1
          fi
        fi
        KERNEL_FILE="/out/vmlinux"
      fi
    else
      echo "ERROR: /boot/vmlinuz-virt not found" >&2
      exit 1
    fi

    # Assemble minimal initramfs: /init = verso-guest-init + busybox + curl + virtio_vsock modules if modular
    ROOT="/build/initramfs"
    mkdir -p "$ROOT/bin" "$ROOT/sbin" "$ROOT/usr/bin" "$ROOT/usr/sbin" "$ROOT/etc/ssl/certs" "$ROOT/proc" "$ROOT/sys" "$ROOT/dev" "$ROOT/tmp" "$ROOT/workspace" "$ROOT/lib"
    cp "$GUEST_BIN" "$ROOT/init"
    chmod 0755 "$ROOT/init"

    cp /bin/busybox.static "$ROOT/bin/busybox"
    chmod 0755 "$ROOT/bin/busybox"
    for applet in sh ash cat ls cp mv rm mkdir rmdir chmod touch echo printf pwd env grep sed awk head tail wc sort tr cut uname id sleep kill ps ip ping; do
      ln -sf busybox "$ROOT/bin/$applet"
    done

    # Include curl + its shared libs + CA bundle so egress / TLS tests work out of the box
    cp /usr/bin/curl "$ROOT/usr/bin/curl"
    cp /etc/ssl/certs/ca-certificates.crt "$ROOT/etc/ssl/certs/ca-certificates.crt"
    for lib in $(ldd /usr/bin/curl | awk "/=>/ {print \$3}" | sort -u) /lib/ld-musl-*.so.1; do
      if [ -f "$lib" ]; then
        mkdir -p "$ROOT$(dirname "$lib")"
        cp -L "$lib" "$ROOT$lib"
      fi
    done

    # Extract virtio/vsock kernel modules uncompressed in load order (Alpine linux-virt builds them modularly!)
    KVER="$(ls /lib/modules | head -n1 || true)"
    if [ -n "$KVER" ] && [ -d "/lib/modules/$KVER" ]; then
      mkdir -p "$ROOT/lib/modules/vsock"
      IDX=10
      for modname in virtio virtio_ring virtio_pci_legacy_dev virtio_pci_modern_dev virtio_pci virtio_mmio virtio_console vsock vmw_vsock_virtio_transport_common vmw_vsock_virtio_transport; do
        found="$(find "/lib/modules/$KVER" -name "${modname}.ko" -o -name "${modname}.ko.gz" -o -name "${modname}.ko.zst" | head -n1 || true)"
        if [ -n "$found" ]; then
          dst="$ROOT/lib/modules/vsock/${IDX}-${modname}.ko"
          case "$found" in
            *.ko.gz)  gzip -dc "$found" > "$dst" ;;
            *.ko.zst) zstd -dc "$found" > "$dst" ;;
            *.ko)     cp "$found" "$dst" ;;
          esac
          IDX=$((IDX + 1))
        fi
      done
    fi

    (cd "$ROOT" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > /out/initramfs.cpio.gz)

    K_SHA="$(sha256sum "$KERNEL_FILE" | awk "{print \$1}")"
    I_SHA="$(sha256sum /out/initramfs.cpio.gz | awk "{print \$1}")"
    cat > /out/manifest.json <<EOF
{
  "arch": "$VERSO_ARCH",
  "kernel_sha256": "$K_SHA",
  "initrd_sha256": "$I_SHA",
  "rootfs_sha256": null
}
EOF
    ls -lh /out/
  '

echo "[verso-vm] Done! Run \`verso vm status\` to verify."
