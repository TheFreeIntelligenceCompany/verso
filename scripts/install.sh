#!/bin/sh
# Verso CLI installer for macOS and Linux.
#
# Installs both `verso` and `verso-worker` (required side-by-side) from official
# GitHub Releases with fail-closed SHA-256 verification before extraction.
#
# Examples:
#   curl -fsSL https://raw.githubusercontent.com/TheFreeIntelligenceCompany/verso/main/scripts/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/TheFreeIntelligenceCompany/verso/main/scripts/install.sh | sh -s -- --microvm
#   curl -fsSL https://raw.githubusercontent.com/TheFreeIntelligenceCompany/verso/main/scripts/install.sh | sh -s -- --version v0.1.1 --dir /usr/local/bin

set -eu

REPO="${VERSO_REPO:-TheFreeIntelligenceCompany/verso}"
RELEASE_BASE="${VERSO_RELEASE_URL:-https://github.com/${REPO}/releases/download}"
API_URL="${VERSO_API_URL:-https://api.github.com/repos/${REPO}/releases/latest}"
INSTALL_DIR="${VERSO_INSTALL_DIR:-${HOME}/.local/bin}"
VERSION="${VERSO_VERSION:-}"
MICROVM=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Verso CLI installer (macOS & Linux)

USAGE:
  install.sh [OPTIONS]

OPTIONS:
  --version <TAG>   Release tag to install (default: latest GitHub release, e.g. v0.1.1)
  --microvm         Install Tier-2 MicroVM-enabled binaries (`verso-microvm-*`) instead of
                    the default zero-bloat Tier-1 binaries
  --dir <PATH>      Installation directory (default: ~/.local/bin or $VERSO_INSTALL_DIR)
  --dry-run         Print resolved target and URLs without downloading or modifying disk
  -h, --help        Show this help message

ENVIRONMENT:
  VERSO_INSTALL_DIR          Override install directory
  VERSO_VERSION              Override release tag
  VERSO_RELEASE_URL          Override release download base URL (HTTPS required unless
                             VERSO_ALLOW_INSECURE_HTTP=1 is set for local testing)
  VERSO_ALLOW_INSECURE_HTTP  Set to 1 to allow http:// or file:// URLs during local testing
EOF
}

die() {
  printf 'verso install error: %s\n' "$*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command '$1' not found on PATH"
}

validate_tag() {
  tag="$1"
  [ -n "$tag" ] || die "release tag must not be empty"
  case "$tag" in
    *..*|*/*|*\\*|*[[:space:]]*)
      die "invalid release tag '$tag'"
      ;;
    v*)
      ;;
    *)
      die "invalid release tag '$tag' (expected tag starting with 'v', e.g. v0.1.1)"
      ;;
  esac
  if ! printf '%s' "$tag" | LC_ALL=C grep -Eq '^v[0-9A-Za-z._+-]{1,63}$'; then
    die "invalid release tag '$tag'"
  fi
}

validate_url() {
  url="$1"
  case "$url" in
    https://*)
      return 0
      ;;
    http://*|file://*)
      if [ "${VERSO_ALLOW_INSECURE_HTTP:-0}" = "1" ]; then
        return 0
      fi
      die "refusing non-HTTPS URL '$url' (set VERSO_ALLOW_INSECURE_HTTP=1 only for local tests)"
      ;;
    *)
      die "unsupported URL scheme in '$url' (expected https://)"
      ;;
  esac
}

curl_fetch() {
  url="$1"
  dest="$2"
  validate_url "$url"
  case "$url" in
    https://*)
      curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL \
        --connect-timeout 15 --max-time 300 -o "$dest" "$url"
      ;;
    *)
      curl -fsSL --connect-timeout 15 --max-time 300 -o "$dest" "$url"
      ;;
  esac
}

sha256_file() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    die "neither 'sha256sum' nor 'shasum' is available to verify SHA-256 checksums"
  fi
}

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Darwin)
      case "$arch" in
        arm64|aarch64) printf 'aarch64-apple-darwin\n' ;;
        *) die "unsupported macOS architecture '$arch' (prebuilt binaries support Apple Silicon arm64; build from source with \`cargo install --path crates/verso-cli\`)" ;;
      esac
      ;;
    Linux)
      case "$arch" in
        x86_64|amd64) printf 'x86_64-unknown-linux-gnu\n' ;;
        aarch64|arm64) printf 'aarch64-unknown-linux-gnu\n' ;;
        *) die "unsupported Linux architecture '$arch' (supported: x86_64, aarch64)" ;;
      esac
      ;;
    *)
      die "unsupported OS '$os' (use scripts/install.ps1 on Windows)"
      ;;
  esac
}

resolve_latest_tag() {
  validate_url "$API_URL"
  case "$API_URL" in
    https://*)
      body="$(curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL \
        -H 'Accept: application/vnd.github+json' \
        -H 'User-Agent: verso-installer' \
        --connect-timeout 15 --max-time 30 "$API_URL")"
      ;;
    *)
      body="$(curl -fsSL --connect-timeout 15 --max-time 30 "$API_URL")"
      ;;
  esac
  tag="$(printf '%s\n' "$body" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  [ -n "$tag" ] || die "failed to resolve latest release tag from $API_URL (pass --version vX.Y.Z explicitly)"
  printf '%s\n' "$tag"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      [ $# -ge 2 ] || die "--version requires a value"
      VERSION="$2"
      shift 2
      ;;
    --version=*)
      VERSION="${1#*=}"
      shift
      ;;
    --microvm)
      MICROVM=1
      shift
      ;;
    --dir)
      [ $# -ge 2 ] || die "--dir requires a path"
      INSTALL_DIR="$2"
      shift 2
      ;;
    --dir=*)
      INSTALL_DIR="${1#*=}"
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown option '$1' (run with --help)"
      ;;
  esac
done

need_cmd curl
need_cmd tar
need_cmd awk
need_cmd grep

TARGET="$(detect_target)"
if [ -z "$VERSION" ]; then
  VERSION="$(resolve_latest_tag)"
fi
validate_tag "$VERSION"

if [ "$MICROVM" = "1" ]; then
  PREFIX="verso-microvm"
else
  PREFIX="verso"
fi

ARCHIVE_DIR="${PREFIX}-${VERSION}-${TARGET}"
ARCHIVE_NAME="${ARCHIVE_DIR}.tar.gz"
BASE_TRIMMED="${RELEASE_BASE%/}"
ARCHIVE_URL="${BASE_TRIMMED}/${VERSION}/${ARCHIVE_NAME}"
SUMS_URL="${BASE_TRIMMED}/${VERSION}/SHA256SUMS.txt"

validate_url "$ARCHIVE_URL"
validate_url "$SUMS_URL"

if [ "$DRY_RUN" = "1" ]; then
  printf 'Target:      %s\n' "$TARGET"
  printf 'Version:     %s\n' "$VERSION"
  printf 'Variant:     %s\n' "$PREFIX"
  printf 'Archive URL: %s\n' "$ARCHIVE_URL"
  printf 'Sums URL:    %s\n' "$SUMS_URL"
  printf 'Install dir: %s\n' "$INSTALL_DIR"
  exit 0
fi

TMPDIR_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/verso-install.XXXXXX")"
cleanup() {
  rm -rf "$TMPDIR_STAGE"
}
trap cleanup EXIT INT TERM

printf 'Downloading %s...\n' "$ARCHIVE_NAME"
curl_fetch "$SUMS_URL" "${TMPDIR_STAGE}/SHA256SUMS.txt"
curl_fetch "$ARCHIVE_URL" "${TMPDIR_STAGE}/${ARCHIVE_NAME}"

EXPECTED_SHA="$(awk -v name="$ARCHIVE_NAME" '$2 == name || $2 == "*"name { print $1; exit }' "${TMPDIR_STAGE}/SHA256SUMS.txt")"
[ -n "$EXPECTED_SHA" ] || die "archive '${ARCHIVE_NAME}' not found in SHA256SUMS.txt"
if ! printf '%s' "$EXPECTED_SHA" | LC_ALL=C grep -Eq '^[0-9a-fA-F]{64}$'; then
  die "invalid SHA-256 digest in SHA256SUMS.txt for '${ARCHIVE_NAME}'"
fi

ACTUAL_SHA="$(sha256_file "${TMPDIR_STAGE}/${ARCHIVE_NAME}")"
EXPECTED_LOWER="$(printf '%s' "$EXPECTED_SHA" | tr 'A-F' 'a-f')"
ACTUAL_LOWER="$(printf '%s' "$ACTUAL_SHA" | tr 'A-F' 'a-f')"
if [ "$ACTUAL_LOWER" != "$EXPECTED_LOWER" ]; then
  die "SHA-256 mismatch for ${ARCHIVE_NAME}: expected ${EXPECTED_LOWER}, got ${ACTUAL_LOWER}"
fi
printf 'Verified SHA-256: %s\n' "$ACTUAL_LOWER"

mkdir -p "${TMPDIR_STAGE}/extract"
tar -xzf "${TMPDIR_STAGE}/${ARCHIVE_NAME}" -C "${TMPDIR_STAGE}/extract"

SRC_VERSO="${TMPDIR_STAGE}/extract/${ARCHIVE_DIR}/verso"
SRC_WORKER="${TMPDIR_STAGE}/extract/${ARCHIVE_DIR}/verso-worker"
[ -f "$SRC_VERSO" ] && [ ! -L "$SRC_VERSO" ] || die "archive missing regular binary '${ARCHIVE_DIR}/verso'"
[ -f "$SRC_WORKER" ] && [ ! -L "$SRC_WORKER" ] || die "archive missing regular binary '${ARCHIVE_DIR}/verso-worker'"

mkdir -p "$INSTALL_DIR"

# Atomic sibling copy + chmod + rename so running binaries are never truncated in-place.
TMP_VERSO="${INSTALL_DIR}/.verso.tmp.$$"
TMP_WORKER="${INSTALL_DIR}/.verso-worker.tmp.$$"
cp "$SRC_VERSO" "$TMP_VERSO"
cp "$SRC_WORKER" "$TMP_WORKER"
chmod 0755 "$TMP_VERSO" "$TMP_WORKER"
mv -f "$TMP_VERSO" "${INSTALL_DIR}/verso"
mv -f "$TMP_WORKER" "${INSTALL_DIR}/verso-worker"

printf 'Installed %s and verso-worker into %s\n' "$("${INSTALL_DIR}/verso" --version)" "$INSTALL_DIR"

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*)
    ;;
  *)
    printf '\nAdd %s to your PATH:\n' "$INSTALL_DIR"
    printf '  export PATH="%s:$PATH"\n' "$INSTALL_DIR"
    ;;
esac

printf '\nNext steps:\n'
printf '  verso info\n'
printf '  verso run -d . -D -- /bin/sh -c '\''echo hello-verso > note.txt'\''\n'
if [ "$MICROVM" = "1" ]; then
  printf '  verso vm init --download --version %s   # install verified Tier-2 MicroVM guest assets\n' "$VERSION"
fi
