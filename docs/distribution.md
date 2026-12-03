# Distribution & Installation Guide

Verso ships across three complementary distribution channels so developers, CI pipelines, and AI agent harnesses can install the right tier with zero build toolchain required:

1. **Direct CLI Installers & Homebrew** (`install.sh`, `install.ps1`, `brew`, `cargo binstall`, GitHub Releases)
2. **Binary-Bundled Language SDKs & Registries** (`npm` / `npx`, `PyPI` / `uvx`, Go module `sdks/go`, `crates.io`)
3. **Opt-In Prebuilt Tier 2 Hardware MicroVM Binaries** (`verso-microvm-*` — zero bloat in default Tier 1 installs)

---

## 1. Direct CLI Installers & Homebrew

### macOS (`arm64`) & Linux (`x86_64`, `aarch64`)

Install the default zero-bloat **Tier 1** binaries (`verso` and `verso-worker`) into `~/.local/bin`:

```sh
curl -fsSL https://raw.githubusercontent.com/TheFreeIntelligenceCompany/verso/main/scripts/install.sh | sh
```

Useful installer flags (pass after `sh -s --`):

```sh
# Pin a specific release tag
curl -fsSL https://raw.githubusercontent.com/TheFreeIntelligenceCompany/verso/main/scripts/install.sh \
  | sh -s -- --version v0.1.1

# Install into a custom directory
curl -fsSL https://raw.githubusercontent.com/TheFreeIntelligenceCompany/verso/main/scripts/install.sh \
  | sh -s -- --dir /usr/local/bin

# Preview resolved target, archive URL, and SHA256SUMS URL without modifying the host
curl -fsSL https://raw.githubusercontent.com/TheFreeIntelligenceCompany/verso/main/scripts/install.sh \
  | sh -s -- --dry-run
```

Every download is verified against the release's `SHA256SUMS.txt` **before extraction** and installed atomically. Non-HTTPS URLs and checksum mismatches fail closed.

### Homebrew (macOS Apple Silicon & Linux)

```sh
brew install TheFreeIntelligenceCompany/tap/verso
```

The Homebrew formula (`Formula/verso.rb`) is generated directly from the verified `SHA256SUMS.txt` on every release and attached as `verso.rb` to each GitHub Release.

### Windows (`x86_64`)

```powershell
irm https://raw.githubusercontent.com/TheFreeIntelligenceCompany/verso/main/scripts/install.ps1 | iex
```

Or with parameters:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/TheFreeIntelligenceCompany/verso/main/scripts/install.ps1))) -Version v0.1.1 -AddToPath
```

Installs `verso.exe` and `verso-worker.exe` into `%LOCALAPPDATA%\verso\bin` after verifying SHA-256 against `SHA256SUMS.txt` over TLS 1.2+.

### Cargo (`cargo binstall` / `cargo install`)

```sh
# Download prebuilt release binaries via Cargo Binstall (fast, no Rust compile)
cargo binstall verso-cli

# Or compile from crates.io / source (requires Rust 1.89+)
cargo install verso-cli
```

---

## 2. Optional Prebuilt Tier 2 Hardware MicroVM Binaries

Default `verso` builds and installers exclude `verso-vm` completely (`0` lines compiled in). When you need hardware-virtualized Linux microVMs (Apple `Virtualization.framework` on macOS Apple Silicon or Firecracker + `jailer` on Linux `/dev/kvm`) without compiling from source, install the separate opt-in **`verso-microvm`** release archive:

```sh
# 1. Install the Tier 2-enabled `verso` + `verso-worker` binaries
curl -fsSL https://raw.githubusercontent.com/TheFreeIntelligenceCompany/verso/main/scripts/install.sh \
  | sh -s -- --microvm

# 2. Download SHA-256-verified guest kernel & initramfs (outside Git in ~/.cache/verso/vm/<arch>/)
verso vm init --download

# 3. Verify and run inside a hardware-virtualized Linux microVM
verso vm status
verso run --tier microvm -d . -D -- /bin/sh -c 'uname -a && ls -la'
```

Prebuilt `verso-microvm-<TAG>-<TARGET>.tar.gz` archives are built for:
- `aarch64-apple-darwin` (macOS Apple Silicon — `Virtualization.framework`)
- `x86_64-unknown-linux-gnu` (Linux x86_64 — Firecracker + `jailer`)
- `aarch64-unknown-linux-gnu` (Linux arm64 — Firecracker + `jailer`)

See [docs/microvm.md](microvm.md) for host prerequisites, `MicroVmWarmPool`, and threat-model details.

---

## 3. Binary-Bundled Language SDKs & Registries

### TypeScript / Node / Bun (`npm`)

`@thefreeintelligencecompany/verso-sdk` uses the `esbuild`-style optional platform-package pattern (`@thefreeintelligencecompany/verso-{darwin-arm64,linux-x64,linux-arm64,win32-x64}`), so `npm install` / `bun add` automatically pulls only the native `verso` + `verso-worker` binaries for the current OS and CPU:

```sh
npm install @thefreeintelligencecompany/verso-sdk
# or
bun add @thefreeintelligencecompany/verso-sdk
```

You can also invoke the Verso CLI or MCP server directly with `npx`:

```sh
npx -y @thefreeintelligencecompany/verso-sdk info
npx -y @thefreeintelligencecompany/verso-sdk mcp -d .
```

### Python (`PyPI`)

`verso-sdk` ships PEP 427 / PEP 600 platform wheels (`macosx_11_0_arm64`, `manylinux_2_35_x86_64`, `manylinux_2_35_aarch64`, `win_amd64`) that bundle `verso` and `verso-worker` inside `verso_sdk/_bin/` with zero third-party dependencies:

```sh
pip install verso-sdk
# or run the CLI / MCP server ephemerally via uvx:
uvx --from verso-sdk verso info
uvx --from verso-sdk verso mcp -d .
```

Binary lookup order for both the TypeScript and Python SDKs:
1. Explicit `versoBin` / `verso_bin` constructor option
2. `VERSO_BIN` environment variable
3. Bundled native binary inside the installed package (`@thefreeintelligencecompany/verso-<os>-<cpu>/bin/` or `verso_sdk/_bin/`)
4. Local repo `target/release/verso` or `target/debug/verso`
5. `verso` on `PATH`

### Go (`sdks/go`)

Every GitHub Release automatically pushes the Go submodule tag `sdks/go/<TAG>` (e.g. `sdks/go/v0.1.1`):

```sh
go get github.com/TheFreeIntelligenceCompany/verso/sdks/go@v0.1.1
```

Install the `verso` binary on `PATH` (via `install.sh`, `brew`, or `install.ps1`) or point `VERSO_BIN` to it.

### Rust (`crates.io`)

All 7 workspace crates publish in topological dependency order:
1. `verso-policy`
2. `verso-sys`
3. `verso-vfs`
4. `verso-net`
5. `verso-vm` (optional Tier 2 crate)
6. `verso-runtime`
7. `verso-cli`

```toml
[dependencies]
verso-policy = "0.1"
verso-runtime = "0.1"
```

---

## 4. MCP Client & Agent Skill (`skills.sh`) Configuration

Connect Verso's built-in stdio MCP server (`verso mcp`, 23 sandbox tools — including binary I/O, persistent sessions, and disk checkpoints; host `sandbox_commit` is disabled by default unless `--allow-commit` is passed for 24 tools) to any MCP-compatible AI coding harness, or install the open Agent Skill via [`skills.sh`](https://skills.sh):

```sh
# Install the Agent Skill (skills/verso/SKILL.md)
npx skills add TheFreeIntelligenceCompany/verso
```

### Claude Code

```sh
# Using installed `verso` binary:
claude mcp add verso -- verso mcp -d .

# Or zero-install via npx:
claude mcp add verso -- npx -y @thefreeintelligencecompany/verso-sdk mcp -d .
```

### Claude Desktop / Cursor (`mcp.json` / `claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "verso": {
      "command": "verso",
      "args": ["mcp", "-d", "/absolute/path/to/your/repo"]
    }
  }
}
```

Or zero-install with `npx`:

```json
{
  "mcpServers": {
    "verso": {
      "command": "npx",
      "args": ["-y", "@thefreeintelligencecompany/verso-sdk", "mcp", "-d", "/absolute/path/to/your/repo"]
    }
  }
}
```

Or with `uvx`:

```json
{
  "mcpServers": {
    "verso": {
      "command": "uvx",
      "args": ["--from", "verso-sdk", "verso", "mcp", "-d", "/absolute/path/to/your/repo"]
    }
  }
}
```

---

## 5. Maintainer Release & Publishing Pipeline

### Automated Workflows

- [`.github/workflows/release.yml`](../.github/workflows/release.yml) — Triggered by pushing a `vX.Y.Z` tag (or manual `workflow_dispatch`):
  1. Verifies zero-bloat (`! cargo tree -p verso-cli | grep -q verso-vm`) and tag/version parity with `Cargo.toml`.
  2. Builds Tier 1 archives (`aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`) and opt-in Tier 2 `verso-microvm` archives (`aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`).
  3. Builds reproducible MicroVM guest assets (`verso-vm-assets-{aarch64,x86_64}.tar.gz`) and unified `manifest.json`.
  4. Generates `SHA256SUMS.txt` and `verso.rb` (Homebrew formula), builds & smoke-tests binary-bundled PyPI wheels and npm tarballs, publishes the GitHub Release, and tags `sdks/go/<TAG>`.
- [`.github/workflows/publish.yml`](../.github/workflows/publish.yml) — Triggered automatically on `release: [published]` (or `workflow_dispatch` with `dry_run: true`):
  - Downloads and SHA-256-verifies release archives before packaging.
  - Publishes to each configured external registry and gracefully skips any registry whose credentials are not yet configured.

### Enabling External Registry Publishing

Configure the following GitHub Actions secrets/variables on `TheFreeIntelligenceCompany/verso`:

| Registry | GitHub Setting | Notes |
|---|---|---|
| **PyPI (`verso-sdk`)** | Repo variable `ENABLE_PYPI_PUBLISH=true` (OIDC Trusted Publishing) **or** secret `PYPI_API_TOKEN` | Recommended: register `TheFreeIntelligenceCompany/verso` / `.github/workflows/publish.yml` as a PyPI Trusted Publisher. |
| **npm (`@thefreeintelligencecompany/verso-sdk`)** | Secret `NPM_TOKEN` | Requires publish access to the `@thefreeintelligencecompany` npm scope; publishes with `--access public --provenance`. |
| **crates.io (`verso-*`)** | Secret `CARGO_REGISTRY_TOKEN` | Uses `scripts/publish-crates.sh` to publish all 7 crates idempotently in topological order. |
| **Homebrew Tap (`TheFreeIntelligenceCompany/homebrew-tap`)** | Secret `HOMEBREW_TAP_TOKEN` | Fine-grained PAT with `Contents: Read and write` on `TheFreeIntelligenceCompany/homebrew-tap`. |

### Packaging Scripts Reference

- [`scripts/install.sh`](../scripts/install.sh) — POSIX `sh` installer for macOS & Linux (Tier 1 default + `--microvm` Tier 2)
- [`scripts/install.ps1`](../scripts/install.ps1) — Windows PowerShell installer with TLS 1.2+ and SHA-256 verification
- [`scripts/generate-homebrew-formula.py`](../scripts/generate-homebrew-formula.py) — Generates verified `Formula/verso.rb` from `SHA256SUMS.txt`
- [`scripts/package-pypi-wheels.py`](../scripts/package-pypi-wheels.py) — Zero-dep PEP 427 binary-bundled wheel + sdist packager
- [`scripts/package-npm.mjs`](../scripts/package-npm.mjs) — Zero-dep npm platform-package + main SDK packager
- [`scripts/publish-crates.sh`](../scripts/publish-crates.sh) — Topological, idempotent crates.io publisher for all 7 crates
