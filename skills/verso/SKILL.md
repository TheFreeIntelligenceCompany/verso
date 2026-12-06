---
name: verso
description: Run commands, tests, dev servers, and multi-turn coding tasks inside ultra-fast, kernel-confined Copy-on-Write sandboxes using Verso (`verso run`, `verso rpc`, `verso mcp`, `verso vm`). Use when executing untrusted code, isolating builds/tests over a repo without mutating host files, injecting API secrets without exposing them to the sandbox, streaming live output, running persistent background/PTY sessions, or checkpointing and resuming sandboxes across restarts.
license: MIT
compatibility: macOS (Seatbelt + NFSv3), Linux (Landlock + Seccomp + namespaces + OverlayFS + cgroup v2), Windows (AppContainer + Job Objects); requires the `verso` binary on PATH.
metadata:
  version: "0.1.2"
  repository: "https://github.com/TheFreeIntelligenceCompany/verso"
---

# Verso Sandbox Engine

Verso runs commands and long-lived task containers inside kernel-confined Copy-on-Write (CoW) sandboxes layered over a host directory. Host files are never modified unless you explicitly commit changes (`-c`/`--commit`, RPC `commit`, or MCP `sandbox_commit` with `--allow-commit`).

## Quick Check & Discovery

Run these first if you are unsure what is available on this machine:

```bash
verso info -j          # OS backend, concurrency cap, NFSv3/OverlayFS, MicroVM readiness
verso profiles -j      # Built-in toolchain/egress presets resolved for this host
verso run --help       # Full one-shot CLI flags, exit codes, and examples
verso rpc --help       # Full 26-op JSONL RPC protocol + streaming event envelope
verso mcp --help       # Full 23/24-tool MCP stdio server flags & safety boundaries
```

## Choosing the Right Interface

| Need | Use | Why |
|---|---|---|
| One-shot confined command / test run | `verso run -d . ... -- <CMD>` | Simplest CLI; supports `--stream`, `-D` diff, `-c` commit, `-j` JSON |
| Multi-turn agent / live streaming / interactive PTY / background servers | `verso rpc` | Duplex JSONL stdio with 26 ops, live `stdout`/`stderr`/`exit` events, lock-free session control, checkpoints |
| Native MCP client (Claude Code, Cursor, Codex, etc.) | `verso mcp -d .` | Zero-dependency JSON-RPC 2.0 MCP server exposing 23 tools (24 with `--allow-commit`) |
| Hardware-virtualized Linux VM isolation | `--tier microvm` (`verso vm status`) | Opt-in Tier-2 MicroVM (requires building with `--features microvm`) |

## Core `verso run` Patterns

### 1. Safe dry-run over the current repository with diff
```bash
verso run -d . -D -- /bin/sh -c 'git status --short && echo ok > note.txt'
```

### 2. Long-running build/test with live output and lifted CPU/wall caps
Defaults are strict (`-t 30s`, `--cpu-secs 60`, `-m 512`, `--max-pids 64`, `--max-output 2097152`). Raise them explicitly for heavy builds:
```bash
verso run -d . -p rust --stream --cpu-secs 0 -t 10m -m 2048 -- cargo test --offline
```

### 3. Opt-in local dev preview server (macOS Seatbelt)
Inbound binding is denied by default. Allow a single localhost port (still blocks `0.0.0.0` and internet):
```bash
verso run -d . -p node --allow-port 3000 -t 5m -- node server.js
```

### 4. Zero-exposure secret injection
Real credentials stay on the host and are substituted only in credential headers when host and optional `/path/` prefix match:
```bash
verso run -d . -p rust,typo -s ANTHROPIC_API_KEY@api.anthropic.com/v1/ -D -- typo -p "fix tests"
```

### 5. Structured JSON output & exit codes
Pass `-j`/`--json` for machine-readable `{exit_code, stdout, stderr, diff, committed, limit_exceeded?}`:
- `0..255`: child exit code
- `124`: wall-clock timeout exceeded
- `137`: killed by memory or PID watchdog (`limit_exceeded` populated in `-j` JSON)

## Security & Platform Guardrails (Do Not Guess)

- **Commit is fail-closed**: `verso run` never touches `--dir` without `-c`/`--commit` (and exit code `0`); `verso rpc` and `verso mcp` reject `commit` unless started with `--allow-commit`.
- **Deferred-exec paths**: writing `.git/config`, `.git/hooks/*`, `.vscode/*`, `.envrc`, etc. is blocked by default. Opt in inside a sandbox only when needed (`--allow-deferred-exec` / `"allow_deferred_exec_paths": true`).
- **MCP secrets boundary**: `verso mcp` intentionally rejects raw `secrets` on `sandbox_create` and `sandbox_resume` so untrusted MCP clients cannot probe host env vars. Use `verso run -s` or `verso rpc` when host-side secret injection is required.
- **Checkpoint/resume fails closed**: `checkpoint` never writes secrets to disk, and `resume` strips saved `env` plus privileged grants (`allow_pty`, `allow_loopback_bind`, `allowed_bind_ports`, `allow_deferred_exec_paths`, `read_only_paths`, `allow_private_ips`).
- **Platform notes**:
  - `allow_loopback_bind` / `allowed_bind_ports`: macOS Seatbelt only (fails closed on Linux/MicroVM).
  - `spawn` / `sandbox_spawn` persistent sessions and `allow_pty`: Unix `native_kernel` only.
  - `max_pids` cap: `1..=4096`.
  - MicroVM vsock sync limits: default `64 MiB` / `8,192` entries; raise via `VERSO_VM_MAX_SYNC_BYTES` (up to `512 MiB`) and `VERSO_VM_MAX_SYNC_ENTRIES` (up to `65,536`). Use `./scripts/build-vm-dev-rootfs.sh` + `VERSO_VM_ROOTFS` for an ext4 dev image with `git`, `node`, `python3`, `ripgrep`, and `curl`.

## Detailed Protocol & Tool Reference

For the exact JSONL RPC request/response/streaming-event envelopes, all 26 RPC operations, all 23/24 MCP tools, and copy-pasteable wire examples, read [references/rpc-and-mcp.md](references/rpc-and-mcp.md).
