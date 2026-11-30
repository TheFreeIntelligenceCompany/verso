# Verso Examples

Four self-contained, zero-external-dependency examples showing real LLM coding-agent workflows using Verso — spanning **Rust**, **TypeScript (Bun)**, **Go**, and **Python**.

Every example builds a temporary starter repository, spins up dozens of isolated copy-on-write sandboxes, edits and tests code concurrently, merges the verified changes safely back to the host repository, and cleans up after itself.

> **Prerequisite:** Build `verso` and `verso-worker` once from the repository root:
> ```sh
> cargo build --release
> ```

---

## Example Matrix

| Example | Language / Interface | Sandboxes | Pattern Demonstrated | Run Command |
|---|---|---:|---|---|
| [parallel_agent_swarm.rs](../crates/verso-runtime/examples/parallel_agent_swarm.rs) | **Rust** (embedded `verso-runtime`) | **64** | 32 sharded refactors + 32 Best-of-N bug-fix candidates, O(1) `snapshot`/`restore` retry, blocked `.git/hooks` poison attempt, integration verification, and `Sandbox::commit_to_host()` | `cargo run --release -p verso-runtime --example parallel_agent_swarm` |
| [typescript-bun/swarm.ts](typescript-bun/swarm.ts) | **TypeScript / Bun** (`verso rpc`) | **32** | Reusable typed duplex JSONL `VersoRpcClient`, Best-of-N LLM patch tournament (offline/deterministic), diff ranking, and path-safe host merge | `bun run examples/typescript-bun/swarm.ts` |
| [typescript-bun/live_llm_tournament.ts](typescript-bun/live_llm_tournament.ts) | **TypeScript / Bun + Live LLM** (`verso rpc`) | **6** | **Real live LLM** (`OPENAI_API_KEY` or authenticated `typo -p`) racing 6 different parser architectures (`ast-safe-walker`, `recursive-descent`, `pratt-parser`, `shunting-yard`, `minimal-ast`, `strict-hardened`) in parallel air-gapped Verso sandboxes, benchmarking & merging the fastest passing winner | `bun run examples/typescript-bun/live_llm_tournament.ts` |
| [go-swarm/main.go](go-swarm/main.go) | **Go** (`verso rpc`) | **24** | Reusable thread-safe Go `VersoClient`, 24 goroutines refactoring independent modules concurrently, conflict detection, clean integration-sandbox merge + full test suite, and safe host write-back | `(cd examples/go-swarm && go run .)` |
| [python-bus-swarm/swarm.py](python-bus-swarm/swarm.py) | **Python** (`verso rpc` + `$VERSO_BUS_URL`) | **16** | 8 parallel `(Coder, Reviewer)` pairs coordinating live over `$VERSO_BUS_URL` long-poll rooms with host-stamped `from` identities + zero-exposure `secrets` verification (`VERSO_SECRET_*` placeholder only), followed by integration merge | `python3 examples/python-bus-swarm/swarm.py` |

---

## Plugging In a Real LLM

Each example isolates the "propose a code edit" step so you can drop in your preferred LLM provider in one place:

- **Host-driven LLM calls (TypeScript / Go / Rust / Python):** Call OpenAI, Anthropic, Gemini, or local Ollama from the orchestrator process and apply the returned edits via `edit` / `write` (or `sb.edit_file` / `sb.write_file`) before verifying with `bash`.
- **In-sandbox autonomous coding agents (`typo`, Claude Code, Codex, etc.):** Pass `secrets: [{ env_var: "OPENAI_API_KEY", host: "api.openai.com", path_prefix: "/v1" }]` when calling `create` (or `--secret` on `verso run`). The agent inside the sandbox talks to `$VERSO_HTTPS_GATEWAY/api.openai.com/v1/...` using the placeholder env var — the real API key never leaves the host!
