#!/usr/bin/env bun
/**
 * TypeScript (Bun) Example: 32-Sandbox Parallel LLM Best-of-N Tournament over `verso rpc`
 *
 * Zero npm dependencies — uses pure Bun (`Bun.spawn`) to multiplex concurrent JSONL RPC calls
 * against a single `verso rpc` daemon:
 *   1. Creates a starter demo repository on disk with a buggy module + test suite.
 *   2. Pins the repo once via `create`, then forks 32 isolated copy-on-write sandboxes.
 *   3. Dispatches 32 concurrent LLM candidate patches (swap `proposePatchWithLlm()` for an
 *      OpenAI / Anthropic / local Ollama `fetch()` call, or pass `secrets` into `create`!).
 *   4. Runs isolated tests inside every sandbox concurrently via `bash`.
 *   5. Ranks passing candidates, inspects `diff` + `read` on the winner, and atomically merges
 *      the winning patch back into the host repository (blocking path traversal).
 *
 * Run:
 *   bun run examples/typescript-bun/swarm.ts
 *   # Optional: VERSO_BIN=./target/release/verso SANDBOX_COUNT=64 bun run examples/typescript-bun/swarm.ts
 */

import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve, sep } from "node:path";

// ---------------------------------------------------------------------------
// 1. Reusable, zero-dependency duplex JSONL RPC client for `verso rpc`
// ---------------------------------------------------------------------------

interface RpcResponse<T = unknown> {
  id: number;
  ok: boolean;
  result?: T;
  error?: string;
}

interface ExecResult {
  exit_code: number;
  timed_out: boolean;
  stdout: string;
  stderr: string;
  duration_us: number;
  truncated: boolean;
}

interface FileChange {
  path: string;
  kind: "created" | "modified" | "deleted";
  file_type: "file" | "directory" | "symlink";
  size: number;
}

class VersoRpcClient {
  private proc: ReturnType<typeof Bun.spawn>;
  private nextId = 0;
  private pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
  private closed = false;

  constructor(versoBin: string, maxConcurrent = 8) {
    this.proc = Bun.spawn([versoBin, "rpc", "--max-concurrent", String(maxConcurrent)], {
      stdin: "pipe",
      stdout: "pipe",
      stderr: "inherit",
    });
    this.pumpStdout();
  }

  private async pumpStdout() {
    const stdout = this.proc.stdout;
    if (!stdout || typeof stdout === "number") return;

    const reader = stdout.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });

        let nl: number;
        while ((nl = buffer.indexOf("\n")) !== -1) {
          const line = buffer.slice(0, nl).trim();
          buffer = buffer.slice(nl + 1);
          if (!line) continue;

          const msg = JSON.parse(line) as RpcResponse;
          const waiter = this.pending.get(msg.id);
          if (!waiter) continue;
          this.pending.delete(msg.id);

          if (msg.ok) {
            waiter.resolve(msg.result);
          } else {
            waiter.reject(new Error(msg.error ?? "unknown verso rpc error"));
          }
        }
      }
    } finally {
      this.closed = true;
      for (const [, waiter] of this.pending) {
        waiter.reject(new Error("verso rpc process closed stdout unexpectedly"));
      }
      this.pending.clear();
    }
  }

  call<T = unknown>(op: string, params: Record<string, unknown> = {}): Promise<T> {
    if (this.closed) {
      return Promise.reject(new Error("verso rpc client is closed"));
    }
    const id = ++this.nextId;
    const payload = JSON.stringify({ id, op, ...params }) + "\n";

    return new Promise<T>((res, rej) => {
      this.pending.set(id, {
        resolve: res as (v: unknown) => void,
        reject: rej,
      });
      const stdin = this.proc.stdin;
      if (!stdin || typeof stdin === "number") {
        this.pending.delete(id);
        rej(new Error("verso rpc stdin unavailable"));
        return;
      }
      stdin.write(payload);
      stdin.flush();
    });
  }

  async close(): Promise<void> {
    const stdin = this.proc.stdin;
    if (stdin && typeof stdin !== "number") {
      await stdin.end();
    }
    await this.proc.exited;
  }
}

// ---------------------------------------------------------------------------
// 2. Demo repository + simulated LLM patch generator
// ---------------------------------------------------------------------------

function findVersoBin(): string {
  if (process.env.VERSO_BIN) return process.env.VERSO_BIN;
  const repoRelease = resolve(import.meta.dir, "../../target/release/verso");
  if (existsSync(repoRelease)) return repoRelease;
  const repoDebug = resolve(import.meta.dir, "../../target/debug/verso");
  if (existsSync(repoDebug)) return repoDebug;
  return "verso";
}

function createDemoRepo(): string {
  const dir = mkdtempSync(join(tmpdir(), "verso-bun-demo-"));

  // A small Python/POSIX utility with an intentional off-by-one bug in slugify().
  writeFileSync(
    join(dir, "slugify.py"),
    [
      "import re, sys",
      "",
      "def slugify(text: str) -> str:",
      '    # BUG: strips hyphens instead of collapsing whitespace into hyphens!',
      '    cleaned = re.sub(r"[^a-zA-Z0-9]+", "", text.strip().lower())',
      "    return cleaned",
      "",
      'if __name__ == "__main__":',
      "    print(slugify(sys.argv[1]))",
      "",
    ].join("\n"),
  );

  writeFileSync(
    join(dir, "test_slugify.py"),
    [
      "from slugify import slugify",
      "",
      "cases = [",
      '    ("Hello, World!", "hello-world"),',
      '    ("  Verso   MicroVM -- Tier 2!  ", "verso-microvm-tier-2"),',
      '    ("Rust 2024_edition", "rust-2024-edition"),',
      "]",
      "for raw, expected in cases:",
      "    got = slugify(raw)",
      '    assert got == expected, f"slugify({raw!r}) = {got!r}, expected {expected!r}"',
      'print(f"PASS: all {len(cases)} slugify test cases succeeded")',
      "",
    ].join("\n"),
  );

  return dir;
}

interface CandidatePatch {
  model: string;
  oldText: string;
  newText: string;
  extraNote?: string;
}

/**
 * Simulates N parallel LLM agent patch proposals.
 * In production, replace with `await fetch("https://api.openai.com/v1/responses", ...)`
 * or run your coding agent inside the sandbox using `secrets` + `$VERSO_HTTPS_GATEWAY`.
 */
function proposePatchWithLlm(idx: number): CandidatePatch {
  const buggyLine = '    cleaned = re.sub(r"[^a-zA-Z0-9]+", "", text.strip().lower())';

  if (idx === 17) {
    // Clean, minimal winning fix (also normalizes underscores and trims edge hyphens)
    return {
      model: "agent-candidate-clean",
      oldText: buggyLine,
      newText: '    cleaned = re.sub(r"[^a-z0-9]+", "-", text.strip().lower()).strip("-")',
    };
  }
  if (idx === 23) {
    // Also passes, but noisier (adds an extra changelog file)
    return {
      model: "agent-candidate-verbose",
      oldText: buggyLine,
      newText: '    cleaned = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")',
      extraNote: "Verbose agent added an unnecessary note file\n",
    };
  }
  if (idx % 3 === 0) {
    // Forgot `.strip("-")` -> fails leading/trailing punctuation test
    return {
      model: "agent-candidate-edge-bug",
      oldText: buggyLine,
      newText: '    cleaned = re.sub(r"[^a-z0-9]+", "-", text.strip().lower())',
    };
  }
  // Forgot underscores -> fails `Rust 2024_edition`
  return {
    model: "agent-candidate-underscore-bug",
    oldText: buggyLine,
    newText: '    cleaned = re.sub(r"[^a-z0-9_]+", "-", text.strip().lower()).strip("-")',
  };
}

/**
 * Safely apply a sandbox's verified diff back to the host directory.
 * Rejects path traversal (`..` or absolute paths) before touching disk.
 */
async function mergeSandboxDiffToHost(
  client: VersoRpcClient,
  sandboxId: string,
  hostDir: string,
): Promise<FileChange[]> {
  const changes = await client.call<FileChange[]>("diff", { sandbox_id: sandboxId });
  const root = resolve(hostDir);

  for (const ch of changes) {
    const dest = resolve(root, ch.path);
    if (!dest.startsWith(root + sep)) {
      throw new Error(`Refusing unsafe merge path outside repo: ${ch.path}`);
    }
    if (ch.kind === "deleted") {
      rmSync(dest, { force: true });
    } else if (ch.file_type === "directory") {
      mkdirSync(dest, { recursive: true });
    } else if (ch.file_type === "file") {
      const { content } = await client.call<{ content: string }>("read", {
        sandbox_id: sandboxId,
        path: ch.path,
      });
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(dest, content, "utf8");
    }
  }
  return changes;
}

// ---------------------------------------------------------------------------
// 3. Main Orchestrator
// ---------------------------------------------------------------------------

async function main() {
  const sandboxCount = Number(process.env.SANDBOX_COUNT ?? "32");
  const versoBin = findVersoBin();
  const repoDir = createDemoRepo();
  const started = performance.now();

  console.log(`Verso binary : ${versoBin}`);
  console.log(`Demo repo    : ${repoDir}`);
  console.log(`Tournament N : ${sandboxCount} isolated sandboxes`);

  const client = new VersoRpcClient(versoBin, 8);

  try {
    // Pin host repository ONCE into a clean base sandbox.
    const { sandbox_id: baseId } = await client.call<{ sandbox_id: string }>("create", {
      base_dir: repoDir,
      timeout_ms: 10_000,
    });

    // Fork N copy-on-write sandboxes in parallel!
    const forkStart = performance.now();
    const sandboxIds = await Promise.all(
      Array.from({ length: sandboxCount }, async () => {
        const res = await client.call<{ sandbox_id: string }>("fork", { sandbox_id: baseId });
        return res.sandbox_id;
      }),
    );
    console.log(
      `Forked ${sandboxIds.length} sandboxes in ${(performance.now() - forkStart).toFixed(1)} ms`,
    );

    // Run all N candidate LLM patches + isolated tests concurrently!
    const evalStart = performance.now();
    const results = await Promise.all(
      sandboxIds.map(async (sandboxId, idx) => {
        const patch = proposePatchWithLlm(idx);

        await client.call("edit", {
          sandbox_id: sandboxId,
          path: "slugify.py",
          old_text: patch.oldText,
          new_text: patch.newText,
        });
        if (patch.extraNote) {
          await client.call("write", {
            sandbox_id: sandboxId,
            path: "AGENT_NOTES.md",
            content: patch.extraNote,
          });
        }

        const exec = await client.call<ExecResult>("bash", {
          sandbox_id: sandboxId,
          command: "python3 -B test_slugify.py",
        });

        const diff = exec.exit_code === 0
          ? await client.call<FileChange[]>("diff", { sandbox_id: sandboxId })
          : [];

        return { idx, sandboxId, model: patch.model, exec, diff };
      }),
    );
    console.log(
      `Evaluated all ${results.length} sandboxes in ${(performance.now() - evalStart).toFixed(1)} ms`,
    );

    // Pick the cleanest passing candidate (fewest changed files, smallest diff).
    const winners = results
      .filter((r) => r.exec.exit_code === 0)
      .sort((a, b) => a.diff.length - b.diff.length || a.idx - b.idx);

    console.log(`Passing candidates: ${winners.length}/${results.length}`);
    if (winners.length === 0) {
      throw new Error("No candidate patch passed the test suite!");
    }

    const best = winners[0];
    console.log(
      `Selected winner: #${best.idx} (${best.model}, ${best.sandboxId}) -> ${best.exec.stdout.trim()}`,
    );

    // Confirm host repo was NOT modified by any of the 32 sandboxes before merge.
    const hostBefore = readFileSync(join(repoDir, "slugify.py"), "utf8");
    if (!hostBefore.includes('"", text.strip()')) {
      throw new Error("Host repo should still have original buggy code before merge!");
    }

    // Merge ONLY the winning sandbox's diff back to the host repo.
    const applied = await mergeSandboxDiffToHost(client, best.sandboxId, repoDir);
    console.log(`Merged ${applied.length} file(s) back to host:`, applied.map((c) => c.path));

    // Verify the merged host repo passes tests directly.
    const hostVerify = Bun.spawnSync(["python3", "-B", "test_slugify.py"], { cwd: repoDir });
    if (hostVerify.exitCode !== 0) {
      throw new Error(`Host verification failed: ${hostVerify.stderr.toString()}`);
    }
    console.log(`Host verification: ${hostVerify.stdout.toString().trim()}`);

    const stats = await client.call<Record<string, number>>("stats");
    console.log(
      `Done in ${(performance.now() - started).toFixed(1)} ms | ` +
        `total_sandboxes_created=${stats.total_sandboxes_created}, total_execs=${stats.total_execs}`,
    );

    // Destroy all sandboxes cleanly.
    await Promise.all([
      client.call("destroy", { sandbox_id: baseId }),
      ...sandboxIds.map((id) => client.call("destroy", { sandbox_id: id })),
    ]);
  } finally {
    await client.close();
    rmSync(repoDir, { recursive: true, force: true });
  }
}

await main();
