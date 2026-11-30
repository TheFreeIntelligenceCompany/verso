#!/usr/bin/env bun
/**
 * Real-LLM Example (TypeScript / Bun): Parallel Best-of-N Code Tournament in Verso Sandboxes
 *
 * Uses a REAL live LLM to generate N independent implementations of a safe mathematical
 * expression evaluator (`expr_eval.py`), tests every LLM output simultaneously inside
 * isolated, air-gapped Verso copy-on-write sandboxes, ranks all passing candidates, and
 * merges ONLY the winning verified code back to the host repository.
 *
 * Supported LLM backends (auto-detected in order):
 *   1. `OPENAI_API_KEY` (or `OPENAI_BASE_URL` + `OPENAI_MODEL`, default `gpt-4o-mini`)
 *   2. `typo` CLI (`typo -p --no-session --no-tools`, using your existing `~/.typo` auth)
 *
 * Run from repository root:
 *   bun run examples/typescript-bun/live_llm_tournament.ts
 *   # Optional: CANDIDATES=6 bun run examples/typescript-bun/live_llm_tournament.ts
 */

import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve, sep } from "node:path";

// ---------------------------------------------------------------------------
// 1. Duplex JSONL RPC client for `verso rpc`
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
          if (msg.ok) waiter.resolve(msg.result);
          else waiter.reject(new Error(msg.error ?? "unknown verso rpc error"));
        }
      }
    } finally {
      for (const [, w] of this.pending) w.reject(new Error("verso rpc closed"));
      this.pending.clear();
    }
  }

  call<T = unknown>(op: string, params: Record<string, unknown> = {}): Promise<T> {
    const id = ++this.nextId;
    return new Promise<T>((res, rej) => {
      this.pending.set(id, { resolve: res as (v: unknown) => void, reject: rej });
      const stdin = this.proc.stdin;
      if (!stdin || typeof stdin === "number") {
        this.pending.delete(id);
        rej(new Error("stdin unavailable"));
        return;
      }
      stdin.write(JSON.stringify({ id, op, ...params }) + "\n");
      stdin.flush();
    });
  }

  async close(): Promise<void> {
    const stdin = this.proc.stdin;
    if (stdin && typeof stdin !== "number") await stdin.end();
    await this.proc.exited;
  }
}

// ---------------------------------------------------------------------------
// 2. Real LLM Driver (`OPENAI_API_KEY` or local `typo -p`)
// ---------------------------------------------------------------------------

function detectLlmBackend(): "openai" | "typo" {
  if (process.env.LLM_BACKEND === "typo") return "typo";
  if (process.env.OPENAI_API_KEY) return "openai";
  if (Bun.which("typo")) return "typo";
  throw new Error(
    "No LLM backend found! Set OPENAI_API_KEY (or install/auth `typo`) and re-run.",
  );
}

function extractPythonCode(raw: string): string {
  const fenced = raw.match(/```(?:python|py)?\s*\n([\s\S]*?)```/i);
  if (fenced) return fenced[1].trim() + "\n";
  return raw.trim() + "\n";
}

async function callRealLlm(backend: "openai" | "typo", prompt: string): Promise<string> {
  if (backend === "openai") {
    const baseUrl = (process.env.OPENAI_BASE_URL ?? "https://api.openai.com/v1").replace(/\/$/, "");
    const model = process.env.OPENAI_MODEL ?? "gpt-4o-mini";
    const resp = await fetch(`${baseUrl}/chat/completions`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${process.env.OPENAI_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        model,
        temperature: 0.7,
        messages: [
          {
            role: "system",
            content:
              "You are a senior Python engineer. Return ONLY valid Python source code for expr_eval.py (no prose).",
          },
          { role: "user", content: prompt },
        ],
      }),
    });
    if (!resp.ok) {
      throw new Error(`OpenAI API HTTP ${resp.status}: ${await resp.text()}`);
    }
    const data = (await resp.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    return extractPythonCode(data.choices?.[0]?.message?.content ?? "");
  }

  // Use authenticated local `typo -p` in non-interactive, tool-less print mode
  const proc = Bun.spawn(
    [
      "typo",
      "-p",
      "--no-session",
      "--no-tools",
      "--no-context-files",
      "--no-extensions",
      "--no-skills",
      "--no-prompt-templates",
      "--offline",
      "--thinking",
      "off",
      prompt,
    ],
    { stdout: "pipe", stderr: "pipe" },
  );
  const [stdout, stderr, code] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);
  if (code !== 0) {
    throw new Error(`typo -p failed (exit ${code}): ${stderr.trim()}`);
  }
  return extractPythonCode(stdout);
}

// ---------------------------------------------------------------------------
// 3. Real Non-Trivial Starter Repo & Adversarial Test Suite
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
  const dir = mkdtempSync(join(tmpdir(), "verso-live-llm-"));

  // Starter buggy stub
  writeFileSync(
    join(dir, "expr_eval.py"),
    [
      '"""Safe mathematical expression evaluator (no eval/exec allowed)."""',
      "",
      "def safe_eval(expr: str) -> float:",
      '    raise NotImplementedError("TODO: implement safe_eval")',
      "",
    ].join("\n"),
  );

  // Comprehensive correctness + edge-case + security + speed test suite
  writeFileSync(
    join(dir, "test_expr_eval.py"),
    `import math, time
from expr_eval import safe_eval

# 1. Core precedence & associativity
assert safe_eval("2 + 3 * 4") == 14
assert safe_eval("(2 + 3) * 4") == 20
assert safe_eval("10 - 3 - 2") == 5
assert safe_eval("2 ** 3 ** 2") == 512, "exponentiation must be right-associative!"
assert safe_eval("-3 ** 2") == -9, "unary minus binds looser than **"
assert safe_eval("(-3) ** 2") == 9
assert safe_eval("--5 + +3") == 8
assert safe_eval("17 // 5") == 3
assert safe_eval("17 % 5") == 2
assert math.isclose(safe_eval("1.5e2 + 0.5 / 2"), 150.25)
assert math.isclose(safe_eval("((10 + 2) * (3 - 1)) / 4"), 6.0)

# 2. Must reject unsafe code injection, syntax errors, div-by-zero, and exponent DoS
bad_inputs = [
    "__import__('os').system('echo pwned')",
    "open('/etc/passwd').read()",
    "1 / 0",
    "1 // 0",
    "1 % 0",
    "2 ** 1000000",   # CPU/memory DoS exponent guard!
    "",
    "   ",
    "2 + * 3",
    "foo + 1",
    "[1, 2, 3]",
]
for bad in bad_inputs:
    try:
        val = safe_eval(bad)
    except (ValueError, ZeroDivisionError, SyntaxError, OverflowError):
        continue
    raise AssertionError(f"Expected error for unsafe/invalid input {bad!r}, got {val!r}")

# 3. Verify implementation does NOT call Python's built-in eval() or exec()
src = open("expr_eval.py", encoding="utf-8").read()
for forbidden in ("eval(", "exec(", "__import__"):
    if forbidden in src and "safe_eval(" not in src.replace(forbidden, ""):
        pass
import ast
tree = ast.parse(src)
for node in ast.walk(tree):
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        if node.func.id in ("eval", "exec", "compile", "__import__"):
            raise AssertionError(f"Forbidden call to {node.func.id}() in expr_eval.py!")

# 4. Micro-benchmark (300 expressions)
t0 = time.perf_counter()
for _ in range(300):
    assert safe_eval("((12.5 + 3.5) * 2 ** 3 - 10) / 5 + 7 % 4") == 26.6
bench_ms = (time.perf_counter() - t0) * 1000.0
print(f"PASS bench_ms={bench_ms:.2f}")
`,
  );

  return dir;
}

const STRATEGIES = [
  {
    name: "ast-safe-walker",
    hint: "Implement safe_eval(expr: str) using Python's `ast.parse(..., mode='eval')` with an explicit whitelist of AST node types (Expression, BinOp, UnaryOp, Constant).",
  },
  {
    name: "recursive-descent",
    hint: "Implement safe_eval(expr: str) from scratch using a hand-written tokenizer + recursive-descent parser (no `ast` module).",
  },
  {
    name: "pratt-parser",
    hint: "Implement safe_eval(expr: str) from scratch using a clean Pratt (top-down operator precedence) parser.",
  },
  {
    name: "shunting-yard",
    hint: "Implement safe_eval(expr: str) using a tokenizer + Dijkstra's shunting-yard algorithm (handling unary +/- and right-associative **).",
  },
  {
    name: "minimal-ast",
    hint: "Implement the shortest, cleanest, zero-bloat safe_eval(expr: str) using `ast.parse(..., mode='eval')` and `operator` dispatch tables.",
  },
  {
    name: "strict-hardened",
    hint: "Implement a defense-in-depth safe_eval(expr: str) that enforces max input length, max AST depth, and strict exponent/magnitude bounds before computing.",
  },
];

function buildPrompt(strategyHint: string, testCode: string): string {
  return [
    "Write a complete, standalone Python module `expr_eval.py` defining `safe_eval(expr: str) -> int | float`.",
    `Approach: ${strategyHint}`,
    "Requirements:",
    "- Support +, -, *, /, //, %, ** (right-associative, higher precedence than unary -), unary +/-, parentheses, ints, floats, and scientific notation.",
    "- NEVER call eval(), exec(), compile(), or __import__().",
    "- Raise ValueError or ZeroDivisionError on invalid syntax, unknown names, division/mod by zero, empty strings, or huge exponents (e.g. abs(exp) > 1000).",
    "- Output ONLY the raw Python code for `expr_eval.py` inside a single ```python code block. No explanation.",
    "",
    "Reference test suite it must pass:",
    "```python",
    testCode,
    "```",
  ].join("\n");
}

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
      throw new Error(`Unsafe merge path: ${ch.path}`);
    }
    if (ch.kind === "deleted") rmSync(dest, { force: true });
    else if (ch.file_type === "directory") mkdirSync(dest, { recursive: true });
    else if (ch.file_type === "file") {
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
// 4. Main: Fan out N real LLM calls -> test in N isolated Verso sandboxes -> merge winner
// ---------------------------------------------------------------------------

async function main() {
  const backend = detectLlmBackend();
  const count = Math.min(Number(process.env.CANDIDATES ?? "6"), STRATEGIES.length);
  const strategies = STRATEGIES.slice(0, count);
  const versoBin = findVersoBin();
  const repoDir = createDemoRepo();
  const testCode = readFileSync(join(repoDir, "test_expr_eval.py"), "utf8");
  const totalStart = performance.now();

  console.log(`LLM backend  : ${backend}`);
  console.log(`Verso binary : ${versoBin}`);
  console.log(`Demo repo    : ${repoDir}`);
  console.log(`Tournament   : ${count} live LLM candidates racing in isolated Verso sandboxes\n`);

  const client = new VersoRpcClient(versoBin, 8);

  try {
    // 1. Pin host repo ONCE & fork N isolated air-gapped sandboxes.
    const { sandbox_id: baseId } = await client.call<{ sandbox_id: string }>("create", {
      base_dir: repoDir,
      timeout_ms: 5_000,
    });
    const forkStart = performance.now();
    const sandboxIds = await Promise.all(
      strategies.map(async () => {
        const { sandbox_id } = await client.call<{ sandbox_id: string }>("fork", {
          sandbox_id: baseId,
        });
        return sandbox_id;
      }),
    );
    console.log(
      `Forked ${sandboxIds.length} air-gapped Verso sandboxes in ${(performance.now() - forkStart).toFixed(2)} ms`,
    );

    // 2. Call the REAL LLM in parallel for all N strategies, write each into its own sandbox,
    //    and execute the adversarial test suite inside Verso kernel confinement!
    console.log(`Querying live LLM (${backend}) for ${count} independent implementations in parallel...`);
    const results = await Promise.all(
      strategies.map(async (strat, i) => {
        const sbId = sandboxIds[i];
        const llmStart = performance.now();
        let code = "";
        let llmMs = 0;

        try {
          code = await callRealLlm(backend, buildPrompt(strat.hint, testCode));
          llmMs = performance.now() - llmStart;
        } catch (err) {
          return {
            name: strat.name,
            sbId,
            passed: false,
            llmMs: performance.now() - llmStart,
            benchMs: Infinity,
            lines: 0,
            summary: `LLM error: ${(err as Error).message}`,
          };
        }

        // Write untrusted LLM code directly into this candidate's isolated VFS
        await client.call("write", {
          sandbox_id: sbId,
          path: "expr_eval.py",
          content: code,
        });

        // Execute adversarial tests inside kernel-confined, air-gapped sandbox!
        const exec = await client.call<ExecResult>("bash", {
          sandbox_id: sbId,
          command: "python3 -B test_expr_eval.py",
        });

        const lines = code.trim().split("\n").length;
        const m = exec.stdout.match(/bench_ms=([0-9.]+)/);
        const benchMs = m ? Number(m[1]) : Infinity;
        const passed = exec.exit_code === 0 && !exec.timed_out;
        const summary = passed
          ? `PASS (${lines} LOC, bench=${benchMs.toFixed(2)} ms, sandbox_exec=${(exec.duration_us / 1000).toFixed(1)} ms)`
          : `FAIL (exit=${exec.exit_code}): ${(exec.stderr || exec.stdout).trim().split("\n").pop()}`;

        return { name: strat.name, sbId, passed, llmMs, benchMs, lines, summary };
      }),
    );

    // 3. Print live tournament scoreboard!
    console.log("\n=== Live LLM Tournament Scoreboard ===");
    for (const r of results) {
      const icon = r.passed ? "✅" : "❌";
      console.log(
        `  ${icon} ${r.name.padEnd(18)} [${r.sbId}] llm=${(r.llmMs / 1000).toFixed(2)}s | ${r.summary}`,
      );
    }

    const winners = results
      .filter((r) => r.passed)
      .sort((a, b) => a.benchMs - b.benchMs || a.lines - b.lines);

    if (winners.length === 0) {
      throw new Error("All live LLM candidates failed the test suite!");
    }

    const best = winners[0];
    console.log(
      `\n🏆 Winner: ${best.name} (${best.sbId}) — fastest passing implementation (${best.benchMs.toFixed(2)} ms, ${best.lines} LOC)`,
    );

    // 4. Confirm host repo is still untouched before merging!
    const hostBefore = readFileSync(join(repoDir, "expr_eval.py"), "utf8");
    if (!hostBefore.includes("NotImplementedError")) {
      throw new Error("Host repo was unexpectedly modified before merge!");
    }

    // 5. Merge ONLY the winning sandbox's diff back to host & verify on host!
    const applied = await mergeSandboxDiffToHost(client, best.sbId, repoDir);
    console.log(`Merged ${applied.length} file(s) back to host:`, applied.map((c) => c.path));

    const hostVerify = Bun.spawnSync(["python3", "-B", "test_expr_eval.py"], { cwd: repoDir });
    if (hostVerify.exitCode !== 0) {
      throw new Error(`Host verification failed: ${hostVerify.stderr.toString()}`);
    }
    console.log(`Host verification: ${hostVerify.stdout.toString().trim()}`);

    console.log("\n--- Winning LLM-generated `expr_eval.py` (first 30 lines) ---");
    const winningCode = readFileSync(join(repoDir, "expr_eval.py"), "utf8")
      .split("\n")
      .slice(0, 30)
      .join("\n");
    console.log(winningCode);

    const stats = await client.call<Record<string, number>>("stats");
    console.log(
      `\nTotal wall time: ${((performance.now() - totalStart) / 1000).toFixed(2)}s | ` +
        `sandboxes=${stats.total_sandboxes_created}, confined_execs=${stats.total_execs}`,
    );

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
