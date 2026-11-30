import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";
import { fileURLToPath } from "node:url";

const ASYNC_DISPOSE: typeof Symbol.asyncDispose = (
  Symbol.asyncDispose ?? Symbol.for("Symbol.asyncDispose")
) as typeof Symbol.asyncDispose;

const STDERR_RING_LIMIT = 8 * 1024;
const MAX_RPC_LINE_BYTES = 80 * 1024 * 1024;
const STDOUT_END_CLOSE_GRACE_MS = 2_000;
const DEFAULT_CLOSE_TIMEOUT_MS = 5_000;
const KILL_GRACE_MS = 1_000;

export type IsolationTier = "native_kernel" | "micro_vm" | "wasm";
export type FsBridgeMode = "hybrid_cow" | "virtual_mount" | "virtual_only" | "eager_cow";

export interface SecretSpec {
  envVar: string;
  host: string;
  pathPrefix?: string;
  value?: string;
}

export interface VersoClientOptions {
  versoBin?: string;
  maxConcurrent?: number;
  warmPool?: number;
  allowCommit?: boolean;
  stderr?: "pipe" | "inherit" | "ignore";
  closeTimeoutMs?: number;
}

export interface CreateOptions {
  baseDir?: string;
  tier?: IsolationTier;
  fsMode?: FsBridgeMode;
  timeoutMs?: number;
  allowedDomains?: string[];
  allowPrivateIps?: boolean;
  busChannels?: string[];
  senderId?: string;
  readOnlyPaths?: string[];
  env?: Record<string, string>;
  secrets?: SecretSpec[];
}

export interface ExecResult {
  exit_code: number;
  timed_out: boolean;
  stdout: string;
  stderr: string;
  duration_us: number;
  truncated: boolean;
}

export interface DirEntry {
  name: string;
  path: string;
  file_type: "file" | "directory" | "symlink";
  size: number;
}

export interface GrepMatch {
  path: string;
  line_number: number;
  line: string;
}

export interface FileChange {
  path: string;
  kind: "created" | "modified" | "deleted";
  file_type: "file" | "directory" | "symlink";
  size: number;
}

export interface SnapshotInfo {
  snapshot: string;
  created_at_secs: number;
}

export interface RuntimeStats {
  max_concurrent_execs: number;
  active_execs: number;
  peak_active_execs: number;
  total_sandboxes_created: number;
  active_sandboxes: number;
  total_execs: number;
  warm_pool_hits: number;
  cold_execs: number;
  total_vfs_ops: number;
  unique_blobs: number;
  deduplicated_blob_bytes: number;
}

export interface VersoErrorDetails {
  op?: string;
  rpcError?: string;
  stderr?: string;
  cause?: unknown;
}

export class VersoError extends Error {
  readonly op?: string;
  readonly rpcError?: string;
  readonly stderr?: string;

  constructor(message: string, details: VersoErrorDetails = {}) {
    super(message, details.cause !== undefined ? { cause: details.cause } : undefined);
    this.name = "VersoError";
    this.op = details.op;
    this.rpcError = details.rpcError;
    this.stderr = details.stderr;
  }
}

interface RpcResponse {
  id?: unknown;
  ok?: boolean;
  result?: unknown;
  error?: string;
}

interface PendingCall {
  op: string;
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
}

function isRegularFile(filePath: string): boolean {
  try {
    return fs.statSync(filePath).isFile();
  } catch {
    return false;
  }
}

function isExecutableFile(filePath: string): boolean {
  if (!isRegularFile(filePath)) {
    return false;
  }
  if (process.platform === "win32") {
    return true;
  }
  try {
    fs.accessSync(filePath, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function hasPathSeparator(p: string): boolean {
  return p.includes("/") || (process.platform === "win32" && p.includes("\\"));
}

function findOnPath(command: string): string | null {
  const pathEnv = process.env.PATH ?? "";
  if (!pathEnv) {
    return null;
  }
  const dirs = pathEnv.split(path.delimiter).filter(Boolean);
  const exts =
    process.platform === "win32"
      ? (process.env.PATHEXT ?? ".EXE;.CMD;.BAT;.COM")
          .split(";")
          .filter(Boolean)
      : [""];

  const hasExt = process.platform === "win32" && path.extname(command) !== "";

  for (const dir of dirs) {
    if (hasExt) {
      const candidate = path.join(dir, command);
      if (isExecutableFile(candidate)) {
        return candidate;
      }
      continue;
    }
    for (const ext of exts) {
      const candidate = path.join(dir, `${command}${ext}`);
      if (isExecutableFile(candidate)) {
        return candidate;
      }
    }
  }
  return null;
}

function resolveCandidate(raw: string, sourceLabel: string): string {
  const trimmed = raw.trim();
  if (hasPathSeparator(trimmed) || trimmed.startsWith(".")) {
    const resolved = path.resolve(trimmed);
    if (isRegularFile(resolved)) {
      return resolved;
    }
    if (process.platform === "win32" && !resolved.toLowerCase().endsWith(".exe")) {
      const withExe = `${resolved}.exe`;
      if (isRegularFile(withExe)) {
        return withExe;
      }
    }
    throw new VersoError(
      `Verso binary specified by ${sourceLabel} was not found or is not a regular file: '${trimmed}'. ` +
        `Set VERSO_BIN to a valid verso binary or build it with \`cargo build --release\`.`,
    );
  }
  const onPath = findOnPath(trimmed);
  if (onPath) {
    return onPath;
  }
  throw new VersoError(
    `Verso binary '${trimmed}' (from ${sourceLabel}) was not found on PATH. ` +
      `Set VERSO_BIN to the binary path or build it with \`cargo build --release\`.`,
  );
}

function walkAncestorsForTarget(startDir: string, relPaths: readonly string[]): string | null {
  let current = path.resolve(startDir);
  while (true) {
    for (const rel of relPaths) {
      const candidate = path.join(current, rel);
      if (isRegularFile(candidate)) {
        return candidate;
      }
    }
    const parent = path.dirname(current);
    if (parent === current) {
      break;
    }
    current = parent;
  }
  return null;
}

const PLATFORM_BINARY_PACKAGES: Record<string, string> = {
  "darwin-arm64": "@thefreeintelligencecompany/verso-darwin-arm64",
  "linux-x64": "@thefreeintelligencecompany/verso-linux-x64",
  "linux-arm64": "@thefreeintelligencecompany/verso-linux-arm64",
  "win32-x64": "@thefreeintelligencecompany/verso-win32-x64",
};

function findBundledPlatformBin(exe: string): string | null {
  const pkgName = PLATFORM_BINARY_PACKAGES[`${process.platform}-${process.arch}`];
  if (!pkgName) {
    return null;
  }
  try {
    const req = createRequire(import.meta.url);
    const pkgJsonPath = req.resolve(`${pkgName}/package.json`);
    const candidate = path.join(path.dirname(pkgJsonPath), "bin", exe);
    if (isExecutableFile(candidate)) {
      return candidate;
    }
  } catch {
    // Optional platform binary package not installed; fall through to repo/PATH lookup.
  }
  return null;
}

/**
 * Discover the `verso` binary using the standard precedence:
 * 1. Explicit `explicitBin` parameter
 * 2. `VERSO_BIN` environment variable
 * 3. Bundled optional platform npm package (`@thefreeintelligencecompany/verso-<os>-<cpu>`)
 * 4. `target/release/verso` then `target/debug/verso` walking up from CWD and SDK module location
 * 5. `verso` on `PATH`
 */
export function findVersoBin(explicitBin?: string): string {
  if (explicitBin !== undefined && explicitBin.trim() !== "") {
    return resolveCandidate(explicitBin, "explicit versoBin option");
  }

  const envBin = process.env.VERSO_BIN;
  if (envBin !== undefined && envBin.trim() !== "") {
    return resolveCandidate(envBin, "VERSO_BIN");
  }

  const exe = process.platform === "win32" ? "verso.exe" : "verso";
  const bundled = findBundledPlatformBin(exe);
  if (bundled) {
    return bundled;
  }
  const relCandidates = [
    path.join("target", "release", exe),
    path.join("target", "debug", exe),
  ] as const;

  const startDirs: string[] = [];
  try {
    startDirs.push(process.cwd());
  } catch {
    // Ignore if cwd is unavailable
  }
  try {
    const moduleDir = path.dirname(fileURLToPath(import.meta.url));
    if (!startDirs.includes(moduleDir)) {
      startDirs.push(moduleDir);
    }
  } catch {
    // Ignore if import.meta.url cannot be converted
  }

  // Prefer release over debug across all candidate roots, then fallback to debug.
  for (const rel of relCandidates) {
    for (const dir of startDirs) {
      const found = walkAncestorsForTarget(dir, [rel]);
      if (found) {
        return found;
      }
    }
  }

  const onPath = findOnPath("verso");
  if (onPath) {
    return onPath;
  }

  throw new VersoError(
    `Could not locate the \`verso\` binary. Checked VERSO_BIN, target/release/${exe}, target/debug/${exe}, and PATH. ` +
      `Build it with \`cargo build --release\` or set VERSO_BIN=/path/to/verso.`,
  );
}

class StderrRingBuffer {
  private readonly maxBytes: number;
  private chunks: Buffer[] = [];
  private totalBytes = 0;

  constructor(maxBytes: number = STDERR_RING_LIMIT) {
    this.maxBytes = maxBytes;
  }

  append(chunk: Buffer): void {
    if (chunk.length === 0) {
      return;
    }
    if (chunk.length >= this.maxBytes) {
      this.chunks = [chunk.subarray(chunk.length - this.maxBytes)];
      this.totalBytes = this.maxBytes;
      return;
    }
    this.chunks.push(chunk);
    this.totalBytes += chunk.length;
    while (this.totalBytes > this.maxBytes && this.chunks.length > 0) {
      const overflow = this.totalBytes - this.maxBytes;
      const head = this.chunks[0];
      if (head.length <= overflow) {
        this.chunks.shift();
        this.totalBytes -= head.length;
      } else {
        this.chunks[0] = head.subarray(overflow);
        this.totalBytes -= overflow;
      }
    }
  }

  toString(): string {
    if (this.chunks.length === 0) {
      return "";
    }
    return Buffer.concat(this.chunks, this.totalBytes).toString("utf8").trim();
  }
}

export class VersoClient implements AsyncDisposable {
  private readonly child: ChildProcess;
  private readonly closeTimeoutMs: number;
  private readonly stderrRing = new StderrRingBuffer(STDERR_RING_LIMIT);
  private readonly decoder = new StringDecoder("utf8");
  private readonly pending = new Map<number, PendingCall>();
  private readonly exitPromise: Promise<void>;

  private nextId = 0;
  private lineBuffer = "";
  private closing = false;
  private closed = false;
  private closePromise: Promise<void> | null = null;
  private terminationError: string | null = null;

  constructor(options: VersoClientOptions = {}) {
    const bin = findVersoBin(options.versoBin);
    const args: string[] = ["rpc"];

    if (options.maxConcurrent !== undefined) {
      if (!Number.isInteger(options.maxConcurrent) || options.maxConcurrent < 1) {
        throw new VersoError("maxConcurrent must be a positive integer");
      }
      args.push("--max-concurrent", String(options.maxConcurrent));
    }

    if (options.warmPool !== undefined) {
      if (!Number.isInteger(options.warmPool) || options.warmPool < 0) {
        throw new VersoError("warmPool must be a non-negative integer");
      }
      args.push("--warm-pool", String(options.warmPool));
    }

    if (options.allowCommit === true) {
      args.push("--allow-commit");
    }

    this.closeTimeoutMs = options.closeTimeoutMs ?? DEFAULT_CLOSE_TIMEOUT_MS;
    const stderrMode = options.stderr ?? "pipe";

    const child = spawn(bin, args, {
      stdio: ["pipe", "pipe", stderrMode],
      shell: false,
    });
    this.child = child;

    if (!child.stdin || !child.stdout) {
      child.kill();
      throw new VersoError("Failed to attach stdin/stdout pipes to verso rpc process");
    }

    // Prevent unhandled EPIPE errors from crashing the host process.
    child.stdin.on("error", () => {});

    if (child.stderr) {
      child.stderr.on("data", (chunk: Buffer | string) => {
        const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
        this.stderrRing.append(buf);
      });
      child.stderr.on("error", () => {});
    }

    child.stdout.on("data", (chunk: Buffer | string) => {
      const text = typeof chunk === "string" ? chunk : this.decoder.write(chunk);
      this.consumeStdoutText(text);
    });

    let stdoutEndTimer: ReturnType<typeof setTimeout> | null = null;
    const clearStdoutEndTimer = (): void => {
      if (stdoutEndTimer !== null) {
        clearTimeout(stdoutEndTimer);
        stdoutEndTimer = null;
      }
    };

    child.stdout.on("end", () => {
      const trailing = this.decoder.end();
      if (trailing) {
        this.consumeStdoutText(trailing);
      }
      if (this.lineBuffer.trim()) {
        this.dispatchLine(this.lineBuffer);
        this.lineBuffer = "";
      }
      if (!this.closed && stdoutEndTimer === null) {
        stdoutEndTimer = setTimeout(() => {
          stdoutEndTimer = null;
          this.failPending("verso rpc stdout closed unexpectedly");
        }, STDOUT_END_CLOSE_GRACE_MS);
        stdoutEndTimer.unref?.();
      }
    });

    child.stdout.on("error", (err: Error) => {
      this.failPending(`verso rpc stdout error: ${err.message}`);
    });

    this.exitPromise = new Promise<void>((resolve) => {
      let settled = false;
      const finish = (reason: string): void => {
        clearStdoutEndTimer();
        if (!this.terminationError) {
          this.terminationError = reason;
        }
        this.closed = true;
        this.failPending(reason);
        if (!settled) {
          settled = true;
          resolve();
        }
      };

      child.on("error", (err: Error) => {
        finish(`failed to spawn verso rpc: ${err.message}`);
      });

      child.on("close", (code: number | null, signal: NodeJS.Signals | null) => {
        const detail =
          signal !== null
            ? `verso rpc exited due to signal ${signal}`
            : `verso rpc exited with code ${code ?? "unknown"}`;
        finish(detail);
      });
    });
  }

  private consumeStdoutText(text: string): void {
    this.lineBuffer += text;
    let newlineIdx = this.lineBuffer.indexOf("\n");
    while (newlineIdx !== -1) {
      const rawLine = this.lineBuffer.slice(0, newlineIdx);
      this.lineBuffer = this.lineBuffer.slice(newlineIdx + 1);
      this.dispatchLine(rawLine);
      newlineIdx = this.lineBuffer.indexOf("\n");
    }
  }

  private dispatchLine(rawLine: string): void {
    const trimmed = rawLine.trim();
    if (!trimmed) {
      return;
    }
    let msg: RpcResponse;
    try {
      msg = JSON.parse(trimmed) as RpcResponse;
    } catch {
      return;
    }
    if (typeof msg.id !== "number") {
      return;
    }
    const waiter = this.pending.get(msg.id);
    if (!waiter) {
      return;
    }
    this.pending.delete(msg.id);
    if (msg.ok) {
      waiter.resolve(msg.result);
    } else {
      const rpcError = typeof msg.error === "string" ? msg.error : "unknown RPC error";
      waiter.reject(
        new VersoError(`verso rpc '${waiter.op}' failed: ${rpcError}`, {
          op: waiter.op,
          rpcError,
          stderr: this.capturedStderr() || undefined,
        }),
      );
    }
  }

  private capturedStderr(): string {
    return this.stderrRing.toString();
  }

  private failPending(reason: string): void {
    if (this.pending.size === 0) {
      return;
    }
    const stderr = this.capturedStderr();
    const suffix = stderr ? `\nstderr:\n${stderr}` : "";
    for (const [id, waiter] of this.pending) {
      this.pending.delete(id);
      waiter.reject(
        new VersoError(`verso rpc '${waiter.op}' aborted: ${reason}${suffix}`, {
          op: waiter.op,
          stderr: stderr || undefined,
        }),
      );
    }
  }

  call<T = unknown>(op: string, params: Record<string, unknown> = {}): Promise<T> {
    if (this.closing || this.closed) {
      const stderr = this.capturedStderr();
      const reason = this.terminationError ?? "client is closed";
      return Promise.reject(
        new VersoError(`verso rpc '${op}' rejected: ${reason}`, {
          op,
          stderr: stderr || undefined,
        }),
      );
    }

    const stdin = this.child.stdin;
    if (!stdin || stdin.destroyed || stdin.writableEnded) {
      const stderr = this.capturedStderr();
      return Promise.reject(
        new VersoError(`verso rpc '${op}' rejected: stdin pipe is closed`, {
          op,
          stderr: stderr || undefined,
        }),
      );
    }

    const id = ++this.nextId;
    const payload: Record<string, unknown> = { ...params, id, op };
    let serialized: string;
    try {
      serialized = `${JSON.stringify(payload)}\n`;
    } catch (err) {
      return Promise.reject(
        new VersoError(`failed to serialize verso rpc '${op}' request`, {
          op,
          cause: err,
        }),
      );
    }

    const byteLength = Buffer.byteLength(serialized, "utf8");
    if (byteLength > MAX_RPC_LINE_BYTES) {
      return Promise.reject(
        new VersoError(
          `verso rpc '${op}' request exceeds ${MAX_RPC_LINE_BYTES / (1024 * 1024)} MiB limit (${byteLength} bytes)`,
          { op },
        ),
      );
    }

    return new Promise<T>((resolve, reject) => {
      if (this.closing || this.closed) {
        reject(
          new VersoError(`verso rpc '${op}' rejected: ${this.terminationError ?? "client is closed"}`, {
            op,
            stderr: this.capturedStderr() || undefined,
          }),
        );
        return;
      }

      this.pending.set(id, {
        op,
        resolve: resolve as (value: unknown) => void,
        reject,
      });

      try {
        stdin.write(serialized, "utf8", (writeErr) => {
          if (writeErr) {
            const waiter = this.pending.get(id);
            if (waiter) {
              this.pending.delete(id);
              const stderr = this.capturedStderr();
              const suffix = stderr ? `\nstderr:\n${stderr}` : "";
              waiter.reject(
                new VersoError(
                  `failed to write verso rpc '${op}' request: ${writeErr.message}${suffix}`,
                  {
                    op,
                    stderr: stderr || undefined,
                    cause: writeErr,
                  },
                ),
              );
            }
          }
        });
      } catch (syncErr) {
        this.pending.delete(id);
        const stderr = this.capturedStderr();
        const message = syncErr instanceof Error ? syncErr.message : String(syncErr);
        reject(
          new VersoError(`failed to write verso rpc '${op}' request: ${message}`, {
            op,
            stderr: stderr || undefined,
            cause: syncErr,
          }),
        );
      }
    });
  }

  async create(options: CreateOptions = {}): Promise<Sandbox> {
    const params: Record<string, unknown> = {};
    if (options.baseDir !== undefined) params.base_dir = options.baseDir;
    if (options.tier !== undefined) params.tier = options.tier;
    if (options.fsMode !== undefined) params.fs_mode = options.fsMode;
    if (options.timeoutMs !== undefined) params.timeout_ms = options.timeoutMs;
    if (options.allowedDomains !== undefined) params.allowed_domains = options.allowedDomains;
    if (options.allowPrivateIps !== undefined) params.allow_private_ips = options.allowPrivateIps;
    if (options.busChannels !== undefined) params.bus_channels = options.busChannels;
    if (options.senderId !== undefined) params.sender_id = options.senderId;
    if (options.readOnlyPaths !== undefined) params.read_only_paths = options.readOnlyPaths;
    if (options.env !== undefined) params.env = options.env;
    if (options.secrets !== undefined) {
      params.secrets = options.secrets.map((s) => {
        const wire: Record<string, unknown> = {
          env_var: s.envVar,
          host: s.host,
        };
        if (s.pathPrefix !== undefined) wire.path_prefix = s.pathPrefix;
        if (s.value !== undefined) wire.value = s.value;
        return wire;
      });
    }

    const res = await this.call<{ sandbox_id: string; virtual_mount?: string | null }>(
      "create",
      params,
    );
    return new Sandbox(
      this,
      res.sandbox_id,
      res.virtual_mount ?? null,
      options.baseDir ?? null,
    );
  }

  async fork(sandboxId: string): Promise<Sandbox> {
    const res = await this.call<{ sandbox_id: string; virtual_mount?: string | null }>("fork", {
      sandbox_id: sandboxId,
    });
    return new Sandbox(this, res.sandbox_id, res.virtual_mount ?? null, null);
  }

  async destroy(sandboxId: string): Promise<boolean> {
    const res = await this.call<{ destroyed: boolean }>("destroy", {
      sandbox_id: sandboxId,
    });
    return Boolean(res.destroyed);
  }

  async read(sandboxId: string, filePath: string): Promise<string> {
    const res = await this.call<{ content: string }>("read", {
      sandbox_id: sandboxId,
      path: filePath,
    });
    return res.content;
  }

  async write(sandboxId: string, filePath: string, content: string): Promise<void> {
    await this.call<{ written: boolean }>("write", {
      sandbox_id: sandboxId,
      path: filePath,
      content,
    });
  }

  async edit(
    sandboxId: string,
    filePath: string,
    oldText: string,
    newText: string,
  ): Promise<void> {
    await this.call<{ edited: boolean }>("edit", {
      sandbox_id: sandboxId,
      path: filePath,
      old_text: oldText,
      new_text: newText,
    });
  }

  async delete(sandboxId: string, filePath: string): Promise<void> {
    await this.call<{ deleted: boolean }>("delete", {
      sandbox_id: sandboxId,
      path: filePath,
    });
  }

  async ls(sandboxId: string, dirPath?: string): Promise<DirEntry[]> {
    const params: Record<string, unknown> = { sandbox_id: sandboxId };
    if (dirPath !== undefined) {
      params.path = dirPath;
    }
    return this.call<DirEntry[]>("ls", params);
  }

  async grep(sandboxId: string, pattern: string, dirPath?: string): Promise<GrepMatch[]> {
    const params: Record<string, unknown> = {
      sandbox_id: sandboxId,
      pattern,
    };
    if (dirPath !== undefined) {
      params.path = dirPath;
    }
    return this.call<GrepMatch[]>("grep", params);
  }

  async find(sandboxId: string, pattern: string): Promise<string[]> {
    return this.call<string[]>("find", {
      sandbox_id: sandboxId,
      pattern,
    });
  }

  async snapshot(sandboxId: string, name: string): Promise<SnapshotInfo> {
    return this.call<SnapshotInfo>("snapshot", {
      sandbox_id: sandboxId,
      snapshot: name,
    });
  }

  async restore(sandboxId: string, name: string): Promise<void> {
    await this.call<{ restored: boolean }>("restore", {
      sandbox_id: sandboxId,
      snapshot: name,
    });
  }

  async diff(sandboxId: string): Promise<FileChange[]> {
    return this.call<FileChange[]>("diff", {
      sandbox_id: sandboxId,
    });
  }

  async bash(sandboxId: string, command: string): Promise<ExecResult> {
    return this.call<ExecResult>("bash", {
      sandbox_id: sandboxId,
      command,
    });
  }

  async exec(sandboxId: string, program: string, args: string[] = []): Promise<ExecResult> {
    return this.call<ExecResult>("exec", {
      sandbox_id: sandboxId,
      program,
      args,
    });
  }

  async commit(sandboxId: string, targetDir: string): Promise<number> {
    const res = await this.call<{ committed: number }>("commit", {
      sandbox_id: sandboxId,
      target_dir: targetDir,
    });
    return res.committed;
  }

  async stats(): Promise<RuntimeStats> {
    return this.call<RuntimeStats>("stats");
  }

  close(): Promise<void> {
    if (this.closePromise) {
      return this.closePromise;
    }
    this.closing = true;
    this.closePromise = this.performClose();
    return this.closePromise;
  }

  private async performClose(): Promise<void> {
    try {
      if (this.child.stdin && !this.child.stdin.destroyed && !this.child.stdin.writableEnded) {
        this.child.stdin.end();
      }
    } catch {
      // Ignore errors closing stdin
    }

    if (this.closed) {
      return;
    }

    const exitedGracefully = await this.waitForExit(this.closeTimeoutMs);
    if (!exitedGracefully && !this.closed) {
      try {
        this.child.kill("SIGTERM");
      } catch {
        // Process may already have exited
      }
      const exitedAfterTerm = await this.waitForExit(KILL_GRACE_MS);
      if (!exitedAfterTerm && !this.closed) {
        try {
          this.child.kill("SIGKILL");
        } catch {
          // Process may already have exited
        }
        await this.waitForExit(KILL_GRACE_MS);
      }
    }

    this.closed = true;
    this.failPending("client closed");
  }

  private waitForExit(timeoutMs: number): Promise<boolean> {
    if (this.closed) {
      return Promise.resolve(true);
    }
    return new Promise<boolean>((resolve) => {
      let done = false;
      const timer = setTimeout(() => {
        if (!done) {
          done = true;
          resolve(false);
        }
      }, Math.max(0, timeoutMs));
      timer.unref?.();

      this.exitPromise.then(() => {
        if (!done) {
          done = true;
          clearTimeout(timer);
          resolve(true);
        }
      });
    });
  }

  async [ASYNC_DISPOSE](): Promise<void> {
    await this.close();
  }
}

export class Sandbox implements AsyncDisposable {
  private readonly client: VersoClient;
  readonly id: string;
  readonly virtualMount: string | null;
  readonly baseDir: string | null;

  constructor(
    client: VersoClient,
    id: string,
    virtualMount: string | null = null,
    baseDir: string | null = null,
  ) {
    this.client = client;
    this.id = id;
    this.virtualMount = virtualMount;
    this.baseDir = baseDir;
  }

  async fork(): Promise<Sandbox> {
    const forked = await this.client.fork(this.id);
    return new Sandbox(this.client, forked.id, forked.virtualMount, this.baseDir);
  }

  destroy(): Promise<boolean> {
    return this.client.destroy(this.id);
  }

  read(filePath: string): Promise<string> {
    return this.client.read(this.id, filePath);
  }

  write(filePath: string, content: string): Promise<void> {
    return this.client.write(this.id, filePath, content);
  }

  edit(filePath: string, oldText: string, newText: string): Promise<void> {
    return this.client.edit(this.id, filePath, oldText, newText);
  }

  delete(filePath: string): Promise<void> {
    return this.client.delete(this.id, filePath);
  }

  ls(dirPath?: string): Promise<DirEntry[]> {
    return this.client.ls(this.id, dirPath);
  }

  grep(pattern: string, dirPath?: string): Promise<GrepMatch[]> {
    return this.client.grep(this.id, pattern, dirPath);
  }

  find(pattern: string): Promise<string[]> {
    return this.client.find(this.id, pattern);
  }

  snapshot(name: string): Promise<SnapshotInfo> {
    return this.client.snapshot(this.id, name);
  }

  restore(name: string): Promise<void> {
    return this.client.restore(this.id, name);
  }

  diff(): Promise<FileChange[]> {
    return this.client.diff(this.id);
  }

  bash(command: string): Promise<ExecResult> {
    return this.client.bash(this.id, command);
  }

  exec(program: string, args: string[] = []): Promise<ExecResult> {
    return this.client.exec(this.id, program, args);
  }

  commit(targetDir?: string): Promise<number> {
    const resolved = targetDir ?? this.baseDir;
    if (!resolved) {
      return Promise.reject(
        new VersoError(
          "commit() requires a targetDir when the sandbox was not created with baseDir",
          { op: "commit" },
        ),
      );
    }
    return this.client.commit(this.id, resolved);
  }

  async [ASYNC_DISPOSE](): Promise<void> {
    try {
      await this.destroy();
    } catch {
      // Ignore already-destroyed sandbox or closed client during disposal
    }
  }
}
