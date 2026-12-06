import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";

import { VersoClient, VersoError, findVersoBin } from "../src/index.ts";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("@verso/sdk", () => {
  it("discovers verso binary and handles explicit/env overrides and missing paths", () => {
    const discovered = findVersoBin();
    assert.ok(discovered.length > 0, "expected non-empty verso path");
    assert.ok(fs.statSync(discovered).isFile(), `expected regular file: ${discovered}`);

    // Explicit valid override
    assert.equal(findVersoBin(discovered), path.resolve(discovered));

    // Explicit missing override throws actionable VersoError
    assert.throws(
      () => findVersoBin("/nonexistent/path/to/verso-missing"),
      (err: unknown) => {
        assert.ok(err instanceof VersoError);
        assert.match(err.message, /VERSO_BIN/);
        assert.match(err.message, /cargo build --release/);
        return true;
      },
    );

    // VERSO_BIN override
    const prevEnv = process.env.VERSO_BIN;
    try {
      process.env.VERSO_BIN = discovered;
      assert.equal(findVersoBin(), path.resolve(discovered));

      process.env.VERSO_BIN = "/nonexistent/env/verso-missing";
      assert.throws(() => findVersoBin(), VersoError);
    } finally {
      if (prevEnv === undefined) {
        delete process.env.VERSO_BIN;
      } else {
        process.env.VERSO_BIN = prevEnv;
      }
    }
  });

  it("supports full VFS lifecycle: create, write, read, edit, delete, ls, grep, find, snapshot, restore, diff, fork, destroy", async () => {
    const client = new VersoClient({ maxConcurrent: 4 });
    try {
      const sb = await client.create();
      assert.ok(sb.id.length > 0);
      assert.equal(sb.baseDir, null);

      // Write (including multi-byte UTF-8) & read
      await sb.write("hello.txt", "Hello Verso! 🚀\nline two\n");
      await sb.write("src/app.ts", "export const version = 1;\nexport const tag = 'alpha';\n");
      await sb.write("src/temp.txt", "ephemeral\n");

      const content = await sb.read("hello.txt");
      assert.equal(content, "Hello Verso! 🚀\nline two\n");

      // Edit
      await sb.edit("src/app.ts", "version = 1", "version = 2");
      const edited = await sb.read("src/app.ts");
      assert.match(edited, /version = 2/);

      // ls
      const rootEntries = await sb.ls();
      const rootNames = rootEntries.map((e) => e.name).sort();
      assert.ok(rootNames.includes("hello.txt"));
      assert.ok(rootNames.includes("src"));

      const srcEntries = await sb.ls("src");
      const srcNames = srcEntries.map((e) => e.name).sort();
      assert.deepEqual(srcNames, ["app.ts", "temp.txt"]);

      // grep
      const matches = await sb.grep("version = 2", "src");
      assert.equal(matches.length, 1);
      assert.equal(matches[0].path, "src/app.ts");
      assert.equal(matches[0].line_number, 1);
      assert.match(matches[0].line, /version = 2/);

      // find
      const found = await sb.find("*.ts");
      assert.ok(found.includes("src/app.ts"), `expected src/app.ts in ${JSON.stringify(found)}`);

      // snapshot -> mutate + delete -> restore
      const snap = await sb.snapshot("v1");
      assert.equal(snap.snapshot, "v1");
      assert.ok(typeof snap.created_at_secs === "number" && snap.created_at_secs > 0);

      await sb.write("src/app.ts", "corrupted\n");
      await sb.delete("src/temp.txt");
      await assert.rejects(() => sb.read("src/temp.txt"), VersoError);

      await sb.restore("v1");
      assert.equal(await sb.read("src/temp.txt"), "ephemeral\n");
      assert.match(await sb.read("src/app.ts"), /version = 2/);

      // delete again & verify in diff
      await sb.delete("src/temp.txt");
      await assert.rejects(() => sb.read("src/temp.txt"), VersoError);

      const changes = await sb.diff();
      const changedPaths = new Set(changes.map((c) => c.path));
      assert.ok(changedPaths.has("hello.txt"));
      assert.ok(changedPaths.has("src/app.ts"));

      // Fork CoW isolation
      const child = await sb.fork();
      assert.notEqual(child.id, sb.id);
      await child.write("hello.txt", "mutated in child\n");
      assert.equal(await child.read("hello.txt"), "mutated in child\n");
      assert.equal(await sb.read("hello.txt"), "Hello Verso! 🚀\nline two\n");

      // Stats
      const stats = await client.stats();
      assert.ok(stats.total_sandboxes_created >= 2);
      assert.ok(stats.active_sandboxes >= 2);
      assert.ok(stats.total_vfs_ops > 0);

      // Idempotent destroy
      assert.equal(await child.destroy(), true);
      assert.equal(await child.destroy(), false);
      assert.equal(await sb.destroy(), true);
    } finally {
      await client.close();
      // Close is idempotent
      await client.close();
    }
  });

  it("runs bash, exec, and concurrent parallel commands with out-of-order ID correlation", async () => {
    const client = new VersoClient({ maxConcurrent: 4 });
    try {
      const base = await client.create({ timeoutMs: 15_000, env: { GREETING: "hi-from-env" } });
      await base.write("seed.txt", "shared-seed\n");

      // Single bash & exec
      const bashRes = await base.bash('echo "$GREETING" && cat seed.txt');
      assert.equal(bashRes.exit_code, 0);
      assert.equal(bashRes.timed_out, false);
      assert.match(bashRes.stdout, /hi-from-env/);
      assert.match(bashRes.stdout, /shared-seed/);

      const execRes = await base.exec("/bin/echo", ["arg1", "arg2"]);
      assert.equal(execRes.exit_code, 0);
      assert.equal(execRes.stdout.trim(), "arg1 arg2");

      // Fork 4 sandboxes and launch slow + fast jobs concurrently so responses arrive out of order
      const forks = await Promise.all([base.fork(), base.fork(), base.fork(), base.fork()]);
      for (let i = 0; i < forks.length; i++) {
        await forks[i].write("id.txt", `worker-${i}\n`);
      }

      const completionOrder: number[] = [];
      const delays = ["0.30", "0.05", "0.20", "0.00"];

      const results = await Promise.all(
        forks.map((sb, idx) =>
          sb
            .bash(`sleep ${delays[idx]} && cat id.txt`)
            .then((res) => {
              completionOrder.push(idx);
              return res;
            }),
        ),
      );

      for (let i = 0; i < results.length; i++) {
        assert.equal(results[i].exit_code, 0);
        assert.equal(results[i].stdout.trim(), `worker-${i}`);
      }
      // Fast worker 3 (0.00s) must complete before slow worker 0 (0.30s)
      assert.ok(
        completionOrder.indexOf(3) < completionOrder.indexOf(0),
        `expected worker 3 before worker 0, got order ${JSON.stringify(completionOrder)}`,
      );

      const stats = await client.stats();
      assert.ok(stats.total_execs >= 6);
    } finally {
      await client.close();
    }
  });

  it("supports inter-sandbox $VERSO_BUS_URL coordination", async () => {
    const client = new VersoClient({ maxConcurrent: 4 });
    try {
      const room = "sdk-ts-room";
      const sender = await client.create({
        timeoutMs: 15_000,
        busChannels: [room],
        senderId: "ts-sender",
      });
      const receiver = await client.create({
        timeoutMs: 15_000,
        busChannels: [room],
        senderId: "ts-receiver",
      });

      const recvPromise = receiver.bash(
        `curl -sS "$VERSO_BUS_URL/${room}?after=0&wait_ms=8000"`,
      );

      // Give receiver a brief moment to enter long-poll, then publish
      const sendRes = await sender.bash(
        `curl -sS -X POST "$VERSO_BUS_URL/${room}" -d "hello-over-bus"`,
      );
      assert.equal(sendRes.exit_code, 0, `sender stderr: ${sendRes.stderr}`);

      const recvRes = await recvPromise;
      assert.equal(recvRes.exit_code, 0, `receiver stderr: ${recvRes.stderr}`);
      const msgs = JSON.parse(recvRes.stdout) as Array<{
        seq: number;
        from: string;
        channel: string;
        body: string;
      }>;
      assert.equal(msgs.length, 1);
      assert.equal(msgs[0].from, "ts-sender");
      assert.equal(msgs[0].channel, room);
      assert.equal(msgs[0].body, "hello-over-bus");
    } finally {
      await client.close();
    }
  });

  it("gates commit fail-closed by default and commits changes when allowCommit is true", async () => {
    const baseDir = makeTempDir("verso-ts-commit-");
    try {
      fs.writeFileSync(path.join(baseDir, "keep.txt"), "v1\n", "utf8");
      fs.writeFileSync(path.join(baseDir, "remove.txt"), "bye\n", "utf8");

      // 1. Default client (allowCommit omitted/false) MUST reject commit
      const gatedClient = new VersoClient();
      try {
        const sb = await gatedClient.create({ baseDir });
        await sb.write("keep.txt", "v2\n");
        await assert.rejects(
          () => sb.commit(),
          (err: unknown) => {
            assert.ok(err instanceof VersoError);
            assert.equal(err.op, "commit");
            return true;
          },
        );
        // Host directory untouched
        assert.equal(fs.readFileSync(path.join(baseDir, "keep.txt"), "utf8"), "v1\n");
      } finally {
        await gatedClient.close();
      }

      // 2. Opt-in client (allowCommit: true) commits created/modified/deleted files
      const commitClient = new VersoClient({ allowCommit: true });
      try {
        const sb = await commitClient.create({ baseDir });
        await sb.edit("keep.txt", "v1", "v2");
        await sb.write("added.txt", "fresh\n");
        await sb.delete("remove.txt");

        const committedCount = await sb.commit();
        assert.ok(committedCount >= 3, `expected >= 3 committed changes, got ${committedCount}`);
        const report = await sb.commitReport();
        assert.ok(report.committed >= 3);
        assert.deepEqual(report.skipped, []);

        assert.equal(fs.readFileSync(path.join(baseDir, "keep.txt"), "utf8"), "v2\n");
        assert.equal(fs.readFileSync(path.join(baseDir, "added.txt"), "utf8"), "fresh\n");
        assert.equal(fs.existsSync(path.join(baseDir, "remove.txt")), false);
      } finally {
        await commitClient.close();
      }
    } finally {
      fs.rmSync(baseDir, { recursive: true, force: true });
    }
  });

  it("propagates RPC errors and supports await using AsyncDisposable teardown", async () => {
    let capturedSandboxId = "";

    {
      await using client = new VersoClient();
      {
        await using sb = await client.create();
        capturedSandboxId = sb.id;

        // Missing file
        await assert.rejects(
          () => sb.read("does-not-exist.txt"),
          (err: unknown) => err instanceof VersoError && err.op === "read",
        );

        // Bad edit (old_text not found)
        await sb.write("note.txt", "abc\n");
        await assert.rejects(
          () => sb.edit("note.txt", "not-present", "xyz"),
          (err: unknown) => err instanceof VersoError && err.op === "edit",
        );

        // Unknown sandbox
        await assert.rejects(
          () => client.read("sb-does-not-exist", "note.txt"),
          (err: unknown) => err instanceof VersoError && err.op === "read",
        );
      }

      // Sandbox was destroyed by `await using`
      assert.equal(await client.destroy(capturedSandboxId), false);
    }

    // Operations after close() fail cleanly
    const closedClient = new VersoClient();
    await closedClient.close();
    await assert.rejects(
      () => closedClient.stats(),
      (err: unknown) => err instanceof VersoError && err.op === "stats",
    );
  });

  it("supports binary I/O, live streaming, per-command env/stdin, sessions, and cross-restart checkpoint/resume", async () => {
    const ckptDir = makeTempDir("verso-ts-ckpt-");
    const rawBytes = new Uint8Array([0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff, 0x42]);
    try {
      // 1. Binary I/O + live streaming + per-command env/stdin + interactive session + checkpoint
      const client1 = new VersoClient({ maxConcurrent: 4 });
      try {
        const sb = await client1.create({
          timeoutMs: 15_000,
          maxCpuSecs: 0,
          maxOutputBytes: 65_536,
          maxPids: 32,
        });

        await sb.writeBytes("blob.bin", rawBytes);
        const gotBytes = await sb.readBytes("blob.bin");
        assert.deepEqual(Array.from(gotBytes), Array.from(rawBytes));

        const streamedOut: string[] = [];
        const streamedErr: string[] = [];
        const res = await sb.bash('printf "%s:" "$CMD_KEY"; cat; printf "err!" >&2', {
          env: { CMD_KEY: "ts-live" },
          stdin: "from-stdin",
          onStdout: (chunk) => streamedOut.push(chunk),
          onStderr: (chunk) => streamedErr.push(chunk),
        });
        assert.equal(res.exit_code, 0);
        assert.equal(res.stdout, "ts-live:from-stdin");
        assert.equal(streamedOut.join(""), "ts-live:from-stdin");
        assert.equal(streamedErr.join(""), "err!");

        // M10: A throwing streaming callback must NOT crash Node or stall subsequent RPC calls!
        const throwRes = await sb.bash("echo survive-throw", {
          onStdout: () => {
            throw new Error("boom in user callback");
          },
        });
        assert.equal(throwRes.exit_code, 0);
        assert.equal(throwRes.stdout.trim(), "survive-throw");

        // Long-lived interactive session
        const sessChunks: string[] = [];
        const spawned = await sb.spawn("cat", {
          onStdout: (chunk) => sessChunks.push(chunk),
        });
        assert.ok(spawned.session_id.length > 0);
        assert.equal(spawned.pty, false);

        const list = await sb.ps();
        assert.ok(list.some((s) => s.session_id === spawned.session_id));

        await sb.writeStdin(spawned.session_id, "ping-ts\n", true);
        const waited = await sb.wait(spawned.session_id, 5_000);
        assert.equal(waited.exit_code, 0);
        assert.equal(waited.stdout, "ping-ts\n");
        assert.equal(sessChunks.join(""), "ping-ts\n");

        // Checkpoint to disk
        const ckpt = await sb.checkpoint(ckptDir);
        assert.equal(ckpt.schema_version, 1);
      } finally {
        await client1.close();
      }

      // 2. Full process restart: brand-new VersoClient resumes checkpoint from disk!
      const client2 = new VersoClient({ maxConcurrent: 4 });
      try {
        const resumed = await client2.resume(ckptDir);
        const resumedBytes = await resumed.readBytes("blob.bin");
        assert.deepEqual(Array.from(resumedBytes), Array.from(rawBytes));
        assert.deepEqual(resumed.quarantined, []);
      } finally {
        await client2.close();
      }
    } finally {
      fs.rmSync(ckptDir, { recursive: true, force: true });
    }
  });
});
