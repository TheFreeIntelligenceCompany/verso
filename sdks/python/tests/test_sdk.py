"""Integration tests for the zero-dependency Python Verso SDK."""

from __future__ import annotations

import concurrent.futures
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path

from verso_sdk import (
    DirEntry,
    ExecResult,
    FileChange,
    GrepMatch,
    RuntimeStats,
    SnapshotInfo,
    VersoClient,
    VersoProcessError,
    VersoRpcError,
    find_verso_bin,
)


class VersoSdkTests(unittest.TestCase):
    def test_binary_discovery_and_missing_binary_error(self) -> None:
        discovered = find_verso_bin()
        self.assertTrue(Path(discovered).is_file(), f"expected file: {discovered}")
        self.assertEqual(find_verso_bin(discovered), str(Path(discovered).resolve()))

        with self.assertRaises(VersoProcessError) as ctx:
            find_verso_bin("/nonexistent/path/to/verso-missing")
        self.assertIn("VERSO_BIN", str(ctx.exception))
        self.assertIn("cargo build --release", str(ctx.exception))

        prev = os.environ.get("VERSO_BIN")
        try:
            os.environ["VERSO_BIN"] = discovered
            self.assertEqual(find_verso_bin(), str(Path(discovered).resolve()))

            os.environ["VERSO_BIN"] = "/nonexistent/env/verso-missing"
            with self.assertRaises(VersoProcessError):
                find_verso_bin()
        finally:
            if prev is None:
                os.environ.pop("VERSO_BIN", None)
            else:
                os.environ["VERSO_BIN"] = prev

    def test_full_vfs_lifecycle_and_fork_isolation(self) -> None:
        with VersoClient(max_concurrent=4) as client:
            with client.create() as sb:
                self.assertTrue(sb.id)
                self.assertIsNone(sb.base_dir)

                # Write (with multi-byte UTF-8) & read
                sb.write("hello.txt", "Hello Verso! 🚀\nsecond line\n")
                sb.write("src/app.py", "VERSION = 1\nTAG = 'alpha'\n")
                sb.write("src/temp.txt", "ephemeral\n")

                self.assertEqual(sb.read("hello.txt"), "Hello Verso! 🚀\nsecond line\n")

                # Edit
                sb.edit("src/app.py", "VERSION = 1", "VERSION = 2")
                self.assertIn("VERSION = 2", sb.read("src/app.py"))

                # ls
                root_entries = sb.ls()
                self.assertTrue(all(isinstance(e, DirEntry) for e in root_entries))
                root_names = {e.name for e in root_entries}
                self.assertIn("hello.txt", root_names)
                self.assertIn("src", root_names)

                src_names = sorted(e.name for e in sb.ls("src"))
                self.assertEqual(src_names, ["app.py", "temp.txt"])

                # grep
                matches = sb.grep("VERSION = 2", path="src")
                self.assertEqual(len(matches), 1)
                self.assertIsInstance(matches[0], GrepMatch)
                self.assertEqual(matches[0].path, "src/app.py")
                self.assertEqual(matches[0].line_number, 1)

                # find
                found = sb.find("*.py")
                self.assertIn("src/app.py", found)

                # snapshot -> mutate + delete -> restore
                snap = sb.snapshot("v1")
                self.assertIsInstance(snap, SnapshotInfo)
                self.assertEqual(snap.snapshot, "v1")
                self.assertGreater(snap.created_at_secs, 0)

                sb.write("src/app.py", "corrupted\n")
                sb.delete("src/temp.txt")
                with self.assertRaises(VersoRpcError):
                    sb.read("src/temp.txt")

                sb.restore("v1")
                self.assertEqual(sb.read("src/temp.txt"), "ephemeral\n")
                self.assertIn("VERSION = 2", sb.read("src/app.py"))

                # delete & diff
                sb.delete("src/temp.txt")
                changes = sb.diff()
                self.assertTrue(all(isinstance(c, FileChange) for c in changes))
                changed_paths = {c.path for c in changes}
                self.assertIn("hello.txt", changed_paths)
                self.assertIn("src/app.py", changed_paths)

                # fork CoW isolation
                with sb.fork() as child:
                    self.assertNotEqual(child.id, sb.id)
                    child.write("hello.txt", "child-only\n")
                    self.assertEqual(child.read("hello.txt"), "child-only\n")
                    self.assertEqual(sb.read("hello.txt"), "Hello Verso! 🚀\nsecond line\n")

                # child destroyed by context manager
                self.assertFalse(client.destroy(child.id))

                # stats
                stats = client.stats()
                self.assertIsInstance(stats, RuntimeStats)
                self.assertGreaterEqual(stats.total_sandboxes_created, 2)
                self.assertGreater(stats.total_vfs_ops, 0)

            # parent destroyed by context manager
            self.assertFalse(client.destroy(sb.id))

    def test_bash_exec_and_concurrent_out_of_order_correlation(self) -> None:
        with VersoClient(max_concurrent=4) as client:
            with client.create(timeout_ms=15_000, env={"PY_GREETING": "verso-py"}) as base:
                base.write("seed.txt", "seed-data\n")

                bash_res = base.bash('echo "$PY_GREETING" && cat seed.txt')
                self.assertIsInstance(bash_res, ExecResult)
                self.assertTrue(bash_res.ok)
                self.assertEqual(bash_res.exit_code, 0)
                self.assertFalse(bash_res.timed_out)
                self.assertIn("verso-py", bash_res.stdout)
                self.assertIn("seed-data", bash_res.stdout)

                exec_res = base.exec("/bin/echo", ["one", "two"])
                self.assertTrue(exec_res.ok)
                self.assertEqual(exec_res.stdout.strip(), "one two")

                forks = [base.fork() for _ in range(4)]
                try:
                    for idx, sb in enumerate(forks):
                        sb.write("id.txt", f"worker-{idx}\n")

                    delays = ["0.30", "0.05", "0.20", "0.00"]
                    order_lock = threading.Lock()
                    completion_order: list[int] = []

                    def run_worker(idx: int) -> ExecResult:
                        res = forks[idx].bash(f"sleep {delays[idx]} && cat id.txt")
                        with order_lock:
                            completion_order.append(idx)
                        return res

                    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                        futures = [pool.submit(run_worker, i) for i in range(4)]
                        results = [f.result() for f in futures]

                    for idx, res in enumerate(results):
                        self.assertTrue(res.ok, f"worker {idx} failed: {res.stderr}")
                        self.assertEqual(res.stdout.strip(), f"worker-{idx}")

                    self.assertLess(
                        completion_order.index(3),
                        completion_order.index(0),
                        f"expected fast worker 3 before slow worker 0, got {completion_order}",
                    )
                finally:
                    for sb in forks:
                        sb.destroy()

    def test_inter_sandbox_bus_coordination(self) -> None:
        with VersoClient(max_concurrent=4) as client:
            room = "sdk-py-room"
            with (
                client.create(timeout_ms=15_000, bus_channels=[room], sender_id="py-sender") as sender,
                client.create(timeout_ms=15_000, bus_channels=[room], sender_id="py-receiver") as receiver,
            ):
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    recv_fut = pool.submit(
                        receiver.bash,
                        f'curl -sS "$VERSO_BUS_URL/{room}?after=0&wait_ms=8000"',
                    )
                    send_res = sender.bash(
                        f'curl -sS -X POST "$VERSO_BUS_URL/{room}" -d "hello-py-bus"'
                    )
                    self.assertTrue(send_res.ok, f"sender stderr: {send_res.stderr}")

                    recv_res = recv_fut.result()
                    self.assertTrue(recv_res.ok, f"receiver stderr: {recv_res.stderr}")
                    msgs = json.loads(recv_res.stdout)
                    self.assertEqual(len(msgs), 1)
                    self.assertEqual(msgs[0]["from"], "py-sender")
                    self.assertEqual(msgs[0]["channel"], room)
                    self.assertEqual(msgs[0]["body"], "hello-py-bus")

    def test_commit_gated_by_default_and_allowed_when_enabled(self) -> None:
        with tempfile.TemporaryDirectory(prefix="verso-py-commit-") as tmp:
            base_dir = Path(tmp)
            (base_dir / "keep.txt").write_text("v1\n", encoding="utf-8")
            (base_dir / "remove.txt").write_text("bye\n", encoding="utf-8")

            # 1. Default client (allow_commit=False) rejects commit
            with VersoClient() as gated:
                with gated.create(base_dir=base_dir) as sb:
                    sb.write("keep.txt", "v2\n")
                    with self.assertRaises(VersoRpcError) as ctx:
                        sb.commit()
                    self.assertEqual(ctx.exception.op, "commit")
                    self.assertEqual((base_dir / "keep.txt").read_text(encoding="utf-8"), "v1\n")

            # 2. Opt-in client (allow_commit=True) commits changes to host dir
            with VersoClient(allow_commit=True) as allowed:
                with allowed.create(base_dir=base_dir) as sb:
                    sb.edit("keep.txt", "v1", "v2")
                    sb.write("added.txt", "fresh\n")
                    sb.delete("remove.txt")

                    committed = sb.commit()
                    self.assertGreaterEqual(committed, 3)
                    report = sb.commit_report()
                    self.assertGreaterEqual(report.committed, 3)
                    self.assertEqual(report.skipped, [])

            self.assertEqual((base_dir / "keep.txt").read_text(encoding="utf-8"), "v2\n")
            self.assertEqual((base_dir / "added.txt").read_text(encoding="utf-8"), "fresh\n")
            self.assertFalse((base_dir / "remove.txt").exists())

    def test_rpc_errors_context_manager_safety_and_idempotent_close(self) -> None:
        client = VersoClient()
        try:
            with client.create() as sb:
                with self.assertRaises(VersoRpcError) as missing_ctx:
                    sb.read("missing.txt")
                self.assertEqual(missing_ctx.exception.op, "read")

                sb.write("note.txt", "abc\n")
                with self.assertRaises(VersoRpcError) as edit_ctx:
                    sb.edit("note.txt", "nope", "xyz")
                self.assertEqual(edit_ctx.exception.op, "edit")

                with self.assertRaises(VersoRpcError) as unknown_ctx:
                    client.read("sb-unknown", "note.txt")
                self.assertEqual(unknown_ctx.exception.op, "read")

            # Raising inside `with sb:` does not get masked by disposal
            with self.assertRaisesRegex(ValueError, "boom"):
                with client.create() as sb2:
                    sb2.destroy()
                    raise ValueError("boom")
        finally:
            client.close()
            # Idempotent close
            client.close()

        # Calls after close raise VersoProcessError
        with self.assertRaises(VersoProcessError):
            client.stats()

    def test_binary_io_streaming_sessions_and_cross_restart_checkpoint(self) -> None:
        raw_bytes = bytes([0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF, 0x42])
        with tempfile.TemporaryDirectory(prefix="verso-py-ckpt-") as ckpt_dir:
            # 1. Binary I/O, live streaming, per-command env/stdin, interactive session, checkpoint
            with VersoClient(max_concurrent=4) as client1:
                with client1.create(
                    timeout_ms=15_000,
                    max_cpu_secs=0,
                    max_output_bytes=65_536,
                    max_pids=32,
                ) as sb:
                    sb.write_bytes("blob.bin", raw_bytes)
                    self.assertEqual(sb.read_bytes("blob.bin"), raw_bytes)

                    out_chunks: list[str] = []
                    err_chunks: list[str] = []
                    res = sb.bash(
                        'printf "%s:" "$CMD_KEY"; cat; printf "err!" >&2',
                        env={"CMD_KEY": "py-live"},
                        stdin="from-stdin",
                        on_stdout=out_chunks.append,
                        on_stderr=err_chunks.append,
                    )
                    self.assertTrue(res.ok)
                    self.assertEqual(res.stdout, "py-live:from-stdin")
                    self.assertEqual("".join(out_chunks), "py-live:from-stdin")
                    self.assertEqual("".join(err_chunks), "err!")

                    # M11: Re-entrant RPC call from inside on_stdout must NOT deadlock!
                    reentrant_ok = threading.Event()
                    def on_reentrant_stdout(_chunk: str) -> None:
                        if not reentrant_ok.is_set():
                            # Calling client.stats() re-entrantly inside streaming callback
                            client1.stats()
                            reentrant_ok.set()
                    re_res = sb.bash("echo trigger-reentrant", on_stdout=on_reentrant_stdout)
                    self.assertTrue(re_res.ok)
                    self.assertTrue(reentrant_ok.is_set(), "re-entrant callback did not run")

                    sess_chunks: list[str] = []
                    spawned = sb.spawn(command="cat", on_stdout=sess_chunks.append)
                    sess_id = spawned["session_id"]
                    self.assertTrue(any(s.session_id == sess_id for s in sb.ps()))

                    sb.write_stdin(sess_id, "ping-py\n", eof=True)
                    waited = sb.wait(sess_id, timeout_ms=5_000)
                    self.assertEqual(waited.exit_code, 0)
                    self.assertEqual(waited.stdout, "ping-py\n")
                    self.assertEqual("".join(sess_chunks), "ping-py\n")

                    ckpt = sb.checkpoint(ckpt_dir)
                    self.assertEqual(ckpt.schema_version, 1)

            # 2. Full process restart: brand-new VersoClient resumes checkpoint from disk!
            with VersoClient(max_concurrent=4) as client2:
                with client2.resume(ckpt_dir) as resumed:
                    self.assertEqual(resumed.read_bytes("blob.bin"), raw_bytes)
                    self.assertEqual(resumed.quarantined, [])


if __name__ == "__main__":
    unittest.main()
