#!/usr/bin/env python3
"""
Python Example: Multi-Agent Coder + Reviewer Swarm over `$VERSO_BUS_URL` + Zero-Exposure Secrets

Demonstrates a realistic multi-agent LLM orchestration pattern with zero pip dependencies:
  1. Spins up 8 parallel (Coder, Reviewer) sandbox pairs (16 sandboxes total) over a starter repo,
     each granted access to its own capability-scoped `$VERSO_BUS_URL` room (`pair-0`..`pair-7`)
     plus an example zero-exposure secret binding (`DEMO_LLM_KEY@api.openai.com/v1`) proving the
     real key NEVER enters sandbox environment variables.
  2. Each Coder sandbox edits its assigned file, runs a local check, and publishes a JSON
     completion message on `$VERSO_BUS_URL/pair-<k>` (stamped by the host with `from: coder-<k>`).
  3. Each Reviewer sandbox blocks on `$VERSO_BUS_URL/pair-<k>?after=0&wait_ms=10000` (instant
     Condvar wakeup!), receives the Coder's authenticated handoff, and signals approval.
  4. The host orchestrator merges all 8 approved Coder diffs into a clean integration sandbox,
     runs the full test suite, and safely writes verified changes back to the host repo.

Run from repository root:
  python3 examples/python-bus-swarm/swarm.py
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any


class VersoRpcClient:
    """Thread-safe, zero-dependency duplex JSONL RPC client for `verso rpc`."""

    def __init__(self, verso_bin: str, max_concurrent: int = 8) -> None:
        self.proc = subprocess.Popen(
            [verso_bin, "rpc", "--max-concurrent", str(max_concurrent)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._lock = threading.Lock()
        self._next_id = 0
        self._pending: dict[int, tuple[threading.Event, list[dict[str, Any]]]] = {}
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _read_loop(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            with self._lock:
                waiter = self._pending.pop(msg["id"], None)
            if waiter:
                ev, box = waiter
                box.append(msg)
                ev.set()

    def call(self, op: str, **kwargs: Any) -> Any:
        ev = threading.Event()
        box: list[dict[str, Any]] = []
        with self._lock:
            self._next_id += 1
            req_id = self._next_id
            self._pending[req_id] = (ev, box)
            assert self.proc.stdin is not None
            self.proc.stdin.write(json.dumps({"id": req_id, "op": op, **kwargs}) + "\n")
            self.proc.stdin.flush()

        ev.wait()
        resp = box[0]
        if not resp.get("ok"):
            raise RuntimeError(f"verso rpc {op} failed: {resp.get('error')}")
        return resp["result"]

    def close(self) -> None:
        if self.proc.stdin:
            self.proc.stdin.close()
        self.proc.wait()


def find_verso_bin() -> str:
    if env := os.environ.get("VERSO_BIN"):
        return env
    repo_root = Path(__file__).resolve().parents[2]
    for rel in ("target/release/verso", "target/debug/verso"):
        candidate = repo_root / rel
        if candidate.exists():
            return str(candidate)
    return "verso"


def create_demo_repo(num_pairs: int) -> Path:
    repo = Path(tempfile.mkdtemp(prefix="verso-py-bus-"))
    (repo / "handlers").mkdir()
    for i in range(num_pairs):
        (repo / "handlers" / f"route_{i}.py").write_text(
            f'def handle_{i}() -> dict:\n    return {{"route": {i}, "version": 1}}\n',
            encoding="utf-8",
        )
    (repo / "test_all.py").write_text(
        "import importlib\n"
        f"for i in range({num_pairs}):\n"
        '    mod = importlib.import_module(f"handlers.route_{i}")\n'
        '    res = getattr(mod, f"handle_{i}")()\n'
        '    assert res == {"route": i, "version": 2}, f"bad route {i}: {res}"\n'
        f'print("ALL {num_pairs} HANDLERS VERIFIED AT VERSION 2")\n',
        encoding="utf-8",
    )
    return repo


def run_pair(
    client: VersoRpcClient,
    repo: Path,
    idx: int,
) -> tuple[str, str, str]:
    """Run one (Coder, Reviewer) pair communicating live over `$VERSO_BUS_URL`."""
    room = f"pair-{idx}"
    secret_real_value = "sk-SUPER-REAL-HOST-ONLY-KEY-NEVER-EXPOSED"

    coder_id = client.call(
        "create",
        base_dir=str(repo),
        timeout_ms=10_000,
        bus_channels=[room],
        sender_id=f"coder-{idx}",
        # Zero-exposure secret injection: sandbox only sees a random placeholder!
        secrets=[
            {
                "env_var": "DEMO_LLM_KEY",
                "host": "api.openai.com",
                "path_prefix": "/v1",
                "value": secret_real_value,
            }
        ],
    )["sandbox_id"]

    reviewer_id = client.call(
        "create",
        base_dir=str(repo),
        timeout_ms=10_000,
        bus_channels=[room],
        sender_id=f"reviewer-{idx}",
    )["sandbox_id"]

    target = f"handlers/route_{idx}.py"

    try:
        # 1. Start Reviewer long-polling the room in parallel BEFORE Coder publishes.
        def wait_for_handoff() -> dict[str, Any]:
            return client.call(
                "bash",
                sandbox_id=reviewer_id,
                command=(
                    f'curl -sS "$VERSO_BUS_URL/{room}?after=0&wait_ms=10000"'
                ),
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pair_pool:
            reviewer_fut = pair_pool.submit(wait_for_handoff)

            # 2. Coder edits its assigned route in microseconds via VFS `edit`.
            client.call(
                "edit",
                sandbox_id=coder_id,
                path=target,
                old_text='"version": 1',
                new_text='"version": 2',
            )

            # 3. Coder verifies its route, confirms secret is placeholder-only, and publishes handoff!
            coder_out = client.call(
                "bash",
                sandbox_id=coder_id,
                command=(
                    f'python3 -B -c "import handlers.route_{idx} as m; '
                    f'assert m.handle_{idx}()[\'version\'] == 2" && '
                    'echo "KEY_SEEN=$DEMO_LLM_KEY" && '
                    f'curl -sS -X POST "$VERSO_BUS_URL/{room}" '
                    f'-d "READY:{target}" > /dev/null'
                ),
            )
            if coder_out["exit_code"] != 0:
                raise RuntimeError(f"coder-{idx} failed: {coder_out['stderr']}")
            if secret_real_value in coder_out["stdout"]:
                raise AssertionError("Real secret must NEVER leak into sandbox!")
            if "VERSO_SECRET_DEMO_LLM_KEY_" not in coder_out["stdout"]:
                raise AssertionError("Expected placeholder secret in coder env!")

            # 4. Reviewer wakes immediately on Condvar and inspects host-stamped `from`.
            rev_out = reviewer_fut.result()
            if rev_out["exit_code"] != 0:
                raise RuntimeError(f"reviewer-{idx} failed: {rev_out['stderr']}")
            msgs = json.loads(rev_out["stdout"])
            assert len(msgs) == 1
            assert msgs[0]["from"] == f"coder-{idx}"
            assert msgs[0]["body"] == f"READY:{target}"

        new_content = client.call("read", sandbox_id=coder_id, path=target)["content"]
        return target, new_content, msgs[0]["from"]
    finally:
        client.call("destroy", sandbox_id=coder_id)
        client.call("destroy", sandbox_id=reviewer_id)


def main() -> None:
    num_pairs = int(os.environ.get("PAIR_COUNT", "8"))
    verso_bin = find_verso_bin()
    repo = create_demo_repo(num_pairs)
    started = time.perf_counter()

    print(f"Verso binary : {verso_bin}")
    print(f"Demo repo    : {repo}")
    print(f"Bus swarm    : {num_pairs} parallel (Coder, Reviewer) pairs = {num_pairs * 2} sandboxes")

    client = VersoRpcClient(verso_bin, max_concurrent=8)
    try:
        # Run 4 pairs concurrently at a time (each pair uses 2 simultaneous exec slots).
        merged: dict[str, str] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            futs = [pool.submit(run_pair, client, repo, i) for i in range(num_pairs)]
            for fut in concurrent.futures.as_completed(futs):
                path, content, sender = fut.result()
                merged[path] = content
                print(f"  [bus approved] {sender} -> {path}")

        # Merge all approved Coder patches into a clean integration sandbox and run full tests!
        integ_id = client.call("create", base_dir=str(repo), timeout_ms=10_000)["sandbox_id"]
        try:
            for path, content in merged.items():
                client.call("write", sandbox_id=integ_id, path=path, content=content)
            verify = client.call("bash", sandbox_id=integ_id, command="python3 -B test_all.py")
            if verify["exit_code"] != 0:
                raise RuntimeError(f"integration test failed: {verify['stderr']}")
            print(f"Integration sandbox: {verify['stdout'].strip()}")
        finally:
            client.call("destroy", sandbox_id=integ_id)

        # Write verified changes safely back to the host directory.
        root = repo.resolve()
        for rel, content in sorted(merged.items()):
            dest = (root / rel).resolve()
            if root not in dest.parents:
                raise ValueError(f"Unsafe path: {rel}")
            dest.write_text(content, encoding="utf-8")

        host_check = subprocess.run(
            ["python3", "-B", "test_all.py"], cwd=repo, capture_output=True, text=True, check=True
        )
        print(f"Host repo verified : {host_check.stdout.strip()}")

        stats = client.call("stats")
        elapsed = (time.perf_counter() - started) * 1000
        print(
            f"Done in {elapsed:.1f} ms | "
            f"total_sandboxes_created={stats['total_sandboxes_created']}, "
            f"total_execs={stats['total_execs']}"
        )
    finally:
        client.close()
        shutil.rmtree(repo, ignore_errors=True)


if __name__ == "__main__":
    main()
