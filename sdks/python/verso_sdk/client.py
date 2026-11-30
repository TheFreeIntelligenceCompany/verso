"""Thread-safe, zero-dependency duplex JSONL RPC client for `verso rpc`."""

from __future__ import annotations

import collections
import json
import os
import shutil
import subprocess
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

_STDERR_RING_LIMIT = 8 * 1024
_MAX_RPC_LINE_BYTES = 80 * 1024 * 1024
_DEFAULT_CLOSE_TIMEOUT = 5.0
_KILL_GRACE_SECONDS = 1.0


class VersoError(Exception):
    """Base exception for all Verso SDK errors."""


class VersoRpcError(VersoError):
    """Raised when `verso rpc` returns an error response (`ok: false`)."""

    def __init__(self, op: str, message: str) -> None:
        self.op = op
        self.message = message
        super().__init__(f"verso rpc '{op}' failed: {message}")


class VersoProcessError(VersoError):
    """Raised when the `verso` binary cannot be found, spawned, or terminates unexpectedly."""

    def __init__(
        self,
        message: str,
        *,
        returncode: int | None = None,
        stderr: str = "",
    ) -> None:
        self.returncode = returncode
        self.stderr = stderr
        full = f"{message}\nstderr:\n{stderr}" if stderr else message
        super().__init__(full)


@dataclass(frozen=True, slots=True)
class SecretSpec:
    """Host-side zero-exposure secret injection specification."""

    env_var: str
    host: str
    path_prefix: str | None = None
    value: str | None = None

    def to_wire(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "env_var": self.env_var,
            "host": self.host,
        }
        if self.path_prefix is not None:
            payload["path_prefix"] = self.path_prefix
        if self.value is not None:
            payload["value"] = self.value
        return payload


@dataclass(frozen=True, slots=True)
class ExecResult:
    """Result of executing a command via `bash` or `exec`."""

    exit_code: int
    timed_out: bool
    stdout: str
    stderr: str
    duration_us: int
    truncated: bool

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out


@dataclass(frozen=True, slots=True)
class DirEntry:
    """Single directory entry returned by `ls`."""

    name: str
    path: str
    file_type: str
    size: int


@dataclass(frozen=True, slots=True)
class GrepMatch:
    """Single regex/substring match returned by `grep`."""

    path: str
    line_number: int
    line: str


@dataclass(frozen=True, slots=True)
class FileChange:
    """Single overlay change entry returned by `diff`."""

    path: str
    kind: str
    file_type: str
    size: int


@dataclass(frozen=True, slots=True)
class SnapshotInfo:
    """Metadata returned by `snapshot`."""

    snapshot: str
    created_at_secs: int


@dataclass(frozen=True, slots=True)
class RuntimeStats:
    """Live telemetry snapshot returned by `stats`."""

    max_concurrent_execs: int
    active_execs: int
    peak_active_execs: int
    total_sandboxes_created: int
    active_sandboxes: int
    total_execs: int
    warm_pool_hits: int
    cold_execs: int
    total_vfs_ops: int
    unique_blobs: int
    deduplicated_blob_bytes: int


def _has_path_sep(raw: str) -> bool:
    if "/" in raw:
        return True
    return os.name == "nt" and "\\" in raw


def _resolve_candidate(raw: str, source_label: str) -> str:
    trimmed = raw.strip()
    if _has_path_sep(trimmed) or trimmed.startswith("."):
        path = Path(trimmed).expanduser().resolve()
        if path.is_file():
            return str(path)
        if os.name == "nt" and path.suffix.lower() != ".exe":
            exe_path = path.with_suffix(path.suffix + ".exe")
            if exe_path.is_file():
                return str(exe_path)
        raise VersoProcessError(
            f"Verso binary specified by {source_label} was not found or is not a regular file: "
            f"'{trimmed}'. Set VERSO_BIN to a valid verso binary or build it with "
            f"`cargo build --release`."
        )

    found = shutil.which(trimmed)
    if found and Path(found).is_file():
        return found
    raise VersoProcessError(
        f"Verso binary '{trimmed}' (from {source_label}) was not found on PATH. "
        f"Set VERSO_BIN to the binary path or build it with `cargo build --release`."
    )


def _walk_ancestors_for(start_dir: Path, rel: Path) -> str | None:
    current = start_dir.resolve()
    while True:
        candidate = current / rel
        if candidate.is_file():
            return str(candidate)
        parent = current.parent
        if parent == current:
            return None
        current = parent


def find_verso_bin(explicit_bin: str | os.PathLike[str] | None = None) -> str:
    """Locate the `verso` binary.

    Search order:
    1. `explicit_bin` argument (if provided and non-empty)
    2. `VERSO_BIN` environment variable
    3. Bundled binary inside installed platform wheel (`verso_sdk/_bin/verso[.exe]`)
    4. `target/release/verso` then `target/debug/verso` walking up from CWD and package location
    5. `verso` on `PATH`
    """
    if explicit_bin is not None:
        raw = os.fspath(explicit_bin)
        if raw.strip():
            return _resolve_candidate(raw, "explicit verso_bin argument")

    env_bin = os.environ.get("VERSO_BIN")
    if env_bin is not None and env_bin.strip():
        return _resolve_candidate(env_bin, "VERSO_BIN")

    exe = "verso.exe" if sys.platform == "win32" else "verso"

    bundled = Path(__file__).resolve().parent / "_bin" / exe
    if bundled.is_file():
        return str(bundled)
    rel_candidates = (
        Path("target") / "release" / exe,
        Path("target") / "debug" / exe,
    )

    start_dirs: list[Path] = []
    try:
        start_dirs.append(Path.cwd())
    except OSError:
        pass
    pkg_dir = Path(__file__).resolve().parent
    if pkg_dir not in start_dirs:
        start_dirs.append(pkg_dir)

    for rel in rel_candidates:
        for start in start_dirs:
            found = _walk_ancestors_for(start, rel)
            if found is not None:
                return found

    on_path = shutil.which("verso")
    if on_path and Path(on_path).is_file():
        return on_path

    raise VersoProcessError(
        f"Could not locate the `verso` binary. Checked VERSO_BIN, target/release/{exe}, "
        f"target/debug/{exe}, and PATH. Build it with `cargo build --release` or set "
        f"VERSO_BIN=/path/to/verso."
    )


class _StderrRingBuffer:
    """Thread-safe bounded ring buffer capturing the last N bytes of child stderr."""

    def __init__(self, max_bytes: int = _STDERR_RING_LIMIT) -> None:
        self._max_bytes = max_bytes
        self._lock = threading.Lock()
        self._chunks: collections.deque[bytes] = collections.deque()
        self._total = 0

    def append(self, data: bytes) -> None:
        if not data:
            return
        with self._lock:
            if len(data) >= self._max_bytes:
                self._chunks.clear()
                self._chunks.append(data[-self._max_bytes :])
                self._total = self._max_bytes
                return
            self._chunks.append(data)
            self._total += len(data)
            while self._total > self._max_bytes and self._chunks:
                overflow = self._total - self._max_bytes
                head = self._chunks[0]
                if len(head) <= overflow:
                    self._chunks.popleft()
                    self._total -= len(head)
                else:
                    self._chunks[0] = head[overflow:]
                    self._total -= overflow

    def text(self) -> str:
        with self._lock:
            if not self._chunks:
                return ""
            return b"".join(self._chunks).decode("utf-8", errors="replace").strip()


class _PendingCall:
    __slots__ = ("op", "event", "response", "error")

    def __init__(self, op: str) -> None:
        self.op = op
        self.event = threading.Event()
        self.response: dict[str, Any] | None = None
        self.error: VersoError | None = None


class VersoClient:
    """Thread-safe multiplexed client wrapping a long-lived `verso rpc` subprocess."""

    def __init__(
        self,
        *,
        verso_bin: str | os.PathLike[str] | None = None,
        max_concurrent: int | None = None,
        warm_pool: int | None = None,
        allow_commit: bool = False,
        capture_stderr: bool = True,
        close_timeout: float = _DEFAULT_CLOSE_TIMEOUT,
    ) -> None:
        bin_path = find_verso_bin(verso_bin)
        argv: list[str] = [bin_path, "rpc"]

        if max_concurrent is not None:
            if isinstance(max_concurrent, bool) or not isinstance(max_concurrent, int) or max_concurrent < 1:
                raise ValueError("max_concurrent must be a positive integer")
            argv.extend(["--max-concurrent", str(max_concurrent)])

        if warm_pool is not None:
            if isinstance(warm_pool, bool) or not isinstance(warm_pool, int) or warm_pool < 0:
                raise ValueError("warm_pool must be a non-negative integer")
            argv.extend(["--warm-pool", str(warm_pool)])

        if allow_commit:
            argv.append("--allow-commit")

        self._close_timeout = max(0.0, float(close_timeout))
        self._stderr_ring = _StderrRingBuffer(_STDERR_RING_LIMIT)

        self._state_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._close_lock = threading.Lock()

        self._next_id = 0
        self._pending: dict[int, _PendingCall] = {}
        self._closing = False
        self._closed = False
        self._termination_reason: str | None = None

        try:
            self._proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE if capture_stderr else None,
            )
        except OSError as exc:
            raise VersoProcessError(f"Failed to start `{bin_path} rpc`: {exc}") from exc

        if self._proc.stdin is None or self._proc.stdout is None:
            self._proc.kill()
            self._proc.wait()
            raise VersoProcessError("Failed to attach stdin/stdout pipes to `verso rpc`")

        self._stderr_thread: threading.Thread | None = None
        if self._proc.stderr is not None:
            self._stderr_thread = threading.Thread(
                target=self._drain_stderr,
                name="verso-rpc-stderr",
                daemon=True,
            )
            self._stderr_thread.start()

        self._reader_thread = threading.Thread(
            target=self._read_loop,
            name="verso-rpc-stdout",
            daemon=True,
        )
        self._reader_thread.start()

    def __enter__(self) -> VersoClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _drain_stderr(self) -> None:
        stderr = self._proc.stderr
        if stderr is None:
            return
        try:
            while True:
                chunk = stderr.read(4096)
                if not chunk:
                    break
                self._stderr_ring.append(chunk)
        except OSError:
            pass
        finally:
            try:
                stderr.close()
            except OSError:
                pass

    def _close_stdin(self) -> None:
        with self._write_lock:
            stdin = self._proc.stdin
            if stdin is not None and not stdin.closed:
                try:
                    stdin.flush()
                except (OSError, ValueError):
                    pass
                try:
                    stdin.close()
                except (OSError, ValueError):
                    pass

    def _read_loop(self) -> None:
        stdout = self._proc.stdout
        assert stdout is not None
        try:
            while True:
                raw_line = stdout.readline()
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(msg, dict):
                    continue
                req_id = msg.get("id")
                if not isinstance(req_id, int) or isinstance(req_id, bool):
                    continue
                with self._state_lock:
                    waiter = self._pending.pop(req_id, None)
                if waiter is not None:
                    waiter.response = msg
                    waiter.event.set()
        except OSError as exc:
            self._fail_all_pending(f"verso rpc stdout read error: {exc}")
            return
        finally:
            try:
                stdout.close()
            except OSError:
                pass
            self._close_stdin()

        # Wait briefly if process is already exiting so returncode and stderr are populated.
        rc = self._proc.poll()
        if rc is None:
            try:
                rc = self._proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                rc = self._proc.poll()
        if self._stderr_thread is not None and self._stderr_thread.is_alive():
            self._stderr_thread.join(timeout=0.5)

        reason = (
            f"verso rpc exited with code {rc}"
            if rc is not None
            else "verso rpc stdout closed unexpectedly"
        )
        self._fail_all_pending(reason, returncode=rc)

    def _fail_all_pending(self, reason: str, *, returncode: int | None = None) -> None:
        stderr = self._stderr_ring.text()
        with self._state_lock:
            self._closed = True
            if self._termination_reason is None:
                self._termination_reason = reason
            waiters = list(self._pending.values())
            self._pending.clear()

        for waiter in waiters:
            waiter.error = VersoProcessError(
                f"verso rpc '{waiter.op}' aborted: {reason}",
                returncode=returncode,
                stderr=stderr,
            )
            waiter.event.set()

    def call(self, op: str, **params: Any) -> Any:
        """Send a raw JSONL RPC request and block until its matching response arrives."""
        waiter = _PendingCall(op)
        with self._state_lock:
            if self._closing or self._closed:
                reason = self._termination_reason or "client is closed"
                raise VersoProcessError(
                    f"verso rpc '{op}' rejected: {reason}",
                    returncode=self._proc.poll(),
                    stderr=self._stderr_ring.text(),
                )
            self._next_id += 1
            req_id = self._next_id
            self._pending[req_id] = waiter

        try:
            payload = {**params, "id": req_id, "op": op}
            raw = (json.dumps(payload, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
        except (TypeError, ValueError) as exc:
            with self._state_lock:
                self._pending.pop(req_id, None)
            raise VersoError(f"Failed to serialize verso rpc '{op}' request: {exc}") from exc

        if len(raw) > _MAX_RPC_LINE_BYTES:
            with self._state_lock:
                self._pending.pop(req_id, None)
            raise VersoError(
                f"verso rpc '{op}' request exceeds {_MAX_RPC_LINE_BYTES // (1024 * 1024)} MiB "
                f"limit ({len(raw)} bytes)"
            )

        try:
            with self._write_lock:
                stdin = self._proc.stdin
                if stdin is None or stdin.closed:
                    raise BrokenPipeError("stdin pipe is closed")
                stdin.write(raw)
                stdin.flush()
        except (BrokenPipeError, OSError, ValueError) as exc:
            with self._state_lock:
                self._pending.pop(req_id, None)
            raise VersoProcessError(
                f"Failed to write verso rpc '{op}' request: {exc}",
                returncode=self._proc.poll(),
                stderr=self._stderr_ring.text(),
            ) from exc

        waiter.event.wait()

        if waiter.error is not None:
            raise waiter.error

        resp = waiter.response
        if resp is None:
            raise VersoProcessError(
                f"verso rpc '{op}' received empty response",
                returncode=self._proc.poll(),
                stderr=self._stderr_ring.text(),
            )

        if not resp.get("ok"):
            err_msg = resp.get("error")
            raise VersoRpcError(op, err_msg if isinstance(err_msg, str) else "unknown RPC error")

        return resp.get("result")

    def create(
        self,
        *,
        base_dir: str | os.PathLike[str] | None = None,
        tier: str | None = None,
        fs_mode: str | None = None,
        timeout_ms: int | None = None,
        allowed_domains: Sequence[str] | None = None,
        allow_private_ips: bool | None = None,
        bus_channels: Sequence[str] | None = None,
        sender_id: str | None = None,
        read_only_paths: Sequence[str | os.PathLike[str]] | None = None,
        env: Mapping[str, str] | None = None,
        secrets: Sequence[SecretSpec | Mapping[str, Any]] | None = None,
    ) -> Sandbox:
        params: dict[str, Any] = {}
        base_dir_str: str | None = None
        if base_dir is not None:
            base_dir_str = os.fspath(base_dir)
            params["base_dir"] = base_dir_str
        if tier is not None:
            params["tier"] = tier
        if fs_mode is not None:
            params["fs_mode"] = fs_mode
        if timeout_ms is not None:
            params["timeout_ms"] = timeout_ms
        if allowed_domains is not None:
            params["allowed_domains"] = list(allowed_domains)
        if allow_private_ips is not None:
            params["allow_private_ips"] = allow_private_ips
        if bus_channels is not None:
            params["bus_channels"] = list(bus_channels)
        if sender_id is not None:
            params["sender_id"] = sender_id
        if read_only_paths is not None:
            params["read_only_paths"] = [os.fspath(p) for p in read_only_paths]
        if env is not None:
            params["env"] = dict(env)
        if secrets is not None:
            wire_secrets: list[dict[str, Any]] = []
            for sec in secrets:
                if isinstance(sec, SecretSpec):
                    wire_secrets.append(sec.to_wire())
                else:
                    wire_secrets.append(dict(sec))
            params["secrets"] = wire_secrets

        res = self.call("create", **params)
        return Sandbox(
            client=self,
            sandbox_id=str(res["sandbox_id"]),
            virtual_mount=res.get("virtual_mount"),
            base_dir=base_dir_str,
        )

    def fork(self, sandbox_id: str) -> Sandbox:
        res = self.call("fork", sandbox_id=sandbox_id)
        return Sandbox(
            client=self,
            sandbox_id=str(res["sandbox_id"]),
            virtual_mount=res.get("virtual_mount"),
            base_dir=None,
        )

    def destroy(self, sandbox_id: str) -> bool:
        res = self.call("destroy", sandbox_id=sandbox_id)
        return bool(res.get("destroyed", False))

    def read(self, sandbox_id: str, path: str) -> str:
        res = self.call("read", sandbox_id=sandbox_id, path=path)
        return str(res["content"])

    def write(self, sandbox_id: str, path: str, content: str) -> None:
        self.call("write", sandbox_id=sandbox_id, path=path, content=content)

    def edit(self, sandbox_id: str, path: str, old_text: str, new_text: str) -> None:
        self.call("edit", sandbox_id=sandbox_id, path=path, old_text=old_text, new_text=new_text)

    def delete(self, sandbox_id: str, path: str) -> None:
        self.call("delete", sandbox_id=sandbox_id, path=path)

    def ls(self, sandbox_id: str, path: str = "") -> list[DirEntry]:
        params: dict[str, Any] = {"sandbox_id": sandbox_id}
        if path:
            params["path"] = path
        res = self.call("ls", **params)
        return [
            DirEntry(
                name=str(item["name"]),
                path=str(item["path"]),
                file_type=str(item["file_type"]),
                size=int(item["size"]),
            )
            for item in res
        ]

    def grep(self, sandbox_id: str, pattern: str, path: str | None = None) -> list[GrepMatch]:
        params: dict[str, Any] = {"sandbox_id": sandbox_id, "pattern": pattern}
        if path is not None:
            params["path"] = path
        res = self.call("grep", **params)
        return [
            GrepMatch(
                path=str(item["path"]),
                line_number=int(item["line_number"]),
                line=str(item["line"]),
            )
            for item in res
        ]

    def find(self, sandbox_id: str, pattern: str) -> list[str]:
        res = self.call("find", sandbox_id=sandbox_id, pattern=pattern)
        return [str(p) for p in res]

    def snapshot(self, sandbox_id: str, name: str) -> SnapshotInfo:
        res = self.call("snapshot", sandbox_id=sandbox_id, snapshot=name)
        return SnapshotInfo(
            snapshot=str(res["snapshot"]),
            created_at_secs=int(res["created_at_secs"]),
        )

    def restore(self, sandbox_id: str, name: str) -> None:
        self.call("restore", sandbox_id=sandbox_id, snapshot=name)

    def diff(self, sandbox_id: str) -> list[FileChange]:
        res = self.call("diff", sandbox_id=sandbox_id)
        return [
            FileChange(
                path=str(item["path"]),
                kind=str(item["kind"]),
                file_type=str(item["file_type"]),
                size=int(item["size"]),
            )
            for item in res
        ]

    def bash(self, sandbox_id: str, command: str) -> ExecResult:
        res = self.call("bash", sandbox_id=sandbox_id, command=command)
        return ExecResult(
            exit_code=int(res["exit_code"]),
            timed_out=bool(res["timed_out"]),
            stdout=str(res["stdout"]),
            stderr=str(res["stderr"]),
            duration_us=int(res["duration_us"]),
            truncated=bool(res["truncated"]),
        )

    def exec(
        self,
        sandbox_id: str,
        program: str,
        args: Sequence[str] | None = None,
    ) -> ExecResult:
        res = self.call(
            "exec",
            sandbox_id=sandbox_id,
            program=program,
            args=list(args) if args is not None else [],
        )
        return ExecResult(
            exit_code=int(res["exit_code"]),
            timed_out=bool(res["timed_out"]),
            stdout=str(res["stdout"]),
            stderr=str(res["stderr"]),
            duration_us=int(res["duration_us"]),
            truncated=bool(res["truncated"]),
        )

    def commit(self, sandbox_id: str, target_dir: str | os.PathLike[str]) -> int:
        res = self.call("commit", sandbox_id=sandbox_id, target_dir=os.fspath(target_dir))
        return int(res["committed"])

    def stats(self) -> RuntimeStats:
        res = self.call("stats")
        return RuntimeStats(
            max_concurrent_execs=int(res["max_concurrent_execs"]),
            active_execs=int(res["active_execs"]),
            peak_active_execs=int(res["peak_active_execs"]),
            total_sandboxes_created=int(res["total_sandboxes_created"]),
            active_sandboxes=int(res["active_sandboxes"]),
            total_execs=int(res["total_execs"]),
            warm_pool_hits=int(res["warm_pool_hits"]),
            cold_execs=int(res["cold_execs"]),
            total_vfs_ops=int(res["total_vfs_ops"]),
            unique_blobs=int(res["unique_blobs"]),
            deduplicated_blob_bytes=int(res["deduplicated_blob_bytes"]),
        )

    def close(self) -> None:
        """Gracefully close stdin, drain `verso rpc`, and guarantee process termination."""
        with self._close_lock:
            with self._state_lock:
                already_done = self._closed and self._proc.poll() is not None
                self._closing = True

            self._close_stdin()

            if already_done:
                return

            if self._proc.poll() is None:
                try:
                    self._proc.wait(timeout=self._close_timeout)
                except subprocess.TimeoutExpired:
                    try:
                        self._proc.terminate()
                        self._proc.wait(timeout=_KILL_GRACE_SECONDS)
                    except subprocess.TimeoutExpired:
                        try:
                            self._proc.kill()
                            self._proc.wait(timeout=_KILL_GRACE_SECONDS)
                        except (OSError, subprocess.TimeoutExpired):
                            pass
                    except OSError:
                        pass

            if self._reader_thread.is_alive():
                self._reader_thread.join(timeout=1.0)
            if self._stderr_thread is not None and self._stderr_thread.is_alive():
                self._stderr_thread.join(timeout=1.0)

            self._fail_all_pending("client closed", returncode=self._proc.poll())


class Sandbox:
    """Scoped handle to a live Verso sandbox managed by a `VersoClient`."""

    def __init__(
        self,
        client: VersoClient,
        sandbox_id: str,
        virtual_mount: str | None = None,
        base_dir: str | None = None,
    ) -> None:
        self._client = client
        self.id = sandbox_id
        self.virtual_mount = virtual_mount
        self.base_dir = base_dir

    def __enter__(self) -> Sandbox:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            self.destroy()
        except VersoError:
            pass

    def fork(self) -> Sandbox:
        child = self._client.fork(self.id)
        return Sandbox(
            client=self._client,
            sandbox_id=child.id,
            virtual_mount=child.virtual_mount,
            base_dir=self.base_dir,
        )

    def destroy(self) -> bool:
        return self._client.destroy(self.id)

    def read(self, path: str) -> str:
        return self._client.read(self.id, path)

    def write(self, path: str, content: str) -> None:
        self._client.write(self.id, path, content)

    def edit(self, path: str, old_text: str, new_text: str) -> None:
        self._client.edit(self.id, path, old_text, new_text)

    def delete(self, path: str) -> None:
        self._client.delete(self.id, path)

    def ls(self, path: str = "") -> list[DirEntry]:
        return self._client.ls(self.id, path)

    def grep(self, pattern: str, path: str | None = None) -> list[GrepMatch]:
        return self._client.grep(self.id, pattern, path)

    def find(self, pattern: str) -> list[str]:
        return self._client.find(self.id, pattern)

    def snapshot(self, name: str) -> SnapshotInfo:
        return self._client.snapshot(self.id, name)

    def restore(self, name: str) -> None:
        self._client.restore(self.id, name)

    def diff(self) -> list[FileChange]:
        return self._client.diff(self.id)

    def bash(self, command: str) -> ExecResult:
        return self._client.bash(self.id, command)

    def exec(self, program: str, args: Sequence[str] | None = None) -> ExecResult:
        return self._client.exec(self.id, program, args)

    def commit(self, target_dir: str | os.PathLike[str] | None = None) -> int:
        resolved = target_dir if target_dir is not None else self.base_dir
        if resolved is None:
            raise VersoError(
                "commit() requires target_dir when the sandbox was not created with base_dir"
            )
        return self._client.commit(self.id, resolved)
