"""Thread-safe, zero-dependency duplex JSONL RPC client for `verso rpc`."""

from __future__ import annotations

import base64
import collections
import json
import os
import queue
import shutil
import subprocess
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

_STDERR_RING_LIMIT = 8 * 1024
_MAX_RPC_LINE_BYTES = 96 * 1024 * 1024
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
    limit_exceeded: str | None = None

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out


@dataclass(frozen=True, slots=True)
class SessionInfo:
    """Snapshot of a long-lived background or PTY session inside a sandbox."""

    session_id: str
    pid: int
    running: bool
    pty: bool
    exit_code: int | None
    timed_out: bool
    duration_us: int
    stdout: str
    stderr: str
    truncated: bool
    limit_exceeded: str | None = None


@dataclass(frozen=True, slots=True)
class CheckpointInfo:
    """Metadata returned by `checkpoint`."""

    checkpoint_dir: str
    sandbox_id: str
    saved_at_secs: int
    schema_version: int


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
class SkippedSymlink:
    """A symlink `commit` did not write to the host, with the reason."""

    path: str
    target: str
    reason: str


@dataclass(frozen=True, slots=True)
class CommitReport:
    """Result of `commit_report`: applied entries and symlinks left out."""

    committed: int
    skipped: list[SkippedSymlink]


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
        self._stream_handlers: dict[int, tuple[Callable[[dict[str, Any]], None], bool]] = {}
        self._event_queue: queue.Queue[
            tuple[Callable[[dict[str, Any]], None], dict[str, Any]] | None
        ] = queue.Queue()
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

        self._event_thread = threading.Thread(
            target=self._dispatch_events,
            name="verso-rpc-events",
            daemon=True,
        )
        self._event_thread.start()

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

    def _dispatch_events(self) -> None:
        while True:
            item = self._event_queue.get()
            if item is None:
                self._event_queue.task_done()
                break
            cb, msg = item
            try:
                cb(msg)
            except Exception:
                pass
            finally:
                self._event_queue.task_done()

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
                if "event" in msg:
                    with self._state_lock:
                        entry = self._stream_handlers.get(req_id)
                        if msg.get("event") == "exit":
                            self._stream_handlers.pop(req_id, None)
                    if entry is not None:
                        self._event_queue.put((entry[0], msg))
                    continue
                with self._state_lock:
                    waiter = self._pending.pop(req_id, None)
                    entry = self._stream_handlers.get(req_id)
                    if entry is not None and (not entry[1] or not msg.get("ok")):
                        self._stream_handlers.pop(req_id, None)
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
            self._stream_handlers.clear()

        for waiter in waiters:
            waiter.error = VersoProcessError(
                f"verso rpc '{waiter.op}' aborted: {reason}",
                returncode=returncode,
                stderr=stderr,
            )
            waiter.event.set()

    def call(
        self,
        op: str,
        *,
        _on_event: Callable[[dict[str, Any]], None] | None = None,
        _keep_stream_handler: bool = False,
        **params: Any,
    ) -> Any:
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
            if _on_event is not None:
                self._stream_handlers[req_id] = (_on_event, _keep_stream_handler)

        try:
            payload = {**params, "id": req_id, "op": op}
            raw = (json.dumps(payload, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
        except (TypeError, ValueError) as exc:
            with self._state_lock:
                self._pending.pop(req_id, None)
                self._stream_handlers.pop(req_id, None)
            raise VersoError(f"Failed to serialize verso rpc '{op}' request: {exc}") from exc

        if len(raw) > _MAX_RPC_LINE_BYTES:
            with self._state_lock:
                self._pending.pop(req_id, None)
                self._stream_handlers.pop(req_id, None)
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
                self._stream_handlers.pop(req_id, None)
            raise VersoProcessError(
                f"Failed to write verso rpc '{op}' request: {exc}",
                returncode=self._proc.poll(),
                stderr=self._stderr_ring.text(),
            ) from exc

        waiter.event.wait()

        if _on_event is not None and not _keep_stream_handler and threading.current_thread() is not self._event_thread:
            self._event_queue.join()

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
        max_cpu_secs: int | None = None,
        max_output_bytes: int | None = None,
        max_memory_mib: int | None = None,
        max_pids: int | None = None,
        allow_deferred_exec_paths: bool | None = None,
        allow_pty: bool | None = None,
        allow_loopback_bind: bool | None = None,
        allowed_bind_ports: Sequence[int] | None = None,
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
        if max_cpu_secs is not None:
            params["max_cpu_secs"] = max_cpu_secs
        if max_output_bytes is not None:
            params["max_output_bytes"] = max_output_bytes
        if max_memory_mib is not None:
            params["max_memory_mib"] = max_memory_mib
        if max_pids is not None:
            params["max_pids"] = max_pids
        if allow_deferred_exec_paths is not None:
            params["allow_deferred_exec_paths"] = allow_deferred_exec_paths
        if allow_pty is not None:
            params["allow_pty"] = allow_pty
        if allow_loopback_bind is not None:
            params["allow_loopback_bind"] = allow_loopback_bind
        if allowed_bind_ports is not None:
            params["allowed_bind_ports"] = list(allowed_bind_ports)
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

    def checkpoint(
        self, sandbox_id: str, checkpoint_dir: str | os.PathLike[str]
    ) -> CheckpointInfo:
        res = self.call(
            "checkpoint", sandbox_id=sandbox_id, checkpoint_dir=os.fspath(checkpoint_dir)
        )
        return CheckpointInfo(
            checkpoint_dir=str(res["checkpoint_dir"]),
            sandbox_id=str(res["sandbox_id"]),
            saved_at_secs=int(res["saved_at_secs"]),
            schema_version=int(res["schema_version"]),
        )

    def resume(
        self,
        checkpoint_dir: str | os.PathLike[str],
        *,
        base_dir: str | os.PathLike[str] | None = None,
        secrets: Sequence[SecretSpec | Mapping[str, Any]] | None = None,
    ) -> Sandbox:
        params: dict[str, Any] = {"checkpoint_dir": os.fspath(checkpoint_dir)}
        base_dir_str: str | None = None
        if base_dir is not None:
            base_dir_str = os.fspath(base_dir)
            params["base_dir"] = base_dir_str
        if secrets is not None:
            params["secrets"] = [
                sec.to_wire() if isinstance(sec, SecretSpec) else dict(sec) for sec in secrets
            ]
        res = self.call("resume", **params)
        sandbox = Sandbox(
            client=self,
            sandbox_id=str(res["sandbox_id"]),
            virtual_mount=res.get("virtual_mount"),
            base_dir=base_dir_str,
        )
        sandbox.quarantined = [
            SkippedSymlink(path=s["path"], target=s["target"], reason=s["reason"])
            for s in res.get("quarantined") or []
        ]
        return sandbox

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

    def read_bytes(self, sandbox_id: str, path: str) -> bytes:
        res = self.call("read", sandbox_id=sandbox_id, path=path, encoding="base64")
        return base64.b64decode(str(res["content"]), validate=True)

    def write(self, sandbox_id: str, path: str, content: str) -> None:
        self.call("write", sandbox_id=sandbox_id, path=path, content=content)

    def write_bytes(self, sandbox_id: str, path: str, content: bytes | bytearray | memoryview) -> None:
        b64 = base64.b64encode(bytes(content)).decode("ascii")
        self.call("write", sandbox_id=sandbox_id, path=path, content=b64, encoding="base64")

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

    @staticmethod
    def _build_stream_callback(
        on_stdout: Callable[[str], None] | None,
        on_stderr: Callable[[str], None] | None,
        on_event: Callable[[dict[str, Any]], None] | None,
    ) -> Callable[[dict[str, Any]], None] | None:
        if on_stdout is None and on_stderr is None and on_event is None:
            return None

        def _dispatch(ev: dict[str, Any]) -> None:
            kind = ev.get("event")
            if kind == "stdout" and on_stdout is not None and "data" in ev:
                on_stdout(str(ev["data"]))
            elif kind == "stderr" and on_stderr is not None and "data" in ev:
                on_stderr(str(ev["data"]))
            if on_event is not None:
                on_event(ev)

        return _dispatch

    @staticmethod
    def _parse_session_info(item: Mapping[str, Any]) -> SessionInfo:
        exit_raw = item.get("exit_code")
        return SessionInfo(
            session_id=str(item["session_id"]),
            pid=int(item["pid"]),
            running=bool(item["running"]),
            pty=bool(item["pty"]),
            exit_code=int(exit_raw) if exit_raw is not None else None,
            timed_out=bool(item["timed_out"]),
            duration_us=int(item["duration_us"]),
            stdout=str(item.get("stdout", "")),
            stderr=str(item.get("stderr", "")),
            truncated=bool(item["truncated"]),
            limit_exceeded=str(item["limit_exceeded"]) if item.get("limit_exceeded") else None,
        )

    def bash(
        self,
        sandbox_id: str,
        command: str,
        *,
        env: Mapping[str, str] | None = None,
        timeout_ms: int | None = None,
        max_cpu_secs: int | None = None,
        max_output_bytes: int | None = None,
        stdin: str | bytes | None = None,
        on_stdout: Callable[[str], None] | None = None,
        on_stderr: Callable[[str], None] | None = None,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> ExecResult:
        params: dict[str, Any] = {"sandbox_id": sandbox_id, "command": command}
        if env is not None:
            params["env"] = dict(env)
        if timeout_ms is not None:
            params["timeout_ms"] = timeout_ms
        if max_cpu_secs is not None:
            params["max_cpu_secs"] = max_cpu_secs
        if max_output_bytes is not None:
            params["max_output_bytes"] = max_output_bytes
        if isinstance(stdin, bytes):
            params["stdin_base64"] = base64.b64encode(stdin).decode("ascii")
        elif stdin is not None:
            params["stdin"] = stdin
        cb = self._build_stream_callback(on_stdout, on_stderr, on_event)
        if cb is not None:
            params["stream"] = True
        res = self.call("bash", _on_event=cb, **params)
        return ExecResult(
            exit_code=int(res["exit_code"]),
            timed_out=bool(res["timed_out"]),
            stdout=str(res["stdout"]),
            stderr=str(res["stderr"]),
            duration_us=int(res["duration_us"]),
            truncated=bool(res["truncated"]),
            limit_exceeded=str(res["limit_exceeded"]) if res.get("limit_exceeded") else None,
        )

    def exec(
        self,
        sandbox_id: str,
        program: str,
        args: Sequence[str] | None = None,
        *,
        env: Mapping[str, str] | None = None,
        timeout_ms: int | None = None,
        max_cpu_secs: int | None = None,
        max_output_bytes: int | None = None,
        stdin: str | bytes | None = None,
        on_stdout: Callable[[str], None] | None = None,
        on_stderr: Callable[[str], None] | None = None,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> ExecResult:
        params: dict[str, Any] = {
            "sandbox_id": sandbox_id,
            "program": program,
            "args": list(args) if args is not None else [],
        }
        if env is not None:
            params["env"] = dict(env)
        if timeout_ms is not None:
            params["timeout_ms"] = timeout_ms
        if max_cpu_secs is not None:
            params["max_cpu_secs"] = max_cpu_secs
        if max_output_bytes is not None:
            params["max_output_bytes"] = max_output_bytes
        if isinstance(stdin, bytes):
            params["stdin_base64"] = base64.b64encode(stdin).decode("ascii")
        elif stdin is not None:
            params["stdin"] = stdin
        cb = self._build_stream_callback(on_stdout, on_stderr, on_event)
        if cb is not None:
            params["stream"] = True
        res = self.call("exec", _on_event=cb, **params)
        return ExecResult(
            exit_code=int(res["exit_code"]),
            timed_out=bool(res["timed_out"]),
            stdout=str(res["stdout"]),
            stderr=str(res["stderr"]),
            duration_us=int(res["duration_us"]),
            truncated=bool(res["truncated"]),
            limit_exceeded=str(res["limit_exceeded"]) if res.get("limit_exceeded") else None,
        )

    def spawn(
        self,
        sandbox_id: str,
        *,
        command: str | None = None,
        program: str | None = None,
        args: Sequence[str] | None = None,
        env: Mapping[str, str] | None = None,
        max_duration_ms: int | None = None,
        max_cpu_secs: int | None = None,
        pty: bool = False,
        rows: int = 24,
        cols: int = 80,
        on_stdout: Callable[[str], None] | None = None,
        on_stderr: Callable[[str], None] | None = None,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"sandbox_id": sandbox_id, "pty": pty, "rows": rows, "cols": cols}
        if command is not None:
            params["command"] = command
        elif program is not None:
            params["program"] = program
            params["args"] = list(args) if args is not None else []
        else:
            raise ValueError("spawn() requires either command or program")
        if env is not None:
            params["env"] = dict(env)
        if max_duration_ms is not None:
            params["max_duration_ms"] = max_duration_ms
        if max_cpu_secs is not None:
            params["max_cpu_secs"] = max_cpu_secs
        cb = self._build_stream_callback(on_stdout, on_stderr, on_event)
        if cb is not None:
            params["stream"] = True
        return dict(
            self.call(
                "spawn",
                _on_event=cb,
                _keep_stream_handler=cb is not None,
                **params,
            )
        )

    def write_stdin(
        self,
        sandbox_id: str,
        session_id: str,
        data: str | bytes | bytearray | memoryview | None = None,
        *,
        eof: bool = False,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"sandbox_id": sandbox_id, "session_id": session_id, "eof": eof}
        if isinstance(data, (bytes, bytearray, memoryview)):
            params["data"] = base64.b64encode(bytes(data)).decode("ascii")
            params["encoding"] = "base64"
        elif data is not None:
            params["data"] = data
            params["encoding"] = "utf8"
        return dict(self.call("stdin", **params))

    def resize(self, sandbox_id: str, session_id: str, rows: int, cols: int) -> None:
        self.call("resize", sandbox_id=sandbox_id, session_id=session_id, rows=rows, cols=cols)

    def signal(self, sandbox_id: str, session_id: str, sig: str | int = "SIGTERM") -> None:
        self.call("signal", sandbox_id=sandbox_id, session_id=session_id, signal=sig)

    def kill(self, sandbox_id: str, session_id: str) -> bool:
        res = self.call("kill", sandbox_id=sandbox_id, session_id=session_id)
        return bool(res.get("killed", False))

    def wait(
        self, sandbox_id: str, session_id: str, *, timeout_ms: int | None = None
    ) -> SessionInfo:
        params: dict[str, Any] = {"sandbox_id": sandbox_id, "session_id": session_id}
        if timeout_ms is not None:
            params["timeout_ms"] = timeout_ms
        return self._parse_session_info(self.call("wait", **params))

    def ps(self, sandbox_id: str) -> list[SessionInfo]:
        res = self.call("ps", sandbox_id=sandbox_id)
        return [self._parse_session_info(item) for item in res]

    def commit(self, sandbox_id: str, target_dir: str | os.PathLike[str]) -> int:
        return self.commit_report(sandbox_id, target_dir).committed

    def commit_report(
        self, sandbox_id: str, target_dir: str | os.PathLike[str]
    ) -> CommitReport:
        res = self.call("commit", sandbox_id=sandbox_id, target_dir=os.fspath(target_dir))
        skipped = [
            SkippedSymlink(path=s["path"], target=s["target"], reason=s["reason"])
            for s in res.get("skipped", [])
        ]
        return CommitReport(committed=int(res["committed"]), skipped=skipped)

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
            self._event_queue.put(None)
            if self._event_thread.is_alive() and threading.current_thread() is not self._event_thread:
                self._event_thread.join(timeout=1.0)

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
        # Set by `resume`: checkpoint symlinks left out because they are no longer allowed.
        self.quarantined: list[SkippedSymlink] = []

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

    def read_bytes(self, path: str) -> bytes:
        return self._client.read_bytes(self.id, path)

    def write(self, path: str, content: str) -> None:
        self._client.write(self.id, path, content)

    def write_bytes(self, path: str, content: bytes | bytearray | memoryview) -> None:
        self._client.write_bytes(self.id, path, content)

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

    def bash(self, command: str, **kwargs: Any) -> ExecResult:
        return self._client.bash(self.id, command, **kwargs)

    def exec(self, program: str, args: Sequence[str] | None = None, **kwargs: Any) -> ExecResult:
        return self._client.exec(self.id, program, args, **kwargs)

    def checkpoint(self, checkpoint_dir: str | os.PathLike[str]) -> CheckpointInfo:
        return self._client.checkpoint(self.id, checkpoint_dir)

    def spawn(self, **kwargs: Any) -> dict[str, Any]:
        return self._client.spawn(self.id, **kwargs)

    def write_stdin(
        self, session_id: str, data: str | bytes | None = None, *, eof: bool = False
    ) -> dict[str, Any]:
        return self._client.write_stdin(self.id, session_id, data, eof=eof)

    def resize(self, session_id: str, rows: int, cols: int) -> None:
        self._client.resize(self.id, session_id, rows, cols)

    def signal(self, session_id: str, sig: str | int = "SIGTERM") -> None:
        self._client.signal(self.id, session_id, sig)

    def kill(self, session_id: str) -> bool:
        return self._client.kill(self.id, session_id)

    def wait(self, session_id: str, *, timeout_ms: int | None = None) -> SessionInfo:
        return self._client.wait(self.id, session_id, timeout_ms=timeout_ms)

    def ps(self) -> list[SessionInfo]:
        return self._client.ps(self.id)

    def commit(self, target_dir: str | os.PathLike[str] | None = None) -> int:
        return self.commit_report(target_dir).committed

    def commit_report(self, target_dir: str | os.PathLike[str] | None = None) -> CommitReport:
        """Like `commit`, but also returns the symlinks that were not written."""
        resolved = target_dir if target_dir is not None else self.base_dir
        if resolved is None:
            raise VersoError(
                "commit() requires target_dir when the sandbox was not created with base_dir"
            )
        return self._client.commit_report(self.id, resolved)
