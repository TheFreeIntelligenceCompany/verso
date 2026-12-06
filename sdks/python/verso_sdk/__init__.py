"""Zero-dependency Python SDK for Verso OS sandboxes over `verso rpc`."""

from .client import (
    CheckpointInfo,
    DirEntry,
    ExecResult,
    FileChange,
    GrepMatch,
    RuntimeStats,
    Sandbox,
    SecretSpec,
    SessionInfo,
    SnapshotInfo,
    VersoClient,
    VersoError,
    VersoProcessError,
    VersoRpcError,
    find_verso_bin,
)

__all__ = [
    "CheckpointInfo",
    "CommitReport",
    "DirEntry",
    "ExecResult",
    "FileChange",
    "GrepMatch",
    "RuntimeStats",
    "Sandbox",
    "SecretSpec",
    "SessionInfo",
    "SkippedSymlink",
    "SnapshotInfo",
    "VersoClient",
    "VersoError",
    "VersoProcessError",
    "VersoRpcError",
    "find_verso_bin",
]
