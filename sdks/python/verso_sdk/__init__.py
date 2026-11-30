"""Zero-dependency Python SDK for Verso OS sandboxes over `verso rpc`."""

from .client import (
    DirEntry,
    ExecResult,
    FileChange,
    GrepMatch,
    RuntimeStats,
    Sandbox,
    SecretSpec,
    SnapshotInfo,
    VersoClient,
    VersoError,
    VersoProcessError,
    VersoRpcError,
    find_verso_bin,
)

__all__ = [
    "DirEntry",
    "ExecResult",
    "FileChange",
    "GrepMatch",
    "RuntimeStats",
    "Sandbox",
    "SecretSpec",
    "SnapshotInfo",
    "VersoClient",
    "VersoError",
    "VersoProcessError",
    "VersoRpcError",
    "find_verso_bin",
]
