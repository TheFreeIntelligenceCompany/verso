#!/usr/bin/env python3
"""Build PEP 427 binary-bundled platform wheels + sdist for `verso-sdk`.

Zero third-party dependencies (pure Python 3.10+ stdlib). Reads release archives
(`verso-v<VER>-<target>.{tar.gz,zip}`) from `--dist-dir` and produces:
  - verso_sdk-<VER>-py3-none-macosx_11_0_arm64.whl
  - verso_sdk-<VER>-py3-none-manylinux_2_35_x86_64.whl
  - verso_sdk-<VER>-py3-none-manylinux_2_35_aarch64.whl
  - verso_sdk-<VER>-py3-none-win_amd64.whl
  - verso_sdk-<VER>.tar.gz  (pure-Python sdist)
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import os
import stat
import tarfile
import tempfile
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PY_SDK_DIR = REPO_ROOT / "sdks" / "python"

PLATFORMS = [
    ("aarch64-apple-darwin", "tar.gz", "", "macosx_11_0_arm64"),
    ("x86_64-unknown-linux-gnu", "tar.gz", "", "manylinux_2_35_x86_64"),
    ("aarch64-unknown-linux-gnu", "tar.gz", "", "manylinux_2_35_aarch64"),
    ("x86_64-pc-windows-msvc", "zip", ".exe", "win_amd64"),
]

SOURCE_PY_FILES = [
    "verso_sdk/__init__.py",
    "verso_sdk/client.py",
    "verso_sdk/_cli.py",
]


def record_hash(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return "sha256=" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def make_metadata(version: str, readme: str) -> bytes:
    header = "\n".join(
        [
            "Metadata-Version: 2.1",
            "Name: verso-sdk",
            f"Version: {version}",
            "Summary: Zero-dependency Python SDK (and bundled CLI) for Verso OS sandboxes over `verso rpc`.",
            "Home-page: https://github.com/TheFreeIntelligenceCompany/verso",
            "Author: TheFreeIntelligenceCompany",
            "License: MIT",
            "Project-URL: Repository, https://github.com/TheFreeIntelligenceCompany/verso",
            "Project-URL: Issues, https://github.com/TheFreeIntelligenceCompany/verso/issues",
            "Keywords: verso,sandbox,ai-agents,mcp,cow,microvm",
            "Classifier: Development Status :: 3 - Alpha",
            "Classifier: Intended Audience :: Developers",
            "Classifier: License :: OSI Approved :: MIT License",
            "Classifier: Programming Language :: Python :: 3",
            "Classifier: Programming Language :: Python :: 3.10",
            "Classifier: Programming Language :: Python :: 3.11",
            "Classifier: Programming Language :: Python :: 3.12",
            "Classifier: Programming Language :: Python :: 3.13",
            "Requires-Python: >=3.10",
            "Description-Content-Type: text/markdown",
            "",
        ]
    )
    return (header + "\n" + readme).encode("utf-8")


def extract_binaries(
    archive_path: Path, ext: str, dir_name: str, bin_ext: str
) -> tuple[bytes, bytes]:
    verso_member = f"{dir_name}/verso{bin_ext}"
    worker_member = f"{dir_name}/verso-worker{bin_ext}"
    if ext == "tar.gz":
        with tarfile.open(archive_path, "r:gz") as tf:
            verso_f = tf.extractfile(verso_member)
            worker_f = tf.extractfile(worker_member)
            if verso_f is None or worker_f is None:
                raise RuntimeError(f"{archive_path} missing {verso_member} or {worker_member}")
            return verso_f.read(), worker_f.read()
    elif ext == "zip":
        with zipfile.ZipFile(archive_path, "r") as zf:
            return zf.read(verso_member), zf.read(worker_member)
    raise ValueError(f"Unsupported archive extension: {ext}")


def write_zip_entry(
    zf: zipfile.ZipFile,
    arcname: str,
    data: bytes,
    mode: int,
    records: list[str],
) -> None:
    zi = zipfile.ZipInfo(arcname, date_time=(1980, 1, 1, 0, 0, 0))
    zi.create_system = 3  # Unix permissions respected by pip/uv/wheel installers
    zi.external_attr = (stat.S_IFREG | mode) << 16
    zi.compress_type = zipfile.ZIP_DEFLATED
    zf.writestr(zi, data)
    records.append(f"{arcname},{record_hash(data)},{len(data)}")


def build_platform_wheel(
    version: str,
    plat_tag: str,
    bin_ext: str,
    verso_bytes: bytes,
    worker_bytes: bytes,
    out_dir: Path,
) -> Path:
    dist_info = f"verso_sdk-{version}.dist-info"
    whl_path = out_dir / f"verso_sdk-{version}-py3-none-{plat_tag}.whl"
    readme = (PY_SDK_DIR / "README.md").read_text(encoding="utf-8")
    license_bytes = (REPO_ROOT / "LICENSE").read_bytes()

    records: list[str] = []
    with zipfile.ZipFile(whl_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in SOURCE_PY_FILES:
            data = (PY_SDK_DIR / rel).read_bytes()
            write_zip_entry(zf, rel, data, 0o644, records)

        # Bundle native binaries with 0o755 executable permissions
        write_zip_entry(zf, f"verso_sdk/_bin/verso{bin_ext}", verso_bytes, 0o755, records)
        write_zip_entry(
            zf, f"verso_sdk/_bin/verso-worker{bin_ext}", worker_bytes, 0o755, records
        )

        # dist-info metadata
        write_zip_entry(
            zf, f"{dist_info}/METADATA", make_metadata(version, readme), 0o644, records
        )
        wheel_meta = (
            "Wheel-Version: 1.0\n"
            "Generator: verso-package-pypi-wheels\n"
            "Root-Is-Purelib: false\n"
            f"Tag: py3-none-{plat_tag}\n"
        ).encode("utf-8")
        write_zip_entry(zf, f"{dist_info}/WHEEL", wheel_meta, 0o644, records)
        entry_points = b"[console_scripts]\nverso = verso_sdk._cli:main\n"
        write_zip_entry(zf, f"{dist_info}/entry_points.txt", entry_points, 0o644, records)
        write_zip_entry(zf, f"{dist_info}/LICENSE", license_bytes, 0o644, records)

        # RECORD must list itself with empty hash and size
        record_path = f"{dist_info}/RECORD"
        records.append(f"{record_path},,")
        record_bytes = ("\n".join(records) + "\n").encode("utf-8")
        zi = zipfile.ZipInfo(record_path, date_time=(1980, 1, 1, 0, 0, 0))
        zi.create_system = 3
        zi.external_attr = (stat.S_IFREG | 0o644) << 16
        zi.compress_type = zipfile.ZIP_DEFLATED
        zf.writestr(zi, record_bytes)

    return whl_path


def build_sdist(version: str, out_dir: Path) -> Path:
    sdist_root = f"verso_sdk-{version}"
    sdist_path = out_dir / f"{sdist_root}.tar.gz"
    readme = (PY_SDK_DIR / "README.md").read_text(encoding="utf-8")
    pkg_info = make_metadata(version, readme)

    sdist_files: list[tuple[str, bytes]] = [
        ("PKG-INFO", pkg_info),
        ("pyproject.toml", (PY_SDK_DIR / "pyproject.toml").read_bytes()),
        ("README.md", readme.encode("utf-8")),
        ("LICENSE", (REPO_ROOT / "LICENSE").read_bytes()),
    ]
    for rel in SOURCE_PY_FILES:
        sdist_files.append((rel, (PY_SDK_DIR / rel).read_bytes()))

    with tarfile.open(sdist_path, "w:gz") as tf:
        for rel, data in sorted(sdist_files, key=lambda x: x[0]):
            ti = tarfile.TarInfo(name=f"{sdist_root}/{rel}")
            ti.size = len(data)
            ti.mode = 0o644
            ti.mtime = 0
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            tf.addfile(ti, io.BytesIO(data))
    return sdist_path


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--version", required=True, help="Package version (e.g. 0.1.1)")
    ap.add_argument("--dist-dir", required=True, type=Path, help="Directory with release archives")
    ap.add_argument("--out-dir", required=True, type=Path, help="Output directory for wheels/sdist")
    ap.add_argument(
        "--allow-partial",
        action="store_true",
        help="Skip missing platform archives (for single-host local testing)",
    )
    args = ap.parse_args()

    version = args.version.lstrip("v")
    tag = f"v{version}"
    args.out_dir.mkdir(parents=True, exist_ok=True)

    built: list[Path] = []
    for target, ext, bin_ext, plat_tag in PLATFORMS:
        dir_name = f"verso-{tag}-{target}"
        archive_path = args.dist_dir / f"{dir_name}.{ext}"
        if not archive_path.is_file():
            if args.allow_partial:
                print(f"Skipping missing platform archive: {archive_path}")
                continue
            raise SystemExit(f"ERROR: missing required release archive {archive_path}")

        verso_bytes, worker_bytes = extract_binaries(archive_path, ext, dir_name, bin_ext)
        whl = build_platform_wheel(
            version, plat_tag, bin_ext, verso_bytes, worker_bytes, args.out_dir
        )
        built.append(whl)
        print(f"Built wheel: {whl.name} ({whl.stat().st_size / (1024 * 1024):.2f} MiB)")

    sdist = build_sdist(version, args.out_dir)
    built.append(sdist)
    print(f"Built sdist: {sdist.name} ({sdist.stat().st_size / 1024:.1f} KiB)")

    if not built:
        raise SystemExit("ERROR: no Python distributions built")


if __name__ == "__main__":
    main()
