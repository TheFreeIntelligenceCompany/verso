"""Thin console entry point invoking the bundled or installed `verso` binary."""

from __future__ import annotations

import os
import subprocess
import sys

from .client import VersoProcessError, find_verso_bin


def main() -> None:
    try:
        bin_path = find_verso_bin()
    except VersoProcessError as exc:
        sys.stderr.write(f"verso error: {exc}\n")
        raise SystemExit(1) from exc

    argv = [bin_path, *sys.argv[1:]]
    if os.name != "nt":
        os.execv(bin_path, argv)
    raise SystemExit(subprocess.call(argv))


if __name__ == "__main__":
    main()
