#!/usr/bin/env python3
"""Generate a verified Homebrew formula (`verso.rb`) from release `SHA256SUMS.txt`."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

SHA_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$")
TAG_RE = re.compile(r"^v([0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z._-]+)?)$")


def parse_sums(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        m = SHA_LINE_RE.match(line)
        if m:
            out[m.group(2)] = m.group(1).lower()
    return out


def render_formula(tag: str, version: str, repo: str, sums: dict[str, str]) -> str:
    base = f"https://github.com/{repo}/releases/download/{tag}"
    mac_arm = f"verso-{tag}-aarch64-apple-darwin.tar.gz"
    lin_x64 = f"verso-{tag}-x86_64-unknown-linux-gnu.tar.gz"
    lin_arm = f"verso-{tag}-aarch64-unknown-linux-gnu.tar.gz"

    missing = [name for name in (mac_arm, lin_x64, lin_arm) if name not in sums]
    if missing:
        raise SystemExit(f"ERROR: missing expected archives in SHA256SUMS.txt: {missing}")

    return f'''class Verso < Formula
  desc "High-density copy-on-write OS sandbox engine for AI coding agents"
  homepage "https://github.com/{repo}"
  version "{version}"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "{base}/{mac_arm}"
      sha256 "{sums[mac_arm]}"
    else
      odie "Prebuilt macOS binaries target Apple Silicon (arm64). Install from source with `cargo install verso-cli`."
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "{base}/{lin_x64}"
      sha256 "{sums[lin_x64]}"
    elsif Hardware::CPU.arm?
      url "{base}/{lin_arm}"
      sha256 "{sums[lin_arm]}"
    end
  end

  def install
    bin.install "verso"
    bin.install "verso-worker"
    doc.install "README.md", "LICENSE" if File.exist?("README.md")
  end

  test do
    assert_match "verso #{{version}}", shell_output("#{{bin}}/verso --version")
    assert_match "verso-worker #{{version}}", shell_output("#{{bin}}/verso-worker --version")
  end
end
'''


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tag", required=True, help="Release tag (e.g. v0.1.1)")
    ap.add_argument("--sums", required=True, type=Path, help="Path to SHA256SUMS.txt")
    ap.add_argument("--out", required=True, type=Path, help="Output path for verso.rb")
    ap.add_argument(
        "--repo",
        default="TheFreeIntelligenceCompany/verso",
        help="GitHub owner/repo",
    )
    args = ap.parse_args()

    m = TAG_RE.match(args.tag)
    if not m:
        sys.exit(f"ERROR: invalid tag '{args.tag}' (expected vX.Y.Z)")
    version = m.group(1)

    sums = parse_sums(args.sums)
    formula = render_formula(args.tag, version, args.repo, sums)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(formula, encoding="utf-8")
    print(f"Generated Homebrew formula {args.out} for {args.tag}")


if __name__ == "__main__":
    main()
