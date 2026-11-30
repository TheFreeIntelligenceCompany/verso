#!/usr/bin/env node
import { spawn } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const PLATFORM_PACKAGES = {
  "darwin-arm64": "@thefreeintelligencecompany/verso-darwin-arm64",
  "linux-x64": "@thefreeintelligencecompany/verso-linux-x64",
  "linux-arm64": "@thefreeintelligencecompany/verso-linux-arm64",
  "win32-x64": "@thefreeintelligencecompany/verso-win32-x64",
};

function findBundledBin() {
  const pkgName = PLATFORM_PACKAGES[`${process.platform}-${process.arch}`];
  if (!pkgName) return null;
  const exe = process.platform === "win32" ? "verso.exe" : "verso";
  try {
    const req = createRequire(import.meta.url);
    const pkgJson = req.resolve(`${pkgName}/package.json`);
    const binPath = path.join(path.dirname(pkgJson), "bin", exe);
    if (fs.existsSync(binPath) && fs.statSync(binPath).isFile()) {
      return binPath;
    }
  } catch {
    // Platform optionalDependency not installed; fall through.
  }
  return null;
}

function findLocalOrPathBin() {
  if (process.env.VERSO_BIN && process.env.VERSO_BIN.trim()) {
    return process.env.VERSO_BIN.trim();
  }
  const bundled = findBundledBin();
  if (bundled) return bundled;

  const exe = process.platform === "win32" ? "verso.exe" : "verso";
  let cur = path.dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 6; i++) {
    for (const rel of [path.join("target", "release", exe), path.join("target", "debug", exe)]) {
      const cand = path.join(cur, rel);
      if (fs.existsSync(cand) && fs.statSync(cand).isFile()) {
        return cand;
      }
    }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return exe;
}

const bin = findLocalOrPathBin();
const child = spawn(bin, process.argv.slice(2), { stdio: "inherit" });
child.on("error", (err) => {
  console.error(
    `verso: failed to execute '${bin}': ${err.message}\n` +
      `Install Verso via https://github.com/TheFreeIntelligenceCompany/verso or set VERSO_BIN.`,
  );
  process.exit(1);
});
child.on("exit", (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
  } else {
    process.exit(code ?? 1);
  }
});
