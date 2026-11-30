#!/usr/bin/env node
/**
 * Build binary-bundled npm packages (`@thefreeintelligencecompany/verso-<os>-<cpu>`
 * + `@thefreeintelligencecompany/verso-sdk`) from GitHub Release archives in `dist/`.
 *
 * Zero external dependencies — uses Node stdlib + system `tar`/`unzip` + `npm pack`.
 *
 * Usage:
 *   node scripts/package-npm.mjs --version 0.1.1 --dist-dir dist --out-dir dist-npm [--tsc /path/to/tsc]
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const REPO_URL = "https://github.com/TheFreeIntelligenceCompany/verso";

const PLATFORMS = [
  {
    pkgName: "@thefreeintelligencecompany/verso-darwin-arm64",
    target: "aarch64-apple-darwin",
    osField: ["darwin"],
    cpuField: ["arm64"],
    ext: "tar.gz",
    binExt: "",
  },
  {
    pkgName: "@thefreeintelligencecompany/verso-linux-x64",
    target: "x86_64-unknown-linux-gnu",
    osField: ["linux"],
    cpuField: ["x64"],
    ext: "tar.gz",
    binExt: "",
  },
  {
    pkgName: "@thefreeintelligencecompany/verso-linux-arm64",
    target: "aarch64-unknown-linux-gnu",
    osField: ["linux"],
    cpuField: ["arm64"],
    ext: "tar.gz",
    binExt: "",
  },
  {
    pkgName: "@thefreeintelligencecompany/verso-win32-x64",
    target: "x86_64-pc-windows-msvc",
    osField: ["win32"],
    cpuField: ["x64"],
    ext: "zip",
    binExt: ".exe",
  },
];

function parseArgs(argv) {
  const opts = {
    version: "",
    distDir: "",
    outDir: "",
    tscBin: "",
    allowPartial: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--version" && argv[i + 1]) {
      opts.version = argv[++i].replace(/^v/, "");
    } else if (a === "--dist-dir" && argv[i + 1]) {
      opts.distDir = path.resolve(argv[++i]);
    } else if (a === "--out-dir" && argv[i + 1]) {
      opts.outDir = path.resolve(argv[++i]);
    } else if (a === "--tsc" && argv[i + 1]) {
      opts.tscBin = argv[++i];
    } else if (a === "--allow-partial") {
      opts.allowPartial = true;
    } else if (a === "-h" || a === "--help") {
      console.log(
        "Usage: node scripts/package-npm.mjs --version <X.Y.Z> --dist-dir <DIR> --out-dir <DIR> [--tsc <PATH>] [--allow-partial]",
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown option: ${a}`);
    }
  }
  if (!opts.version || !opts.distDir || !opts.outDir) {
    throw new Error("--version, --dist-dir, and --out-dir are required");
  }
  return opts;
}

function extractArchive(archivePath, ext, destDir) {
  fs.mkdirSync(destDir, { recursive: true });
  if (ext === "tar.gz") {
    execFileSync("tar", ["-xzf", archivePath, "-C", destDir], { stdio: "inherit" });
  } else if (ext === "zip") {
    execFileSync("python3", ["-m", "zipfile", "-e", archivePath, destDir], { stdio: "inherit" });
  } else {
    throw new Error(`Unsupported archive ext: ${ext}`);
  }
}

function packDir(pkgDir, outDir) {
  const out = execFileSync("npm", ["pack", "--pack-destination", outDir], {
    cwd: pkgDir,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "inherit"],
  });
  const lines = out
    .trim()
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  return path.join(outDir, lines[lines.length - 1]);
}

function compileSdkTypeScript(stageRoot, stageMainDir, tscBin) {
  const tsconfigPath = path.join(stageMainDir, "tsconfig.build.json");
  if (tscBin) {
    execFileSync(tscBin, ["-p", tsconfigPath], { cwd: stageMainDir, stdio: "inherit" });
    return;
  }

  // Install typescript + @types/node into an isolated scratch prefix (never bundled into the tarball).
  const toolsDir = path.join(stageRoot, "ts-tools");
  fs.mkdirSync(toolsDir, { recursive: true });
  execFileSync(
    "npm",
    ["install", "--no-audit", "--no-fund", "--prefix", toolsDir, "typescript@5", "@types/node@22"],
    { cwd: toolsDir, stdio: "inherit" },
  );
  const localTsc = path.join(
    toolsDir,
    "node_modules",
    ".bin",
    process.platform === "win32" ? "tsc.cmd" : "tsc",
  );
  const typeRoots = path.join(toolsDir, "node_modules", "@types");
  // Link @types into stageMainDir/node_modules for tsc resolution, then delete before `npm pack`.
  const stageNodeModules = path.join(stageMainDir, "node_modules");
  fs.mkdirSync(stageNodeModules, { recursive: true });
  fs.symlinkSync(typeRoots, path.join(stageNodeModules, "@types"), "junction");
  try {
    execFileSync(localTsc, ["-p", tsconfigPath], { cwd: stageMainDir, stdio: "inherit" });
  } finally {
    fs.rmSync(stageNodeModules, { recursive: true, force: true });
  }
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const tag = `v${opts.version}`;
  fs.mkdirSync(opts.outDir, { recursive: true });

  const stageRoot = fs.mkdtempSync(path.join(os.tmpdir(), "verso-npm-pack-"));
  const packedFiles = [];

  try {
    // 1. Pack platform binary packages
    for (const p of PLATFORMS) {
      const dirName = `verso-${tag}-${p.target}`;
      const archivePath = path.join(opts.distDir, `${dirName}.${p.ext}`);
      if (!fs.existsSync(archivePath)) {
        if (opts.allowPartial) {
          console.log(`Skipping missing platform archive: ${archivePath}`);
          continue;
        }
        throw new Error(`Missing required release archive: ${archivePath}`);
      }

      const extractDir = path.join(stageRoot, `extract-${p.target}`);
      extractArchive(archivePath, p.ext, extractDir);

      const srcVerso = path.join(extractDir, dirName, `verso${p.binExt}`);
      const srcWorker = path.join(extractDir, dirName, `verso-worker${p.binExt}`);
      if (!fs.existsSync(srcVerso) || !fs.existsSync(srcWorker)) {
        throw new Error(`Archive ${archivePath} missing verso or verso-worker binaries`);
      }

      const pkgStage = path.join(stageRoot, `pkg-${p.target}`);
      const binDir = path.join(pkgStage, "bin");
      fs.mkdirSync(binDir, { recursive: true });

      const dstVerso = path.join(binDir, `verso${p.binExt}`);
      const dstWorker = path.join(binDir, `verso-worker${p.binExt}`);
      fs.copyFileSync(srcVerso, dstVerso);
      fs.copyFileSync(srcWorker, dstWorker);
      if (p.binExt === "") {
        fs.chmodSync(dstVerso, 0o755);
        fs.chmodSync(dstWorker, 0o755);
      }

      fs.copyFileSync(path.join(REPO_ROOT, "LICENSE"), path.join(pkgStage, "LICENSE"));
      fs.writeFileSync(
        path.join(pkgStage, "README.md"),
        `# ${p.pkgName}\n\nPrebuilt native Verso binaries (\`verso\` and \`verso-worker\`) for \`${p.target}\`.\nInstalled automatically as an optional dependency of \`@thefreeintelligencecompany/verso-sdk\`.\n`,
      );
      fs.writeFileSync(
        path.join(pkgStage, "package.json"),
        JSON.stringify(
          {
            name: p.pkgName,
            version: opts.version,
            description: `Prebuilt Verso OS sandbox binaries for ${p.target}.`,
            os: p.osField,
            cpu: p.cpuField,
            files: ["bin", "LICENSE", "README.md"],
            preferUnplugged: true,
            repository: { type: "git", url: `${REPO_URL}.git` },
            license: "MIT",
          },
          null,
          2,
        ) + "\n",
      );

      const tgz = packDir(pkgStage, opts.outDir);
      packedFiles.push(tgz);
      console.log(`Packed ${p.pkgName} -> ${path.basename(tgz)}`);
    }

    // 2. Compile & pack main @thefreeintelligencecompany/verso-sdk package
    const sdkSrc = path.join(REPO_ROOT, "sdks", "typescript");
    const mainStage = path.join(stageRoot, "pkg-main");
    fs.mkdirSync(path.join(mainStage, "src"), { recursive: true });
    fs.mkdirSync(path.join(mainStage, "bin"), { recursive: true });

    fs.copyFileSync(path.join(sdkSrc, "src", "index.ts"), path.join(mainStage, "src", "index.ts"));
    fs.copyFileSync(path.join(sdkSrc, "bin", "verso.mjs"), path.join(mainStage, "bin", "verso.mjs"));
    fs.chmodSync(path.join(mainStage, "bin", "verso.mjs"), 0o755);
    fs.copyFileSync(
      path.join(sdkSrc, "tsconfig.build.json"),
      path.join(mainStage, "tsconfig.build.json"),
    );
    fs.copyFileSync(path.join(REPO_ROOT, "LICENSE"), path.join(mainStage, "LICENSE"));
    fs.copyFileSync(path.join(REPO_ROOT, "sdks", "README.md"), path.join(mainStage, "README.md"));

    const srcPkg = JSON.parse(fs.readFileSync(path.join(sdkSrc, "package.json"), "utf8"));
    const optDeps = {};
    for (const p of PLATFORMS) {
      optDeps[p.pkgName] = opts.version;
    }
    const publishPkg = {
      name: srcPkg.name,
      version: opts.version,
      description: srcPkg.description,
      type: "module",
      main: "./dist/index.js",
      types: "./dist/index.d.ts",
      bin: { verso: "./bin/verso.mjs" },
      exports: {
        ".": {
          types: "./dist/index.d.ts",
          default: "./dist/index.js",
        },
      },
      files: ["dist", "bin", "README.md", "LICENSE"],
      optionalDependencies: optDeps,
      repository: srcPkg.repository,
      keywords: srcPkg.keywords,
      engines: srcPkg.engines,
      license: srcPkg.license,
    };
    // Write package.json (with `"type": "module"`) BEFORE running `tsc` so NodeNext emits ESM.
    fs.writeFileSync(path.join(mainStage, "package.json"), JSON.stringify(publishPkg, null, 2) + "\n");

    compileSdkTypeScript(stageRoot, mainStage, opts.tscBin);

    const mainTgz = packDir(mainStage, opts.outDir);
    packedFiles.push(mainTgz);
    console.log(`Packed ${publishPkg.name} -> ${path.basename(mainTgz)}`);

    // Write manifest for publish.yml (platform packages MUST publish before main package)
    const manifest = {
      version: opts.version,
      platform_tarballs: packedFiles.slice(0, -1).map((f) => path.basename(f)),
      main_tarball: path.basename(mainTgz),
    };
    fs.writeFileSync(
      path.join(opts.outDir, "npm-manifest.json"),
      JSON.stringify(manifest, null, 2) + "\n",
    );
  } finally {
    fs.rmSync(stageRoot, { recursive: true, force: true });
  }
}

main();
