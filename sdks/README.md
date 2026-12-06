# Verso SDKs

Zero-dependency TypeScript, Python, and Go SDKs wrapping `verso rpc` over newline-delimited JSON (JSONL) stdin/stdout pipes.

## Shared Design

- **Zero third-party dependencies** across all three packages (stdlib only).
- **Full 26-op RPC surface**: `stats`, `create`, `fork`, `destroy`, `read` (UTF-8 & binary `readBytes`/`read_bytes`/`ReadBytes`), `write` (UTF-8 & binary `writeBytes`/`write_bytes`/`WriteBytes`), `edit`, `delete`, `ls`, `grep`, `find`, `snapshot`, `restore`, `diff`, `bash`/`exec` (with per-command `env`, `stdin`, configurable CPU/output/timeout limits, and live `stdout`/`stderr` streaming callbacks), disk persistence (`checkpoint`/`resume`), long-lived interactive/PTY sessions (`spawn`, `stdin`, `resize`, `signal`, `kill`, `wait`, `ps`), and opt-in `commit`.
- **Fail-closed `commit`**: `--allow-commit` is only passed to `verso rpc` when explicitly enabled (`allowCommit: true` / `allow_commit=True` / `AllowCommit: true`).
- **Concurrent request-ID multiplexing & live streaming**: parallel `bash`/`exec`/`wait` calls across forked sandboxes resolve out of order while live `"stdout"`/`"stderr"`/`"exit"` frames route to their request callbacks without head-of-line blocking.
- **Automatic binary discovery**: explicit option -> `VERSO_BIN` env var -> bundled package binary (`@thefreeintelligencecompany/verso-<os>-<cpu>/bin/` or `verso_sdk/_bin/`) -> repo `target/release/verso` -> `target/debug/verso` -> `verso` on `PATH`.
- **Clean process teardown**: closes `stdin` so `verso rpc` drains in-flight execs cleanly, with a bounded timeout before `SIGTERM`/`SIGKILL` escalation.

Published npm (`@thefreeintelligencecompany/verso-sdk`) and PyPI (`verso-sdk`) distributions bundle prebuilt native `verso` and `verso-worker` binaries automatically. When developing from a source checkout, build the binary first (or install via [docs/distribution.md](../docs/distribution.md)):

```bash
cargo build --release
```

---

## TypeScript (`@thefreeintelligencecompany/verso-sdk` · `sdks/typescript`)

Runs natively in both **Node 20+** and **Bun 1.x**, implementing `AsyncDisposable` (`await using`). Published packages automatically install the matching platform binary package (`@thefreeintelligencecompany/verso-{darwin-arm64,linux-x64,linux-arm64,win32-x64}`) via `optionalDependencies`, and also expose the `verso` CLI for `npx`:

```bash
npm install @thefreeintelligencecompany/verso-sdk
# or run the CLI / MCP server directly:
npx -y @thefreeintelligencecompany/verso-sdk mcp -d .
```

```ts
import { VersoClient } from "@thefreeintelligencecompany/verso-sdk";
// (or from a source checkout: "./sdks/typescript/src/index.ts")

await using client = new VersoClient({ maxConcurrent: 4 });
await using sb = await client.create({ baseDir: "." });

await sb.write("hello.txt", "Hello Verso!\n");
const [a, b] = await Promise.all([sb.fork(), sb.fork()]);
const [ra, rb] = await Promise.all([
  a.bash("cat hello.txt"),
  b.exec("/bin/echo", ["isolated"]),
]);
console.log(ra.stdout.trim(), rb.stdout.trim());
```

Run tests:

```bash
cd sdks/typescript
bun test
# or with Node 22.6+ / 24+:
node --test test/sdk.test.ts
```

---

## Python (`verso-sdk` · `sdks/python`)

Requires Python 3.10+ (stdlib only), thread-safe with frozen slotted dataclasses and `with` context managers. Published platform wheels (`macosx_11_0_arm64`, `manylinux_2_35_x86_64`, `manylinux_2_35_aarch64`, `win_amd64`) bundle `verso` and `verso-worker` in `verso_sdk/_bin/` and expose the `verso` CLI entry point:

```bash
pip install verso-sdk
# or ephemeral CLI / MCP via uvx:
uvx --from verso-sdk verso mcp -d .
# or editable install from a source checkout:
pip install -e ./sdks/python
```

Usage:

```python
from verso_sdk import VersoClient

with VersoClient(max_concurrent=4) as client:
    with client.create(base_dir=".") as sb:
        sb.write("hello.txt", "Hello Verso!\n")
        res = sb.bash("cat hello.txt")
        print(res.ok, res.stdout.strip())
```

Run tests:

```bash
PYTHONPATH=sdks/python python3 -m unittest discover -s sdks/python/tests -v
```

---

## Go (`github.com/TheFreeIntelligenceCompany/verso/sdks/go`)

Requires Go 1.22+ (stdlib only), full `context.Context` support, race-free goroutine multiplexing, and `errors.Is`/`errors.As` error types (`*RPCError`, `ErrClosed`, `ErrBinaryNotFound`).

```bash
go get github.com/TheFreeIntelligenceCompany/verso/sdks/go@v0.1.2
```

```go
package main

import (
	"context"
	"fmt"
	"log"

	verso "github.com/TheFreeIntelligenceCompany/verso/sdks/go"
)

func main() {
	ctx := context.Background()
	client, err := verso.NewClient(verso.ClientOptions{MaxConcurrent: 4})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	sb, err := client.Create(ctx, verso.CreateOptions{BaseDir: "."})
	if err != nil {
		log.Fatal(err)
	}
	defer sb.Destroy(ctx)

	_ = sb.Write(ctx, "hello.txt", "Hello Verso!\n")
	res, err := sb.Bash(ctx, "cat hello.txt")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Print(res.Stdout)
}
```

Run tests:

```bash
cd sdks/go && go test -v -race ./...
```
