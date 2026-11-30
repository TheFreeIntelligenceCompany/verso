# Verso SDKs

Zero-dependency TypeScript, Python, and Go SDKs wrapping `verso rpc` over newline-delimited JSON (JSONL) stdin/stdout pipes.

## Shared Design

- **Zero third-party dependencies** across all three packages (stdlib only).
- **Full 17-op RPC surface**: `stats`, `create`, `fork`, `destroy`, `read`, `write`, `edit`, `delete`, `ls`, `grep`, `find`, `snapshot`, `restore`, `diff`, `bash`, `exec`, and opt-in `commit`.
- **Fail-closed `commit`**: `--allow-commit` is only passed to `verso rpc` when explicitly enabled (`allowCommit: true` / `allow_commit=True` / `AllowCommit: true`).
- **Concurrent request-ID multiplexing**: parallel `bash`/`exec` calls across forked sandboxes resolve out of order without head-of-line blocking or deadlocks.
- **Automatic binary discovery**: explicit option -> `VERSO_BIN` env var -> repo `target/release/verso` -> `target/debug/verso` -> `verso` on `PATH`.
- **Clean process teardown**: closes `stdin` so `verso rpc` drains in-flight execs cleanly, with a bounded timeout before `SIGTERM`/`SIGKILL` escalation.

Build the `verso` binary first from the repository root:

```bash
cargo build --release
```

---

## TypeScript (`sdks/typescript`)

Runs natively with zero build step in both **Node 20+** (including Node 22.6+/24 native `.ts` execution) and **Bun 1.x**, implementing `AsyncDisposable` (`await using`).

```ts
import { VersoClient } from "./sdks/typescript/src/index.ts";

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

## Python (`sdks/python`)

Requires Python 3.10+ (stdlib only), thread-safe with frozen slotted dataclasses and `with` context managers.

Install locally (optional):

```bash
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

## Go (`sdks/go`)

Requires Go 1.22+ (stdlib only), full `context.Context` support, race-free goroutine multiplexing, and `errors.Is`/`errors.As` error types (`*RPCError`, `ErrClosed`, `ErrBinaryNotFound`).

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
