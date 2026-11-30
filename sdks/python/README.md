# verso-sdk

Zero-dependency Python SDK (with bundled native binaries on macOS arm64, Linux x86_64/arm64, and Windows x64) for [Verso](https://github.com/TheFreeIntelligenceCompany/verso) OS sandboxes over `verso rpc`.

## Install

```bash
pip install verso-sdk
# or with uv:
uv add verso-sdk
```

Platform wheels bundle both `verso` and `verso-worker` inside `verso_sdk/_bin/` and expose the `verso` CLI entry point (`verso info`, `verso mcp -d .`, `verso run ...`).

## Quickstart

```python
from verso_sdk import VersoClient

with VersoClient() as client:
    with client.create() as sb:
        sb.write("hello.txt", "Hello from Verso!\n")
        res = sb.bash("cat hello.txt")
        print(res.stdout)
```

See the full documentation at https://github.com/TheFreeIntelligenceCompany/verso.
