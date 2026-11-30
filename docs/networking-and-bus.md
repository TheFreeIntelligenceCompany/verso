# Networking, Zero-Exposure Secrets & Inter-Sandbox Bus

Verso defaults to **kernel-enforced air-gap** (zero outbound TCP/UDP). When outbound APIs, secret credentials, or cross-sandbox coordination are needed, everything routes through the runtime's single multiplexed `EgressBroker` (`crates/verso-net/src/lib.rs`).

---

## 1. Multiplexed `EgressBroker` Architecture

`VersoRuntime` starts **one** `EgressBroker` shared across all sandboxes (1 to 100,000+):

- **TCP listener:** `127.0.0.1:<ephemeral_port>` on all platforms.
- **Unix domain socket (Linux only):** `<scratch_root>/egress.sock` (permissions `0600`), bridged into each egress-enabled sandbox's private `CLONE_NEWNET` by `verso-worker`.
- **Optional Tier 2 MicroVM `vsock:5001` relay (`--features microvm`):** Hardware-isolated microVMs boot with zero `virtio-net` NICs; when egress/secrets/bus are enabled, `VmEgressRelay` (`crates/verso-vm/src/egress_relay.rs`, max `32` connections, `35 s` idle timeout) bridges guest `127.0.0.1:<port>` → `AF_VSOCK(CID=2, port=5001)` → host `EgressBroker`, preserving identical `$HTTP_PROXY`, `$VERSO_HTTPS_GATEWAY`, and `$VERSO_BUS_URL` behavior ([docs/microvm.md](microvm.md)).
- **Per-sandbox `EgressLease`:** `broker.register(policy)` issues a **128-bit CSPRNG bearer token** (`vrs_<32 hex chars>` via `rustls`'s `ring` `SecureRandom`, fail-closed with zero predictable fallback) and inserts the sandbox's `NetworkPolicy` into a `RwLock<HashMap<String, NetworkPolicy>>`. Dropping the `Sandbox` drops its `EgressLease`, immediately revoking the token (`HTTP 407`).
- **Connection cap & timeouts:** `MAX_BROKER_CONNS = 512` simultaneous client connections (`HTTP 503` when full). Client header/request read/write timeouts are `35 s` (raised to `120 s` once a `CONNECT` tunnel is established); upstream connect timeout is `10 s` (plain HTTP upstream read/write `60 s`; TLS gateway upstream read `120 s`, write `60 s`; `CONNECT` tunnel read/write `120 s`).
- **Bind-before-spawn:** Both TCP and Unix listeners bind before spawning accept threads, preventing leaked threads on bind errors.

### HTTP Framing & Anti-Smuggling Defenses
Every incoming request passes through bounded parsers before authentication:
- Request line bounded to **`8,192` bytes** (`HTTP 414 URI Too Long` on newline-free floods).
- Total headers bounded to **`MAX_HEADER_BYTES = 64 KiB`** (`HTTP 431 Request Header Fields Too Large`); incomplete/truncated headers without `\r\n\r\n` return `HTTP 400`.
- Request body bounded to **`MAX_BODY_BYTES = 16 MiB`** (`HTTP 413 Payload Too Large`), supporting strict RFC 9110 `Content-Length` (`1*DIGIT`) and strict single-coding `Transfer-Encoding: chunked` (rejecting multi-coding TE, invalid chunk sizes, missing CRLFs, and truncated trailers with `HTTP 400`).
- Rejects conflicting duplicate `Content-Length` headers and combined `Content-Length` + `Transfer-Encoding` (`HTTP 400`).
- On plain HTTP forward requests, rejects duplicate `Host` headers, verifies `Host` (host + port) matches the request URI authority (`HTTP 400`), and emits one canonical `Host` header.
- Strips `Proxy-Authorization` and `Proxy-Connection` before forwarding upstream.

---

## 2. Domain Allowlisting & Anti-SSRF / DNS Pinning

### Domain Matching (`verso_policy::domain_matches`)
- Exact match (case-insensitive, trailing `.` normalized): `api.openai.com` matches `api.openai.com` and `api.openai.com.`, NOT `evil-api.openai.com`.
- Wildcard prefix: `*.openai.com` matches `api.openai.com` and `openai.com`, NOT `notopenai.com`.
- Catch-all: `*` matches any domain (anti-SSRF IP checks still apply!).

### Anti-SSRF & Anti-DNS-Rebinding (`is_forbidden_ip` & `resolve_and_validate`)
Unless `NetworkPolicy::allow_private_ips` is explicitly `true` (`--allow-private-ips`), `resolve_and_validate()` resolves DNS **once** on the host, rejects the request with `HTTP 403` if **any** returned record is forbidden (defeating split-horizon / dual-record DNS rebinding), and connects strictly to the validated pinned `SocketAddr`.

Blocked IP ranges (`is_forbidden_ip` in `crates/verso-net/src/lib.rs`):
- **IPv4:** `0.0.0.0/8` (unspecified), `127.0.0.0/8` (loopback), `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (RFC1918 private), `169.254.0.0/16` (link-local & AWS/GCP/Azure metadata `169.254.169.254`), `255.255.255.255` (broadcast), `224.0.0.0/4` (multicast), `100.64.0.0/10` (CGNAT), `192.0.0.0/24` (IETF protocol), `192.0.2.0/24` (TEST-NET-1), `198.18.0.0/15` (benchmark), `240.0.0.0/4` (reserved).
- **IPv6:** `::` (unspecified), `::1` (loopback), `ff00::/8` (multicast), `fc00::/7` (unique local), `fe80::/10` (link-local), `fec0::/10` (site-local), `100::/64` (discard), `2001:db8::/32` (documentation), `2001:2::/48` (benchmarking), `2001:10::/28` & `2001:20::/28` (ORCHID), **IPv4-mapped `::ffff:0:0/96`**, **SIIT IPv4-translated `::ffff:0:0:0/96`**, **deprecated IPv4-compatible `::/96`**, **6to4 `2002::/16`** (recursively checks embedded IPv4), **Teredo `2001:0000::/32`**, and **NAT64 `64:ff9b::/96` / `64:ff9b:1::/48`** (recursively checks embedded IPv4).

---

## 3. Forward HTTP / HTTPS `CONNECT` Proxy (`$HTTP_PROXY` / `$HTTPS_PROXY`)

When a sandbox has any `allowed_domains`, `secret_rules`, or `allowed_bus_channels`, Verso injects:

```text
HTTP_PROXY=http://verso:<token>@127.0.0.1:<port>
HTTPS_PROXY=http://verso:<token>@127.0.0.1:<port>
http_proxy=http://verso:<token>@127.0.0.1:<port>
https_proxy=http://verso:<token>@127.0.0.1:<port>
```

- **HTTPS (`CONNECT host:port`):** Authenticates `Proxy-Authorization: Basic base64("verso:<token>")`, checks `allowed_domains`, runs `resolve_and_validate`, opens an opaque TCP tunnel to the pinned IP, and returns `HTTP/1.1 200 Connection Established`. Because `CONNECT` is an opaque TLS tunnel, the broker cannot inspect or rewrite headers inside it — use the **TLS 1.3 Secret Gateway** below for secret injection over HTTPS.
- **Plain HTTP (`GET http://host/path`):** Authenticates token, validates authority + domain + anti-SSRF, forwards upstream, and streams the response back. **Security:** Real secrets are **NEVER** injected over unencrypted plaintext HTTP to external internet hosts (or on `TRACE`/`CONNECT`); plaintext injection is restricted strictly to loopback targets with `allow_private_ips = true` (local test servers). Use the **TLS 1.3 Secret Gateway** below for all external API credentials.

---

## 4. Zero-Exposure TLS 1.3 Secret Gateway (`$VERSO_HTTPS_GATEWAY`)

To inject real API keys into **HTTPS** APIs (OpenAI, Anthropic, Morph, Gemini, OpenRouter, etc.) without ever placing the real key inside sandbox RAM, environment variables, or `/proc/*/cmdline` — and without installing a custom MITM CA certificate inside the sandbox — Verso provides a host-originated TLS gateway:

```text
VERSO_HTTPS_GATEWAY=http://127.0.0.1:<port>/__verso_tls__/<token>
```

### How It Works
1. Inside the sandbox, the coding agent (or `curl`) sends an HTTP request to:
   ```text
   $VERSO_HTTPS_GATEWAY/<upstream-host>[:<port>][/<path>]
   ```
   passing the **placeholder** token from `$MORPH_API_KEY` / `$OPENAI_API_KEY` in `Authorization` (or another credential header).
   *(Accepted in both origin-form `/__verso_tls__/...` and absolute-form `http://127.0.0.1:<port>/__verso_tls__/...` if a client automatically routes localhost through `$HTTP_PROXY`.)*
2. `EgressBroker` authenticates `<token>`, checks `allowed_domains` for `<upstream-host>`, and runs `resolve_and_validate()` (anti-SSRF + DNS pinning).
3. `EgressBroker` establishes a verified outbound **TLS 1.2/1.3** connection using `rustls` (`ring` crypto provider + Mozilla root certificates from `webpki-roots`) with SNI set to `<upstream-host>`.
4. `EgressBroker` rewrites `Host: <upstream-host>[:<port>]`, substitutes secret placeholders **only** when all four conditions hold:
   - **Credential-header allowlist (anti-reflection):** Header name is one of `Authorization`, `X-Api-Key`, `Api-Key`, `X-Goog-Api-Key`, or `X-Auth-Token`. Non-credential headers like `X-Echo` are never rewritten.
   - **Host match:** `domain_matches` against `rule.allowed_hosts`.
   - **Method match:** `rule.allowed_methods` is empty or matches case-insensitively.
   - **Canonical path prefix match:** `rule.allowed_path_prefixes` is empty, OR `is_safe_canonical_path(path)` is `true` (rejecting `\`, `\0`, `%2e`, `%2f`, `%5c`, `.`, and `..` segments) AND `path.starts_with(prefix)`.
5. Upstream response bytes (including streaming SSE chunks!) are streamed directly back to the sandbox in 16 KiB chunks with `flush()` on every chunk.

### Example: Zero-Exposure `curl` or OpenAI-Compatible Client

```sh
# Inside a Verso sandbox launched with:
#   verso run -s OPENAI_API_KEY@api.openai.com/v1/ -- ...
export OPENAI_BASE_URL="$VERSO_HTTPS_GATEWAY/api.openai.com/v1"
curl -sS "$OPENAI_BASE_URL/chat/completions" \
  -H "Authorization: Bearer $OPENAI_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}'
```

Even if the sandboxed agent runs `env`, prints `$OPENAI_API_KEY`, or sends `$OPENAI_API_KEY` to an allowed non-matching path (`/v1/../admin`, `/other`) or a non-credential header (`X-Echo`), it only ever sees `VERSO_SECRET_OPENAI_API_KEY_<24-hex>`. Furthermore, `SecretInjectionRule::real_value` is annotated `#[serde(default, skip_serializing)]`, so it is never serialized into worker policy JSON.

---

## 5. Capability-Scoped Inter-Sandbox Message Bus (`$VERSO_BUS_URL`)

Sandboxes are completely isolated by default (zero shared filesystem, zero cross-sandbox signals, zero network visibility). When orchestrating multi-agent swarms (e.g. a backend coder + reviewer + test runner), the host can grant specific sandboxes access to named channels on `EgressBroker`'s built-in event-driven `MessageBus`.

When `NetworkPolicy::allowed_bus_channels` is non-empty, Verso exposes:

```text
VERSO_BUS_URL=http://127.0.0.1:<port>/__verso_bus__/<token>
```

### HTTP Endpoints

#### Publish a Message
```http
POST /__verso_bus__/<token>/<channel>
Content-Length: <bytes>

<UTF-8 payload, up to 64 KiB>
```
- **Response (`200 OK`, `application/json`):**
  ```json
  {
    "seq": 1,
    "from": "agent-alpha",
    "channel": "swarm-room",
    "ts_ms": 1764420000123,
    "body": "task-from-alpha"
  }
  ```
- `from` is stamped by the host from `policy.network.bus_sender_id` (defaulting to the sandbox ID `sb-<N>` — never spoofable by the child!). Forking a sandbox clears `bus_sender_id` so the child gets its own distinct identity.

#### Receive / Long-Poll Messages
```http
GET /__verso_bus__/<token>/<channel>?after=<seq>&wait_ms=<ms>
```
- `after` (default `0`): return messages with `msg.seq > after`.
- `wait_ms` (default `0`, capped server-side at **`30000` ms**): if no messages match immediately, blocks on a `Condvar` until a publisher writes to the channel (instant wakeup!) or the timeout expires.
- **Response (`200 OK`, `application/json`):** JSON array of up to `64` `BusMessage` objects (`[]` on timeout).

### Status Codes & Enforced Security Bounds (`crates/verso-net/src/lib.rs:30-35`)

| Constant / Check | Value / Behavior |
|---|---|
| `MAX_BUS_BODY_BYTES` | `64 KiB` per message (`HTTP 413` if exceeded) |
| `MAX_BUS_MSGS_PER_CHANNEL` | `128` messages per channel ring buffer (oldest evicted) |
| `MAX_BUS_CHANNELS` | `256` active channels globally (`HTTP 429` if exceeded) |
| `MAX_BUS_TOTAL_BYTES` | `16 MiB` global payload cap across all channels (evicts oldest message globally by `seq`) |
| `MAX_BUS_RETURN_MSGS` | `64` messages per `GET` response |
| Long-poll cap | `wait_ms.min(30_000)` ms |
| Channel ACL | Sandbox must list `<channel>` (or `"*"`) in `allowed_bus_channels`; unauthorized channels return **`HTTP 403`** |
| Token auth | Missing, forged, or revoked token returns **`HTTP 407`** |
| Method check | Non-`GET`/non-`POST` returns **`HTTP 405`** |
| Path hygiene | Channel names containing `..` or `\0` are rejected |

> **Security Posture:** Messages carried over `$VERSO_BUS_URL` are **untrusted data** exchanged between isolated sandboxes — they never confer filesystem, network, or secret capabilities.

---

## 6. Running Local Servers Inside Sandboxes & Cross-Machine Swarms

- **Private localhost servers inside a sandbox:**
  - **Linux:** Both air-gapped sandboxes and egress-bridged sandboxes (`egress.sock`) run inside their own `CLONE_NEWNET` with `lo` (`127.0.0.1`) brought up. Test suites (`node --test`, `pytest`, `go test`, `cargo test`) can bind and query `127.0.0.1:<port>` freely with zero conflict between sibling sandboxes and zero exposure to host localhost.
  - **macOS:** Seatbelt blocks `network*` when strictly air-gapped; when loopback is enabled, note that macOS shares the host loopback namespace (no Linux-style `CLONE_NEWNET`), so sandboxes running servers concurrently should bind ephemeral port `0`.
- **Cross-machine / multi-host agent meshes:** Verso's built-in `MessageBus` is intentionally single-host and zero-dependency. To coordinate sandboxes across multiple physical machines, allow the external relay/broker domain via `--allow-domain` (for example, an AgentNet / HTTP / WebSocket relay endpoint) and treat Verso strictly as the local confinement and execution layer.
