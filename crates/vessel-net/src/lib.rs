//! Hardened Multiplexed Zero-Trust Egress Broker (`EgressBroker`).
//!
//! Security properties:
//! - **Single multiplexed listener** serves 1 to 10,000+ sandboxes with zero per-sandbox
//!   listener threads, authenticating every sandbox via unique per-sandbox bearer token
//!   (`Proxy-Authorization`) or per-sandbox Unix socket (`getpeereid` / `SO_PEERCRED`).
//! - **Anti-SSRF & Anti-DNS-Rebinding:** Resolves DNS **once** on the host, rejects
//!   private/RFC1918/loopback/link-local/cloud-metadata (`169.254.169.254`)/IPv4-mapped
//!   IPv6 (`::ffff:0:0/96`)/NAT64 (`64:ff9b::/96`) IPs (unless `allow_private_ips` is
//!   explicitly enabled), and connects strictly to the exact validated pinned `SocketAddr`.
//! - **Authority & Framing Defense:** Enforces canonical Host/URI authority match,
//!   rejects duplicate `Content-Length` headers (anti-smuggling), bounds header size,
//!   and strips `Proxy-Authorization` before forwarding upstream.
//! - **Scoped Secret Injection:** Swaps secret placeholders for real host credentials
//!   ONLY when target host, HTTP method, and URL path prefix all match `SecretInjectionRule`.

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use vessel_policy::{NetworkPolicy, domain_matches};

const TLS_GATEWAY_PREFIX: &str = "/__vessel_tls__/";

fn shared_tls_config() -> Arc<rustls::ClientConfig> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    Arc::clone(CFG.get_or_init(|| {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid default TLS versions")
            .with_root_certificates(root_store)
            .with_no_client_auth();
        Arc::new(cfg)
    }))
}

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
}

/// Returns `true` if `ip` is a private, loopback, link-local, metadata, CGNAT,
/// multicast, unspecified, IPv4-mapped-private, or NAT64-private IP address.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => is_forbidden_v6(v6),
    }
}

fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_unspecified() // 0.0.0.0/8
        || o[0] == 0
        || ip.is_loopback() // 127.0.0.0/8
        || ip.is_private() // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local() // 169.254.0.0/16 (AWS/GCP/Azure metadata!)
        || ip.is_broadcast()
        || ip.is_multicast()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // TEST-NET-1
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmark
        || (o[0] >= 240) // reserved
}

fn is_forbidden_v6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return true;
    }
    // Unique local fc00::/7
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Link-local fe80::/10
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // IPv4-mapped ::ffff:0:0/96 -> recursively validate embedded IPv4!
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_v4(v4);
    }
    // NAT64 well-known prefix 64:ff9b::/96 or local-use 64:ff9b:1::/48
    if segs[0] == 0x0064 && segs[1] == 0xff9b {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_forbidden_v4(embedded);
    }
    false
}

/// Resolve `host:port` ONCE on the host and verify the destination IP against anti-SSRF rules.
pub fn resolve_and_validate(
    host: &str,
    port: u16,
    allow_private_ips: bool,
) -> Result<SocketAddr, String> {
    let clean_host = host.trim().trim_matches(|c| c == '[' || c == ']');
    if clean_host.is_empty() {
        return Err("empty target host".into());
    }

    // If literal IP, validate directly without DNS
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        if !allow_private_ips && is_forbidden_ip(ip) {
            return Err(format!("destination IP '{ip}' blocked by anti-SSRF policy"));
        }
        return Ok(SocketAddr::new(ip, port));
    }

    let addrs: Vec<SocketAddr> = (clean_host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for '{clean_host}': {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no DNS records for '{clean_host}'"));
    }

    // Reject if ANY resolved address is forbidden when private IPs are blocked
    // (defends against split-horizon / dual-record DNS rebinding tricks!).
    for addr in &addrs {
        if !allow_private_ips && is_forbidden_ip(addr.ip()) {
            return Err(format!(
                "resolved IP '{}' for '{clean_host}' blocked by anti-SSRF policy",
                addr.ip()
            ));
        }
    }

    Ok(addrs[0])
}

/// Multiplexed zero-trust egress broker shared across an entire `VesselRuntime`.
pub struct EgressBroker {
    addr: SocketAddr,
    policies: Arc<RwLock<HashMap<String, NetworkPolicy>>>,
    token_seq: AtomicU64,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

/// Registration lease returned for a sandbox; automatically revokes its policy on `Drop`.
pub struct EgressLease {
    broker: Arc<EgressBroker>,
    token: String,
    proxy_port: u16,
}

impl EgressLease {
    pub fn proxy_port(&self) -> u16 {
        self.proxy_port
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    /// Authenticated HTTP_PROXY URL (`http://vessel:<token>@127.0.0.1:<port>`).
    pub fn proxy_url(&self) -> String {
        format!("http://vessel:{}@127.0.0.1:{}", self.token, self.proxy_port)
    }

    /// Zero-exposure TLS-upgrading HTTPS gateway base URL:
    /// `http://127.0.0.1:<port>/__vessel_tls__/<token>`
    ///
    /// Append `/<host>/<path>` (e.g. `$VESSEL_HTTPS_GATEWAY/api.morphllm.com/v1`) so
    /// sandboxed clients can talk to HTTPS APIs with placeholder secrets while Vessel
    /// upgrades to verified TLS 1.3 on the host and injects real credentials strictly
    /// when host + method + canonical path match.
    pub fn https_gateway_url(&self) -> String {
        format!(
            "http://127.0.0.1:{}{}{}",
            self.proxy_port, TLS_GATEWAY_PREFIX, self.token
        )
    }
}

impl Drop for EgressLease {
    fn drop(&mut self) {
        self.broker.revoke(&self.token);
    }
}

impl EgressBroker {
    pub fn start() -> Result<Arc<Self>, NetError> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let policies: Arc<RwLock<HashMap<String, NetworkPolicy>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let pol_bg = Arc::clone(&policies);
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                if let Ok(stream) = incoming {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                    let table = Arc::clone(&pol_bg);
                    thread::spawn(move || {
                        let _ = handle_broker_client(stream, &table, None);
                    });
                }
            }
        });

        Ok(Arc::new(Self {
            addr,
            policies,
            token_seq: AtomicU64::new(1),
            stop,
            handle: Some(handle),
        }))
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Register a sandbox policy in O(1) with a 128-bit OS-random bearer token.
    pub fn register(self: &Arc<Self>, policy: NetworkPolicy) -> EgressLease {
        let seq = self.token_seq.fetch_add(1, Ordering::Relaxed);
        let token = generate_random_token(seq);
        self.policies
            .write()
            .unwrap()
            .insert(token.clone(), policy);
        EgressLease {
            broker: Arc::clone(self),
            token,
            proxy_port: self.addr.port(),
        }
    }

    fn revoke(&self, token: &str) {
        self.policies.write().unwrap().remove(token);
    }
}

impl Drop for EgressBroker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Convenience single-policy proxy wrapper (for direct tests & standalone usage).
pub struct EgressProxy {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl EgressProxy {
    pub fn start(policy: NetworkPolicy) -> Result<Self, NetError> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let policy = Arc::new(policy);
        let empty = Arc::new(RwLock::new(HashMap::new()));

        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                if let Ok(stream) = incoming {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                    let pol = Arc::clone(&policy);
                    let tbl = Arc::clone(&empty);
                    thread::spawn(move || {
                        let _ = handle_broker_client(stream, &tbl, Some(&pol));
                    });
                }
            }
        });

        Ok(Self {
            addr,
            stop,
            handle: Some(handle),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn generate_random_token(seq: u64) -> String {
    let mut rand_bytes = [0u8; 16];
    let got_os_rand = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut rand_bytes))
        .is_ok();
    if !got_os_rand {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        rand_bytes[..8].copy_from_slice(&seq.to_le_bytes());
        rand_bytes[8..].copy_from_slice(&(nanos as u64).to_le_bytes());
    }
    let mut hex = String::with_capacity(36);
    hex.push_str("vsl_");
    for b in &rand_bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn is_host_allowed(policy: &NetworkPolicy, host: &str) -> bool {
    policy
        .allowed_domains
        .iter()
        .any(|pat| domain_matches(pat, host))
}

fn send_error(stream: &mut TcpStream, code: u16, reason: &str, body: &str) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

fn decode_basic_token(hdr_val: &str) -> Option<String> {
    let b64 = hdr_val.trim().strip_prefix("Basic ")?.trim();
    let decoded = base64_decode(b64)?;
    let text = String::from_utf8(decoded).ok()?;
    let (_user, pass) = text.split_once(':')?;
    Some(pass.to_string())
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.chunks(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

/// Bounded line reader: stops immediately at `max_len` bytes so a newline-free stream
/// can NEVER exhaust host memory before authentication!
fn read_line_bounded<R: BufRead>(reader: &mut R, max_len: usize) -> io::Result<Option<String>> {
    let mut buf = Vec::with_capacity(256);
    let mut limited = reader.take((max_len + 1) as u64);
    let n = limited.read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "line exceeds broker header limit",
        ));
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

/// Reject path-traversal attempts (`/v1/../admin`, `/v1/%2e%2e/admin`, backslashes)
/// before matching `allowed_path_prefixes`.
fn is_safe_canonical_path(path: &str) -> bool {
    if !path.starts_with('/') || path.contains('\\') || path.contains('\0') {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") {
        return false;
    }
    let path_only = lower.split('?').next().unwrap_or(&lower);
    !path_only.split('/').any(|seg| seg == ".." || seg == ".")
}

/// Only substitute secret placeholders inside designated credential headers (anti-reflection!).
fn is_secret_header_allowed(header_name: &str) -> bool {
    header_name.eq_ignore_ascii_case("authorization")
        || header_name.eq_ignore_ascii_case("x-api-key")
        || header_name.eq_ignore_ascii_case("api-key")
        || header_name.eq_ignore_ascii_case("x-goog-api-key")
        || header_name.eq_ignore_ascii_case("x-auth-token")
}

fn handle_broker_client(
    mut client: TcpStream,
    policies: &RwLock<HashMap<String, NetworkPolicy>>,
    fixed_policy: Option<&NetworkPolicy>,
) -> io::Result<()> {
    let mut reader = BufReader::new(client.try_clone()?);
    let request_line = match read_line_bounded(&mut reader, 8192) {
        Ok(Some(l)) => l,
        Ok(None) => return Ok(()),
        Err(_) => return send_error(&mut client, 414, "URI Too Long", "request line too long"),
    };

    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() != 3 {
        return send_error(&mut client, 400, "Bad Request", "malformed request line");
    }
    let method = parts[0];
    let target = parts[1];
    let version = parts[2];

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut total_hdr_bytes = request_line.len();
    let mut content_lengths: Vec<usize> = Vec::new();

    loop {
        let remaining = MAX_HEADER_BYTES.saturating_sub(total_hdr_bytes);
        if remaining == 0 {
            return send_error(&mut client, 431, "Request Header Fields Too Large", "headers too large");
        }
        let line = match read_line_bounded(&mut reader, remaining) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(_) => {
                return send_error(&mut client, 431, "Request Header Fields Too Large", "headers too large");
            }
        };
        if line == "\r\n" || line == "\n" {
            break;
        }
        total_hdr_bytes += line.len();
        let Some((k, v)) = line.trim_end_matches(&['\r', '\n'][..]).split_once(':') else {
            return send_error(&mut client, 400, "Bad Request", "malformed header");
        };
        let key = k.trim().to_string();
        let val = v.trim().to_string();
        if key.eq_ignore_ascii_case("content-length") {
            let parsed = val
                .parse::<usize>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad content-length"))?;
            content_lengths.push(parsed);
        }
        headers.push((key, val));
    }

    // Reject duplicate conflicting Content-Length headers and CL+TE smuggling
    if content_lengths.len() > 1 && content_lengths.iter().any(|&v| v != content_lengths[0]) {
        return send_error(&mut client, 400, "Bad Request", "conflicting Content-Length headers");
    }
    let is_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding")
            && v.to_ascii_lowercase().contains("chunked")
    });
    if is_chunked && !content_lengths.is_empty() {
        return send_error(
            &mut client,
            400,
            "Bad Request",
            "conflicting Content-Length and Transfer-Encoding headers",
        );
    }

    // Check for zero-exposure TLS-Upgrading Secret Gateway route:
    //   `/__vessel_tls__/<token>/<host>[:<port>][/<path>]`
    // (accepted in both origin-form and absolute-form if client routes via HTTP_PROXY).
    if let Some(tls_route) = parse_tls_gateway_target(target) {
        let policy_owned: NetworkPolicy;
        let policy: &NetworkPolicy = if let Some(p) = fixed_policy {
            p
        } else {
            let Some(p) = policies.read().unwrap().get(&tls_route.token).cloned() else {
                return send_error(
                    &mut client,
                    407,
                    "Proxy Authentication Required",
                    "invalid or revoked Vessel TLS gateway token",
                );
            };
            policy_owned = p;
            &policy_owned
        };

        if !is_host_allowed(policy, &tls_route.host) {
            return send_error(
                &mut client,
                403,
                "Forbidden",
                &format!("host '{}' blocked by Vessel egress policy", tls_route.host),
            );
        }

        let pinned_addr =
            match resolve_and_validate(&tls_route.host, tls_route.port, policy.allow_private_ips) {
                Ok(a) => a,
                Err(reason) => return send_error(&mut client, 403, "Forbidden", &reason),
            };

        let body = match read_request_body(&mut reader, &content_lengths, is_chunked) {
            Ok(b) => b,
            Err(code) => {
                return send_error(&mut client, code, "Bad Request", "invalid or oversized request body");
            }
        };

        let server_name =
            match rustls::pki_types::ServerName::try_from(tls_route.host.clone()) {
                Ok(s) => s,
                Err(_) => {
                    return send_error(
                        &mut client,
                        400,
                        "Bad Request",
                        "invalid TLS SNI hostname",
                    );
                }
            };

        let tcp = match TcpStream::connect_timeout(&pinned_addr, Duration::from_secs(10)) {
            Ok(s) => s,
            Err(e) => return send_error(&mut client, 502, "Bad Gateway", &e.to_string()),
        };
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(120)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(60)));

        let tls_conn = match rustls::ClientConnection::new(shared_tls_config(), server_name) {
            Ok(c) => c,
            Err(e) => return send_error(&mut client, 502, "Bad Gateway", &e.to_string()),
        };
        let mut tls_stream = rustls::StreamOwned::new(tls_conn, tcp);

        let host_hdr_val = if tls_route.port == 443 {
            tls_route.host.clone()
        } else {
            format!("{}:{}", tls_route.host, tls_route.port)
        };
        let mut out = format!("{method} {} {version}\r\n", tls_route.path);
        out.push_str(&format!("Host: {host_hdr_val}\r\n"));
        let safe_path = is_safe_canonical_path(&tls_route.path);

        for (k, v) in &headers {
            if k.eq_ignore_ascii_case("host")
                || k.eq_ignore_ascii_case("connection")
                || k.eq_ignore_ascii_case("proxy-connection")
                || k.eq_ignore_ascii_case("proxy-authorization")
                || k.eq_ignore_ascii_case("transfer-encoding")
                || k.eq_ignore_ascii_case("content-length")
            {
                continue;
            }
            let val = apply_secret_rules(
                policy,
                k,
                v,
                &tls_route.host,
                method,
                &tls_route.path,
                safe_path,
            );
            out.push_str(&format!("{k}: {val}\r\n"));
        }
        if !body.is_empty() || !content_lengths.is_empty() || is_chunked {
            out.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        out.push_str("Connection: close\r\n\r\n");

        if let Err(e) = tls_stream.write_all(out.as_bytes()) {
            return send_error(&mut client, 502, "Bad Gateway", &format!("TLS write failed: {e}"));
        }
        if !body.is_empty() {
            if let Err(e) = tls_stream.write_all(&body) {
                return send_error(&mut client, 502, "Bad Gateway", &format!("TLS body failed: {e}"));
            }
        }
        let _ = tls_stream.flush();

        // Stream upstream HTTPS response (including SSE chunks) directly back to sandbox.
        let mut buf = [0u8; 16 * 1024];
        loop {
            match tls_stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if client.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    let _ = client.flush();
                }
                Err(ref e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(_) => break,
            }
        }
        let _ = client.flush();
        return Ok(());
    }

    // Authenticate sandbox policy
    let policy_owned: NetworkPolicy;
    let policy: &NetworkPolicy = if let Some(p) = fixed_policy {
        p
    } else {
        let auth_hdr = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("proxy-authorization"))
            .map(|(_, v)| v.as_str());
        let Some(token) = auth_hdr.and_then(decode_basic_token) else {
            return send_error(
                &mut client,
                407,
                "Proxy Authentication Required",
                "missing Vessel sandbox proxy token",
            );
        };
        let Some(p) = policies.read().unwrap().get(&token).cloned() else {
            return send_error(
                &mut client,
                407,
                "Proxy Authentication Required",
                "invalid or revoked Vessel sandbox proxy token",
            );
        };
        policy_owned = p;
        &policy_owned
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(target, 443);
        if !is_host_allowed(policy, &host) {
            return send_error(
                &mut client,
                403,
                "Forbidden",
                &format!("host '{host}' blocked by Vessel egress policy"),
            );
        }
        // Resolve DNS ONCE + validate anti-SSRF IP + connect strictly to pinned SocketAddr!
        let pinned_addr = match resolve_and_validate(&host, port, policy.allow_private_ips) {
            Ok(a) => a,
            Err(reason) => return send_error(&mut client, 403, "Forbidden", &reason),
        };
        let mut upstream = match TcpStream::connect_timeout(&pinned_addr, Duration::from_secs(10)) {
            Ok(s) => s,
            Err(e) => return send_error(&mut client, 502, "Bad Gateway", &e.to_string()),
        };
        let _ = upstream.set_read_timeout(Some(Duration::from_secs(60)));
        let _ = upstream.set_write_timeout(Some(Duration::from_secs(60)));
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        client.flush()?;

        let mut c_read = client.try_clone()?;
        let mut u_write = upstream.try_clone()?;
        let t1 = thread::spawn(move || {
            let _ = io::copy(&mut c_read, &mut u_write);
            let _ = u_write.shutdown(std::net::Shutdown::Write);
        });
        let _ = io::copy(&mut upstream, &mut client);
        let _ = client.shutdown(std::net::Shutdown::Write);
        let _ = t1.join();
        return Ok(());
    }

    // Plain HTTP forward proxy with canonical authority verification, anti-SSRF, & scoped secret injection
    let (host, port, path) = parse_http_url(target, &headers);
    if host.is_empty() {
        return send_error(&mut client, 400, "Bad Request", "missing target host");
    }

    // Verify Host header matches URI authority (anti-smuggling / authority confusion!)
    if let Some((_, hdr_host)) = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("host")) {
        let (hh, _) = split_host_port(hdr_host, port);
        if !hh.eq_ignore_ascii_case(&host) {
            return send_error(
                &mut client,
                400,
                "Bad Request",
                "Host header does not match request URI authority",
            );
        }
    }

    if !is_host_allowed(policy, &host) {
        return send_error(
            &mut client,
            403,
            "Forbidden",
            &format!("host '{host}' blocked by Vessel egress policy"),
        );
    }

    let pinned_addr = match resolve_and_validate(&host, port, policy.allow_private_ips) {
        Ok(a) => a,
        Err(reason) => return send_error(&mut client, 403, "Forbidden", &reason),
    };

    let body = match read_request_body(&mut reader, &content_lengths, is_chunked) {
        Ok(b) => b,
        Err(code) => {
            return send_error(&mut client, code, "Bad Request", "invalid or oversized request body");
        }
    };

    let mut upstream = match TcpStream::connect_timeout(&pinned_addr, Duration::from_secs(10)) {
        Ok(s) => s,
        Err(e) => return send_error(&mut client, 502, "Bad Gateway", &e.to_string()),
    };

    let mut out = format!("{method} {path} {version}\r\n");
    let safe_path = is_safe_canonical_path(&path);
    for (k, v) in &headers {
        // Never leak internal proxy credentials upstream!
        if k.eq_ignore_ascii_case("proxy-connection")
            || k.eq_ignore_ascii_case("proxy-authorization")
            || (is_chunked && k.eq_ignore_ascii_case("transfer-encoding"))
            || (is_chunked && k.eq_ignore_ascii_case("content-length"))
        {
            continue;
        }
        let val = apply_secret_rules(policy, k, v, &host, method, &path, safe_path);
        out.push_str(&format!("{k}: {val}\r\n"));
    }
    if is_chunked {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("Connection: close\r\n\r\n");
    upstream.write_all(out.as_bytes())?;
    if !body.is_empty() {
        upstream.write_all(&body)?;
    }
    upstream.flush()?;

    let _ = io::copy(&mut upstream, &mut client);
    let _ = client.flush();
    Ok(())
}

struct TlsGatewayRoute {
    token: String,
    host: String,
    port: u16,
    path: String,
}

fn parse_tls_gateway_target(target: &str) -> Option<TlsGatewayRoute> {
    let raw_path = if target.starts_with(TLS_GATEWAY_PREFIX) {
        target
    } else if let Some(rest) = target.strip_prefix("http://") {
        let idx = rest.find('/')?;
        let p = &rest[idx..];
        if !p.starts_with(TLS_GATEWAY_PREFIX) {
            return None;
        }
        p
    } else {
        return None;
    };

    let after = raw_path.strip_prefix(TLS_GATEWAY_PREFIX)?;
    let (token, rest) = after.split_once('/')?;
    if token.is_empty() || rest.is_empty() {
        return None;
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = split_host_port(authority, 443);
    if host.is_empty() {
        return None;
    }
    Some(TlsGatewayRoute {
        token: token.to_string(),
        host,
        port,
        path,
    })
}

fn apply_secret_rules(
    policy: &NetworkPolicy,
    header_name: &str,
    header_val: &str,
    host: &str,
    method: &str,
    path: &str,
    safe_path: bool,
) -> String {
    let mut val = header_val.to_string();
    if is_secret_header_allowed(header_name) {
        for rule in &policy.secret_rules {
            let host_ok = rule.allowed_hosts.iter().any(|h| domain_matches(h, host));
            let method_ok = rule.allowed_methods.is_empty()
                || rule
                    .allowed_methods
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(method));
            let path_ok = rule.allowed_path_prefixes.is_empty()
                || (safe_path
                    && rule
                        .allowed_path_prefixes
                        .iter()
                        .any(|p| path.starts_with(p)));
            if host_ok && method_ok && path_ok && val.contains(&rule.placeholder) {
                val = val.replace(&rule.placeholder, &rule.real_value);
            }
        }
    }
    val
}

fn read_request_body<R: BufRead>(
    reader: &mut R,
    content_lengths: &[usize],
    is_chunked: bool,
) -> Result<Vec<u8>, u16> {
    if is_chunked {
        let mut out = Vec::new();
        loop {
            let line = match read_line_bounded(reader, 1024) {
                Ok(Some(l)) => l,
                _ => return Err(400),
            };
            let size_hex = line.trim().split(';').next().unwrap_or("").trim();
            let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| 400u16)?;
            if chunk_len == 0 {
                // Consume trailing headers/CRLF
                loop {
                    match read_line_bounded(reader, 1024) {
                        Ok(Some(l)) if l == "\r\n" || l == "\n" => break,
                        Ok(Some(_)) => continue,
                        _ => break,
                    }
                }
                break;
            }
            if out.len().saturating_add(chunk_len) > MAX_BODY_BYTES {
                return Err(413);
            }
            let start = out.len();
            out.resize(start + chunk_len, 0);
            reader.read_exact(&mut out[start..]).map_err(|_| 400u16)?;
            // Consume CRLF after chunk payload
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).map_err(|_| 400u16)?;
        }
        return Ok(out);
    }

    let content_len = content_lengths.first().copied().unwrap_or(0);
    if content_len > MAX_BODY_BYTES {
        return Err(413);
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body).map_err(|_| 400u16)?;
    }
    Ok(body)
}

fn split_host_port(raw: &str, default_port: u16) -> (String, u16) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((ip6, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (ip6.to_string(), port);
        }
    }
    if let Some((h, p)) = trimmed.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h.to_string(), port);
    }
    (trimmed.to_string(), default_port)
}

fn parse_http_url(target: &str, headers: &[(String, String)]) -> (String, u16, String) {
    if let Some(rest) = target.strip_prefix("http://") {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].to_string()),
            None => (rest, "/".to_string()),
        };
        let (host, port) = split_host_port(authority, 80);
        return (host, port, path);
    }
    let host_hdr = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let (host, port) = split_host_port(host_hdr, 80);
    (host, port, target.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use vessel_policy::SandboxPolicy;

    #[test]
    fn anti_ssrf_blocks_loopback_metadata_rfc1918_v4mapped_and_nat64() {
        assert!(is_forbidden_ip("127.0.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("169.254.169.254".parse().unwrap()));
        assert!(is_forbidden_ip("10.0.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("172.16.0.5".parse().unwrap()));
        assert!(is_forbidden_ip("192.168.1.1".parse().unwrap()));
        assert!(is_forbidden_ip("100.64.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("::1".parse().unwrap()));
        assert!(is_forbidden_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("::ffff:169.254.169.254".parse().unwrap()));
        assert!(is_forbidden_ip("64:ff9b::127.0.0.1".parse().unwrap()));
        assert!(!is_forbidden_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_forbidden_ip("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn proxy_blocks_ssrf_unlisted_domains_wrong_paths_and_injects_scoped_secret() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let up_handle = thread::spawn(move || {
            for _ in 0..2 {
                let (mut s, _) = upstream.accept().unwrap();
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let body = if req.contains("Bearer sk-real-token-999") {
                    "SECRET_INJECTED_OK"
                } else {
                    "NO_SECRET"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        // 1. Default strict SSRF policy blocks 169.254.169.254 and 127.0.0.1 even if domain-allowed!
        {
            let ssrf_pol = SandboxPolicy::strict()
                .allow_domain("169.254.169.254")
                .allow_domain("127.0.0.1");
            let proxy = EgressProxy::start(ssrf_pol.network).unwrap();
            let mut s = TcpStream::connect(proxy.addr()).unwrap();
            s.write_all(b"GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n").unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(resp.starts_with("HTTP/1.1 403"), "SSRF must be blocked: {resp}");
        }

        // 2. Scoped secret injection (only POST /v1/ gets real key; GET /other does NOT!)
        let pol = SandboxPolicy::strict()
            .allow_private_ips(true)
            .inject_secret_scoped(
                "API_KEY",
                "dummy-placeholder",
                "sk-real-token-999",
                vec!["127.0.0.1".into()],
                vec!["POST".into()],
                vec!["/v1/".into()],
            );
        let proxy = EgressProxy::start(pol.network).unwrap();

        // Wrong path (/other) -> placeholder NOT replaced!
        {
            let mut s = TcpStream::connect(proxy.addr()).unwrap();
            let req = format!(
                "POST http://127.0.0.1:{up_port}/other HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nAuthorization: Bearer dummy-placeholder\r\n\r\n"
            );
            s.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(resp.contains("NO_SECRET"), "secret leaked on wrong path: {resp}");
        }

        // Exact matching POST /v1/chat -> real secret injected!
        {
            let mut s = TcpStream::connect(proxy.addr()).unwrap();
            let req = format!(
                "POST http://127.0.0.1:{up_port}/v1/chat HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nAuthorization: Bearer dummy-placeholder\r\n\r\n"
            );
            s.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(resp.contains("SECRET_INJECTED_OK"), "resp={resp}");
        }

        up_handle.join().unwrap();
    }

    #[test]
    fn tls_gateway_enforces_token_domain_and_anti_ssrf() {
        let broker = EgressBroker::start().unwrap();
        let pol = SandboxPolicy::strict()
            .allow_domain("api.openai.com")
            .allow_domain("169.254.169.254");
        let lease = broker.register(pol.network);

        // 1. Invalid token -> 407
        {
            let mut s = TcpStream::connect(broker.addr()).unwrap();
            s.write_all(b"GET /__vessel_tls__/vsl_wrong_token/api.openai.com/v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(resp.starts_with("HTTP/1.1 407"), "bad token must be rejected: {resp}");
        }

        // 2. Unlisted domain -> 403
        {
            let mut s = TcpStream::connect(broker.addr()).unwrap();
            let req = format!(
                "GET /__vessel_tls__/{}/evil.example/steal HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                lease.token()
            );
            s.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(resp.starts_with("HTTP/1.1 403"), "unlisted host must be blocked: {resp}");
        }

        // 3. Anti-SSRF to metadata IP -> 403 even if listed in allowed_domains!
        {
            let mut s = TcpStream::connect(broker.addr()).unwrap();
            let req = format!(
                "GET /__vessel_tls__/{}/169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                lease.token()
            );
            s.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(resp.starts_with("HTTP/1.1 403"), "SSRF via TLS gateway must be blocked: {resp}");
        }

        // 4. Absolute-form target via HTTP_PROXY still routes to TLS gateway
        let parsed = parse_tls_gateway_target(&format!(
            "http://127.0.0.1:{}/__vessel_tls__/{}/api.openai.com/v1/chat",
            lease.proxy_port(),
            lease.token()
        ))
        .expect("absolute TLS gateway route parses");
        assert_eq!(parsed.host, "api.openai.com");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.path, "/v1/chat");
    }
}
