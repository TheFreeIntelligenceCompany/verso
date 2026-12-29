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

use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use verso_policy::{NetworkPolicy, domain_matches};

const TLS_GATEWAY_PREFIX: &str = "/__verso_tls__/";
const BUS_GATEWAY_PREFIX: &str = "/__verso_bus__/";
const MAX_BUS_MSGS_PER_CHANNEL: usize = 128;
const MAX_BUS_BODY_BYTES: usize = 64 * 1024;
const MAX_BUS_CHANNELS: usize = 256;
const MAX_BUS_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_BUS_RETURN_MSGS: usize = 64;
const MAX_BROKER_CONNS: usize = 512;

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
    // Deprecated site-local fec0::/10 (RFC 3879)
    if (segs[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // Discard-Only 100::/64 (RFC 6666)
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return true;
    }
    // Documentation 2001:db8::/32, Benchmarking 2001:2::/48, ORCHID 2001:10::/28 & 2001:20::/28
    if segs[0] == 0x2001
        && (segs[1] == 0x0db8
            || (segs[1] == 0x0002 && segs[2] == 0)
            || (segs[1] & 0xfff0) == 0x0010
            || (segs[1] & 0xfff0) == 0x0020)
    {
        return true;
    }
    // IPv4-mapped ::ffff:0:0/96 -> recursively validate embedded IPv4!
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_v4(v4);
    }
    // IPv4-translated SIIT ::ffff:0:0:0/96 (RFC 2765) -> validate embedded IPv4!
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0xffff
        && segs[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_forbidden_v4(embedded);
    }
    // Deprecated IPv4-compatible ::/96 (::a.b.c.d) -> validate embedded IPv4!
    if segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_forbidden_v4(embedded);
    }
    // 6to4 (2002::/16) -> validate embedded IPv4 (segs[1..3])
    if segs[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            (segs[1] & 0xff) as u8,
            (segs[2] >> 8) as u8,
            (segs[2] & 0xff) as u8,
        );
        return is_forbidden_v4(embedded);
    }
    // Teredo (2001:0000::/32) -> block tunneling mechanism
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return true;
    }
    // Local-use NAT64 64:ff9b:1::/48 (RFC 8215) is non-globally-routable -> block unconditionally!
    // Well-known NAT64 64:ff9b::/96 -> validate embedded IPv4; block all other 64:ff9b::/32.
    if segs[0] == 0x0064 && segs[1] == 0xff9b {
        if segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0 {
            let embedded = Ipv4Addr::new(
                (segs[6] >> 8) as u8,
                (segs[6] & 0xff) as u8,
                (segs[7] >> 8) as u8,
                (segs[7] & 0xff) as u8,
            );
            return is_forbidden_v4(embedded);
        }
        return true;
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

/// Authenticated, untrusted-data message delivered over Verso's capability-scoped
/// inter-sandbox message bus (`/__verso_bus__/<token>/<channel>`).
#[derive(Debug, Clone, Serialize)]
pub struct BusMessage {
    pub seq: u64,
    pub from: String,
    pub channel: String,
    pub ts_ms: u64,
    pub body: String,
}

#[derive(Default)]
struct BusState {
    next_seq: u64,
    total_bytes: usize,
    channels: HashMap<String, VecDeque<BusMessage>>,
}

/// Event-driven, capability-scoped inter-sandbox message bus hosted inside `EgressBroker`.
/// Globally memory-bounded (`MAX_BUS_TOTAL_BYTES`) and channel-bounded (`MAX_BUS_CHANNELS`)
/// so no sandbox can ever OOM the host.
#[derive(Default)]
pub struct MessageBus {
    state: Mutex<BusState>,
    cvar: Condvar,
}

impl MessageBus {
    fn msg_mem_bytes(msg: &BusMessage) -> usize {
        msg.body
            .len()
            .saturating_add(msg.from.len())
            .saturating_add(msg.channel.len())
            .saturating_add(std::mem::size_of::<BusMessage>())
    }

    pub fn publish(
        &self,
        channel: &str,
        from: String,
        body: String,
    ) -> Result<BusMessage, &'static str> {
        let body_len = body.len();
        if body_len > MAX_BUS_BODY_BYTES {
            return Err("bus message exceeds maximum size");
        }
        let msg_bytes = body_len
            .saturating_add(from.len())
            .saturating_add(channel.len())
            .saturating_add(std::mem::size_of::<BusMessage>());
        let mut st_guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let st = &mut *st_guard;
        // If at channel cap, evict the stalest idle channel (lowest latest seq) so
        // creating 256 channels cannot permanently wedge the broker!
        while !st.channels.contains_key(channel) && st.channels.len() >= MAX_BUS_CHANNELS {
            let stalest = st
                .channels
                .iter()
                .map(|(k, q)| (k.clone(), q.back().map(|m| m.seq).unwrap_or(0)))
                .min_by_key(|(_, seq)| *seq)
                .map(|(k, _)| k);
            let Some(evict_key) = stalest else {
                return Err("maximum bus channel count reached");
            };
            if let Some(evicted_q) = st.channels.remove(&evict_key) {
                for m in evicted_q {
                    st.total_bytes = st.total_bytes.saturating_sub(Self::msg_mem_bytes(&m));
                }
            }
        }
        // Evict oldest messages across channels if global memory cap would be exceeded
        while st.total_bytes.saturating_add(msg_bytes) > MAX_BUS_TOTAL_BYTES {
            let oldest_ch = st
                .channels
                .iter()
                .filter_map(|(k, q)| q.front().map(|m| (k.clone(), m.seq)))
                .min_by_key(|(_, seq)| *seq)
                .map(|(k, _)| k);
            let Some(ch_key) = oldest_ch else {
                break;
            };
            let mut empty = false;
            if let Some(q) = st.channels.get_mut(&ch_key)
                && let Some(evicted) = q.pop_front()
            {
                st.total_bytes = st.total_bytes.saturating_sub(Self::msg_mem_bytes(&evicted));
                empty = q.is_empty();
            }
            if empty {
                st.channels.remove(&ch_key);
            }
        }

        st.next_seq += 1;
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let msg = BusMessage {
            seq: st.next_seq,
            from,
            channel: channel.to_string(),
            ts_ms,
            body,
        };
        let q = st.channels.entry(channel.to_string()).or_default();
        if q.len() >= MAX_BUS_MSGS_PER_CHANNEL
            && let Some(old) = q.pop_front()
        {
            st.total_bytes = st.total_bytes.saturating_sub(Self::msg_mem_bytes(&old));
        }
        st.total_bytes = st.total_bytes.saturating_add(Self::msg_mem_bytes(&msg));
        q.push_back(msg.clone());
        self.cvar.notify_all();
        Ok(msg)
    }

    pub fn recv(&self, channel: &str, after_seq: u64, wait_ms: u64) -> Vec<BusMessage> {
        let deadline = Instant::now() + Duration::from_millis(wait_ms.min(30_000));
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let matching: Vec<BusMessage> = st
                .channels
                .get(channel)
                .map(|q| {
                    q.iter()
                        .filter(|m| m.seq > after_seq)
                        .take(MAX_BUS_RETURN_MSGS)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            if !matching.is_empty() || wait_ms == 0 {
                return matching;
            }
            let now = Instant::now();
            if now >= deadline {
                return Vec::new();
            }
            let (guard, timeout) = self
                .cvar
                .wait_timeout(st, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
            if timeout.timed_out() {
                return st
                    .channels
                    .get(channel)
                    .map(|q| {
                        q.iter()
                            .filter(|m| m.seq > after_seq)
                            .take(MAX_BUS_RETURN_MSGS)
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();
            }
        }
    }
}

/// Multiplexed zero-trust egress broker shared across an entire `VersoRuntime`.
pub struct EgressBroker {
    addr: SocketAddr,
    #[cfg(unix)]
    unix_path: Option<std::path::PathBuf>,
    policies: Arc<RwLock<HashMap<String, NetworkPolicy>>>,
    bus: Arc<MessageBus>,
    token_seq: AtomicU64,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    #[cfg(unix)]
    unix_handle: Option<JoinHandle<()>>,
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

    /// Authenticated HTTP_PROXY URL (`http://verso:<token>@127.0.0.1:<port>`).
    pub fn proxy_url(&self) -> String {
        format!("http://verso:{}@127.0.0.1:{}", self.token, self.proxy_port)
    }

    /// Zero-exposure TLS-upgrading HTTPS gateway base URL:
    /// `http://127.0.0.1:<port>/__verso_tls__/<token>`
    ///
    /// Append `/<host>/<path>` (e.g. `$VERSO_HTTPS_GATEWAY/api.morphllm.com/v1`) so
    /// sandboxed clients can talk to HTTPS APIs with placeholder secrets while Verso
    /// upgrades to verified TLS 1.3 on the host and injects real credentials strictly
    /// when host + method + canonical path match.
    pub fn https_gateway_url(&self) -> String {
        format!(
            "http://127.0.0.1:{}{}{}",
            self.proxy_port, TLS_GATEWAY_PREFIX, self.token
        )
    }

    /// Capability-scoped Inter-Sandbox Message Bus base URL:
    /// `http://127.0.0.1:<port>/__verso_bus__/<token>`
    ///
    /// - `POST $VERSO_BUS_URL/<channel>` publishes an authenticated message
    /// - `GET $VERSO_BUS_URL/<channel>?after=<seq>&wait_ms=<ms>` long-polls for messages
    pub fn bus_url(&self) -> String {
        format!(
            "http://127.0.0.1:{}{}{}",
            self.proxy_port, BUS_GATEWAY_PREFIX, self.token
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
        Self::start_with_unix_socket(None)
    }

    /// Start the multiplexed egress broker on localhost TCP, plus an optional Unix
    /// domain socket (`egress.sock`) so sandboxes inside isolated Linux `CLONE_NEWNET`
    /// network namespaces can still reach the broker while keeping a 100% private `127.0.0.1`!
    pub fn start_with_unix_socket(
        unix_socket: Option<std::path::PathBuf>,
    ) -> Result<Arc<Self>, NetError> {
        // Bind BOTH TCP and optional Unix listeners BEFORE spawning ANY background threads
        // so a fallible bind can NEVER leak a listener or accept thread!
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;

        #[cfg(unix)]
        let bound_unix = if let Some(path) = unix_socket {
            use std::os::unix::fs::PermissionsExt;
            use std::os::unix::net::UnixListener;
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::remove_file(&path);
            let ulistener = UnixListener::bind(&path)?;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            Some((path, ulistener))
        } else {
            None
        };
        #[cfg(not(unix))]
        let _ = unix_socket;

        let policies: Arc<RwLock<HashMap<String, NetworkPolicy>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let bus = Arc::new(MessageBus::default());
        let stop = Arc::new(AtomicBool::new(false));
        let active_conns = Arc::new(AtomicUsize::new(0));

        let pol_bg = Arc::clone(&policies);
        let bus_bg = Arc::clone(&bus);
        let stop_bg = Arc::clone(&stop);
        let conns_bg = Arc::clone(&active_conns);
        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                if let Ok(mut stream) = incoming {
                    if conns_bg.fetch_add(1, Ordering::AcqRel) >= MAX_BROKER_CONNS {
                        conns_bg.fetch_sub(1, Ordering::AcqRel);
                        let _ = stream.set_write_timeout(Some(Duration::from_millis(50)));
                        let _ = send_error(
                            &mut stream,
                            503,
                            "Service Unavailable",
                            "broker connection limit reached",
                        );
                        continue;
                    }
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(35)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(35)));
                    let table = Arc::clone(&pol_bg);
                    let b = Arc::clone(&bus_bg);
                    let c = Arc::clone(&conns_bg);
                    if thread::Builder::new()
                        .spawn(move || {
                            struct ConnGuard(Arc<AtomicUsize>);
                            impl Drop for ConnGuard {
                                fn drop(&mut self) {
                                    self.0.fetch_sub(1, Ordering::AcqRel);
                                }
                            }
                            let _guard = ConnGuard(c);
                            let _ = handle_broker_client(stream, &table, &b, None);
                        })
                        .is_err()
                    {
                        conns_bg.fetch_sub(1, Ordering::AcqRel);
                    }
                }
            }
        });

        #[cfg(unix)]
        let (unix_path, unix_handle) = if let Some((path, ulistener)) = bound_unix {
            let pol_u = Arc::clone(&policies);
            let bus_u = Arc::clone(&bus);
            let stop_u = Arc::clone(&stop);
            let conns_u = Arc::clone(&active_conns);
            let uhandle = thread::spawn(move || {
                for incoming in ulistener.incoming() {
                    if stop_u.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Ok(mut stream) = incoming {
                        if conns_u.fetch_add(1, Ordering::AcqRel) >= MAX_BROKER_CONNS {
                            conns_u.fetch_sub(1, Ordering::AcqRel);
                            let _ = stream.set_write_timeout(Some(Duration::from_millis(50)));
                            let _ = send_error(
                                &mut stream,
                                503,
                                "Service Unavailable",
                                "broker connection limit reached",
                            );
                            continue;
                        }
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(35)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(35)));
                        let table = Arc::clone(&pol_u);
                        let b = Arc::clone(&bus_u);
                        let c = Arc::clone(&conns_u);
                        if thread::Builder::new()
                            .spawn(move || {
                                struct ConnGuard(Arc<AtomicUsize>);
                                impl Drop for ConnGuard {
                                    fn drop(&mut self) {
                                        self.0.fetch_sub(1, Ordering::AcqRel);
                                    }
                                }
                                let _guard = ConnGuard(c);
                                let _ = handle_broker_client(stream, &table, &b, None);
                            })
                            .is_err()
                        {
                            conns_u.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                }
            });
            (Some(path), Some(uhandle))
        } else {
            (None, None)
        };

        Ok(Arc::new(Self {
            addr,
            #[cfg(unix)]
            unix_path,
            policies,
            bus,
            token_seq: AtomicU64::new(1),
            stop,
            handle: Some(handle),
            #[cfg(unix)]
            unix_handle,
        }))
    }

    pub fn bus(&self) -> &Arc<MessageBus> {
        &self.bus
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn unix_socket_path(&self) -> Option<&std::path::Path> {
        #[cfg(unix)]
        {
            self.unix_path.as_deref()
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    /// Register a sandbox policy in O(1) with a 128-bit CSPRNG bearer token.
    pub fn register(self: &Arc<Self>, mut policy: NetworkPolicy) -> EgressLease {
        let seq = self.token_seq.fetch_add(1, Ordering::Relaxed);
        let token = generate_random_token();
        if policy.bus_sender_id.is_none() {
            // Non-secret sender ID so MessageBus never leaks any prefix of the bearer token!
            policy.bus_sender_id = Some(format!("sb-anon-{seq}"));
        }
        self.policies.write().unwrap().insert(token.clone(), policy);
        EgressLease {
            broker: Arc::clone(self),
            token,
            proxy_port: self.addr.port(),
        }
    }

    fn revoke(&self, token: &str) {
        self.policies.write().unwrap().remove(token);
    }

    /// Gracefully wake and stop broker listener threads before scratch dirs are deleted.
    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        #[cfg(unix)]
        if let Some(ref p) = self.unix_path {
            let _ = std::os::unix::net::UnixStream::connect(p);
        }
    }
}

impl Drop for EgressBroker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if TcpStream::connect(self.addr).is_ok()
            && let Some(h) = self.handle.take()
        {
            let _ = h.join();
        }
        #[cfg(unix)]
        {
            let woke = self
                .unix_path
                .as_ref()
                .is_some_and(|p| std::os::unix::net::UnixStream::connect(p).is_ok());
            if woke && let Some(h) = self.unix_handle.take() {
                let _ = h.join();
            }
            if let Some(ref p) = self.unix_path {
                let _ = std::fs::remove_file(p);
            }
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
        let bus = Arc::new(MessageBus::default());

        let stop_bg = Arc::clone(&stop);
        let active_conns = Arc::new(AtomicUsize::new(0));
        let conns_bg = Arc::clone(&active_conns);
        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                if let Ok(mut stream) = incoming {
                    if conns_bg.fetch_add(1, Ordering::AcqRel) >= MAX_BROKER_CONNS {
                        conns_bg.fetch_sub(1, Ordering::AcqRel);
                        let _ = stream.set_write_timeout(Some(Duration::from_millis(50)));
                        let _ = send_error(
                            &mut stream,
                            503,
                            "Service Unavailable",
                            "proxy connection limit reached",
                        );
                        continue;
                    }
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                    let pol = Arc::clone(&policy);
                    let tbl = Arc::clone(&empty);
                    let b = Arc::clone(&bus);
                    let c = Arc::clone(&conns_bg);
                    if thread::Builder::new()
                        .spawn(move || {
                            struct ConnGuard(Arc<AtomicUsize>);
                            impl Drop for ConnGuard {
                                fn drop(&mut self) {
                                    self.0.fetch_sub(1, Ordering::AcqRel);
                                }
                            }
                            let _guard = ConnGuard(c);
                            let _ = handle_broker_client(stream, &tbl, &b, Some(&pol));
                        })
                        .is_err()
                    {
                        conns_bg.fetch_sub(1, Ordering::AcqRel);
                    }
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

/// Generate a cryptographically secure 128-bit bearer token using the OS CSPRNG
/// via `rustls`'s `ring` provider (fail-closed across macOS, Linux, and Windows).
fn generate_random_token() -> String {
    let mut rand_bytes = [0u8; 16];
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut rand_bytes)
        .expect("OS CSPRNG unavailable for bearer token generation");
    let mut hex = String::with_capacity(36);
    hex.push_str("vrs_");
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

trait BrokerStream: Read + Write + Send + Sized + 'static {
    fn try_clone_stream(&self) -> io::Result<Self>;
    fn shutdown_write(&self);
    fn set_tunnel_timeouts(&self, dur: Option<Duration>);
}

impl BrokerStream for TcpStream {
    fn try_clone_stream(&self) -> io::Result<Self> {
        self.try_clone()
    }
    fn shutdown_write(&self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
    fn set_tunnel_timeouts(&self, dur: Option<Duration>) {
        let _ = self.set_read_timeout(dur);
        let _ = self.set_write_timeout(dur);
    }
}

#[cfg(unix)]
impl BrokerStream for std::os::unix::net::UnixStream {
    fn try_clone_stream(&self) -> io::Result<Self> {
        self.try_clone()
    }
    fn shutdown_write(&self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
    fn set_tunnel_timeouts(&self, dur: Option<Duration>) {
        let _ = self.set_read_timeout(dur);
        let _ = self.set_write_timeout(dur);
    }
}

fn send_error<S: Write>(stream: &mut S, code: u16, reason: &str, body: &str) -> io::Result<()> {
    send_error_with(stream, code, reason, "", body)
}

/// The 407 for a proxy request. RFC 9110 requires the challenge, and clients that wait for it
/// (git, `curl --proxy-anyauth`) fail without it. The bus and TLS gateway take their token from
/// the URL, so their 407 has no challenge.
fn send_proxy_auth_required<S: Write>(stream: &mut S, body: &str) -> io::Result<()> {
    send_error_with(
        stream,
        407,
        "Proxy Authentication Required",
        "Proxy-Authenticate: Basic realm=\"Verso\"\r\n",
        body,
    )
}

fn send_error_with<S: Write>(
    stream: &mut S,
    code: u16,
    reason: &str,
    header: &str,
    body: &str,
) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\n{header}Content-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
    if !bytes.len().is_multiple_of(4) {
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

/// RFC 9110 §5.6.2 `tchar` check for HTTP methods and header field names.
fn is_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Reject bare `\r`, `\n`, `\0`, DEL (`0x7F`), and other C0 CTLs (except HTAB) in header values.
fn is_safe_header_value(s: &str) -> bool {
    !s.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

/// Format an upstream `Host` header value, re-bracketing IPv6 literals per RFC 9110.
fn format_host_header(host: &str, port: u16, default_port: u16) -> String {
    let bare = host.trim_matches(|c| c == '[' || c == ']');
    let h = if bare.contains(':') {
        format!("[{bare}]")
    } else {
        bare.to_string()
    };
    if port == default_port {
        h
    } else {
        format!("{h}:{port}")
    }
}

/// Strip trailing CRLF or LF and reject any embedded bare `\r` or `\0` inside the line.
fn strip_line_eol_strict(line: &str) -> Option<&str> {
    let stripped = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(line);
    if stripped.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return None;
    }
    Some(stripped)
}

/// Reject path-traversal, path-parameter (`..;`), double-encoding (`%25`), NUL (`%00`),
/// fragment (`#`), empty/double-slash (`//`), and dot-prefixed segments before matching
/// `allowed_path_prefixes`.
fn is_safe_canonical_path(path: &str) -> bool {
    if !path.starts_with('/')
        || path.contains('\\')
        || path.contains('#')
        || path.contains(';')
        || path.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%25")
        || lower.contains("%00")
        || lower.contains("//")
    {
        return false;
    }
    let path_only = lower.split('?').next().unwrap_or(&lower);
    !path_only
        .split('/')
        .any(|seg| seg == ".." || seg == "." || seg.starts_with(".."))
}

/// Segment-boundary-safe prefix check (`/v1` matches `/v1`, `/v1/...`, `/v1?...`, NOT `/v1admin`).
fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    if prefix.ends_with('/') {
        path.starts_with(prefix)
    } else {
        path == prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/') || rest.starts_with('?'))
    }
}

/// Only substitute secret placeholders inside designated credential headers (anti-reflection!).
fn is_secret_header_allowed(header_name: &str) -> bool {
    header_name.eq_ignore_ascii_case("authorization")
        || header_name.eq_ignore_ascii_case("x-api-key")
        || header_name.eq_ignore_ascii_case("api-key")
        || header_name.eq_ignore_ascii_case("x-goog-api-key")
        || header_name.eq_ignore_ascii_case("x-auth-token")
}

fn handle_broker_client<S: BrokerStream>(
    mut client: S,
    policies: &RwLock<HashMap<String, NetworkPolicy>>,
    bus: &MessageBus,
    fixed_policy: Option<&NetworkPolicy>,
) -> io::Result<()> {
    let header_deadline = Instant::now() + Duration::from_secs(15);
    let mut reader = BufReader::new(client.try_clone_stream()?);
    let request_line = match read_line_bounded(&mut reader, 8192) {
        Ok(Some(l)) => l,
        Ok(None) => return Ok(()),
        Err(_) => return send_error(&mut client, 414, "URI Too Long", "request line too long"),
    };
    let Some(req_clean) = strip_line_eol_strict(&request_line) else {
        return send_error(
            &mut client,
            400,
            "Bad Request",
            "invalid control bytes in request line",
        );
    };
    let parts: Vec<&str> = req_clean.split(' ').collect();
    if parts.len() != 3 {
        return send_error(&mut client, 400, "Bad Request", "malformed request line");
    }
    let method = parts[0];
    let target = parts[1];
    let version = parts[2];
    if !is_http_token(method)
        || target.is_empty()
        || target.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'#')
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
    {
        return send_error(&mut client, 400, "Bad Request", "invalid HTTP request line");
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut total_hdr_bytes = request_line.len();
    let mut content_lengths: Vec<usize> = Vec::new();
    let mut headers_complete = false;

    loop {
        if Instant::now() >= header_deadline {
            return send_error(&mut client, 408, "Request Timeout", "header read timeout");
        }
        let remaining = MAX_HEADER_BYTES.saturating_sub(total_hdr_bytes);
        if remaining == 0 {
            return send_error(
                &mut client,
                431,
                "Request Header Fields Too Large",
                "headers too large",
            );
        }
        let line = match read_line_bounded(&mut reader, remaining) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(_) => {
                return send_error(
                    &mut client,
                    431,
                    "Request Header Fields Too Large",
                    "headers too large",
                );
            }
        };
        if line == "\r\n" || line == "\n" {
            headers_complete = true;
            break;
        }
        total_hdr_bytes += line.len();
        let Some(clean_line) = strip_line_eol_strict(&line) else {
            return send_error(
                &mut client,
                400,
                "Bad Request",
                "invalid control bytes in header",
            );
        };
        // RFC 9112 §5.1: reject obs-fold (leading whitespace) and whitespace before ':'
        if clean_line.starts_with([' ', '\t']) {
            return send_error(
                &mut client,
                400,
                "Bad Request",
                "obs-fold headers are forbidden",
            );
        }
        let Some((k, v)) = clean_line.split_once(':') else {
            return send_error(&mut client, 400, "Bad Request", "malformed header");
        };
        if !is_http_token(k) {
            return send_error(&mut client, 400, "Bad Request", "invalid header name");
        }
        let val = v.trim_matches(|c| c == ' ' || c == '\t');
        if !is_safe_header_value(val) {
            return send_error(&mut client, 400, "Bad Request", "invalid header value");
        }
        let key = k.to_string();
        let val = val.to_string();
        if key.eq_ignore_ascii_case("content-length") {
            // RFC 9110 §8.6: Content-Length = 1*DIGIT (reject signed "+2", spaces, etc.)
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return send_error(
                    &mut client,
                    400,
                    "Bad Request",
                    "invalid Content-Length header",
                );
            }
            let Ok(parsed) = val.parse::<usize>() else {
                return send_error(
                    &mut client,
                    400,
                    "Bad Request",
                    "invalid Content-Length header",
                );
            };
            content_lengths.push(parsed);
        }
        headers.push((key, val));
    }

    if !headers_complete {
        return send_error(&mut client, 400, "Bad Request", "incomplete HTTP headers");
    }

    // Reject duplicate conflicting Content-Length headers, unsupported Transfer-Encoding, and CL+TE smuggling
    if content_lengths.len() > 1 && content_lengths.iter().any(|&v| v != content_lengths[0]) {
        return send_error(
            &mut client,
            400,
            "Bad Request",
            "conflicting Content-Length headers",
        );
    }
    let te_values: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
        .map(|(_, v)| v.trim())
        .collect();
    let is_chunked = if te_values.is_empty() {
        false
    } else if te_values.len() == 1 && te_values[0].eq_ignore_ascii_case("chunked") {
        true
    } else {
        return send_error(
            &mut client,
            400,
            "Bad Request",
            "unsupported or ambiguous Transfer-Encoding header",
        );
    };
    if is_chunked && !content_lengths.is_empty() {
        return send_error(
            &mut client,
            400,
            "Bad Request",
            "conflicting Content-Length and Transfer-Encoding headers",
        );
    }

    // Check for capability-scoped Inter-Sandbox Message Bus route:
    //   `/__verso_bus__/<token>/<channel>[?after=<seq>&wait_ms=<ms>]`
    if let Some(bus_res) = parse_bus_target(target) {
        let bus_route = match bus_res {
            Ok(r) => r,
            Err(msg) => return send_error(&mut client, 400, "Bad Request", msg),
        };
        let policy_owned: NetworkPolicy;
        let policy: &NetworkPolicy = if let Some(p) = fixed_policy {
            p
        } else {
            let Some(p) = policies.read().unwrap().get(&bus_route.token).cloned() else {
                return send_error(
                    &mut client,
                    407,
                    "Proxy Authentication Required",
                    "invalid or revoked Verso bus token",
                );
            };
            policy_owned = p;
            &policy_owned
        };

        let ch_allowed = policy
            .allowed_bus_channels
            .iter()
            .any(|c| c == "*" || c == &bus_route.channel);
        if !ch_allowed {
            return send_error(
                &mut client,
                403,
                "Forbidden",
                &format!(
                    "bus channel '{}' not authorized for this sandbox",
                    bus_route.channel
                ),
            );
        }

        if method.eq_ignore_ascii_case("POST") {
            let body = match read_request_body(
                &mut reader,
                &content_lengths,
                is_chunked,
                MAX_BUS_BODY_BYTES,
            ) {
                Ok(b) => b,
                Err(413) => {
                    return send_error(
                        &mut client,
                        413,
                        "Payload Too Large",
                        "bus message too large",
                    );
                }
                Err(code) => {
                    return send_error(&mut client, code, "Bad Request", "invalid bus body");
                }
            };
            let body_str = String::from_utf8_lossy(&body).into_owned();
            if body_str.len() > MAX_BUS_BODY_BYTES {
                return send_error(
                    &mut client,
                    413,
                    "Payload Too Large",
                    "bus message too large",
                );
            }
            let sender = policy
                .bus_sender_id
                .clone()
                .unwrap_or_else(|| "sb-anonymous".to_string());
            let msg = match bus.publish(&bus_route.channel, sender, body_str) {
                Ok(m) => m,
                Err(reason) => return send_error(&mut client, 429, "Too Many Requests", reason),
            };
            let json = serde_json::to_string(&msg).unwrap_or_else(|_| "{}".to_string());
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                json.len()
            );
            client.write_all(resp.as_bytes())?;
            client.flush()?;
            return Ok(());
        } else if method.eq_ignore_ascii_case("GET") {
            let msgs = bus.recv(&bus_route.channel, bus_route.after_seq, bus_route.wait_ms);
            let json = serde_json::to_string(&msgs).unwrap_or_else(|_| "[]".to_string());
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                json.len()
            );
            client.write_all(resp.as_bytes())?;
            client.flush()?;
            return Ok(());
        } else {
            return send_error(
                &mut client,
                405,
                "Method Not Allowed",
                "use GET or POST on bus channel",
            );
        }
    }

    // Check for zero-exposure TLS-Upgrading Secret Gateway route:
    //   `/__verso_tls__/<token>/<host>[:<port>][/<path>]`
    // (accepted in both origin-form and absolute-form if client routes via HTTP_PROXY).
    if let Some(tls_res) = parse_tls_gateway_target(target) {
        let tls_route = match tls_res {
            Ok(r) => r,
            Err(msg) => return send_error(&mut client, 400, "Bad Request", msg),
        };
        let policy_owned: NetworkPolicy;
        let policy: &NetworkPolicy = if let Some(p) = fixed_policy {
            p
        } else {
            let Some(p) = policies.read().unwrap().get(&tls_route.token).cloned() else {
                return send_error(
                    &mut client,
                    407,
                    "Proxy Authentication Required",
                    "invalid or revoked Verso TLS gateway token",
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
                &format!("host '{}' blocked by Verso egress policy", tls_route.host),
            );
        }

        let pinned_addr =
            match resolve_and_validate(&tls_route.host, tls_route.port, policy.allow_private_ips) {
                Ok(a) => a,
                Err(reason) => return send_error(&mut client, 403, "Forbidden", &reason),
            };

        let body =
            match read_request_body(&mut reader, &content_lengths, is_chunked, MAX_BODY_BYTES) {
                Ok(b) => b,
                Err(413) => {
                    return send_error(
                        &mut client,
                        413,
                        "Payload Too Large",
                        "request body too large",
                    );
                }
                Err(code) => {
                    return send_error(
                        &mut client,
                        code,
                        "Bad Request",
                        "invalid or oversized request body",
                    );
                }
            };

        let server_name = match rustls::pki_types::ServerName::try_from(tls_route.host.clone()) {
            Ok(s) => s,
            Err(_) => {
                return send_error(&mut client, 400, "Bad Request", "invalid TLS SNI hostname");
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

        let host_hdr_val = format_host_header(&tls_route.host, tls_route.port, 443);
        let mut out = format!("{method} {} {version}\r\n", tls_route.path);
        out.push_str(&format!("Host: {host_hdr_val}\r\n"));
        let safe_path = is_safe_canonical_path(&tls_route.path);
        let hop_headers = collect_connection_hop_headers(&headers);

        for (k, v) in &headers {
            if k.eq_ignore_ascii_case("host")
                || k.eq_ignore_ascii_case("connection")
                || k.eq_ignore_ascii_case("keep-alive")
                || k.eq_ignore_ascii_case("upgrade")
                || k.eq_ignore_ascii_case("te")
                || k.eq_ignore_ascii_case("proxy-connection")
                || k.eq_ignore_ascii_case("proxy-authorization")
                || k.eq_ignore_ascii_case("transfer-encoding")
                || k.eq_ignore_ascii_case("content-length")
                || hop_headers.iter().any(|h| k.eq_ignore_ascii_case(h))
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
            return send_error(
                &mut client,
                502,
                "Bad Gateway",
                &format!("TLS write failed: {e}"),
            );
        }
        if !body.is_empty()
            && let Err(e) = tls_stream.write_all(&body)
        {
            return send_error(
                &mut client,
                502,
                "Bad Gateway",
                &format!("TLS body failed: {e}"),
            );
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
            return send_proxy_auth_required(&mut client, "missing Verso sandbox proxy token");
        };
        let Some(p) = policies.read().unwrap().get(&token).cloned() else {
            return send_proxy_auth_required(
                &mut client,
                "invalid or revoked Verso sandbox proxy token",
            );
        };
        policy_owned = p;
        &policy_owned
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = match split_host_port(target, 443) {
            Ok(hp) => hp,
            Err(msg) => return send_error(&mut client, 400, "Bad Request", msg),
        };
        if !is_host_allowed(policy, &host) {
            return send_error(
                &mut client,
                403,
                "Forbidden",
                &format!("host '{host}' blocked by Verso egress policy"),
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
        let _ = upstream.set_read_timeout(Some(Duration::from_secs(120)));
        let _ = upstream.set_write_timeout(Some(Duration::from_secs(120)));
        // Raise client tunnel timeout from the 35 s header deadline so long-lived streaming
        // responses (e.g. LLM SSE over CONNECT) do not prematurely half-close while client is quiet!
        client.set_tunnel_timeouts(Some(Duration::from_secs(120)));
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        client.flush()?;

        // Flush any pipelined bytes already buffered in `BufReader` before starting raw tunnel!
        let buffered = reader.buffer().to_vec();
        let mut u_write = upstream.try_clone()?;
        if !buffered.is_empty() && u_write.write_all(&buffered).is_err() {
            return Ok(());
        }
        let mut c_read = reader.into_inner();
        let t1 = thread::Builder::new().spawn(move || {
            let _ = io::copy(&mut c_read, &mut u_write);
            let _ = u_write.shutdown(std::net::Shutdown::Write);
        });
        let _ = io::copy(&mut upstream, &mut client);
        client.shutdown_write();
        if let Ok(h) = t1 {
            let _ = h.join();
        }
        return Ok(());
    }

    // Plain HTTP forward proxy with canonical authority verification, anti-SSRF, & loopback-only secret injection
    let (host, port, path) = match parse_http_url(target, &headers) {
        Ok(v) => v,
        Err(msg) => return send_error(&mut client, 400, "Bad Request", msg),
    };
    if host.is_empty() {
        return send_error(&mut client, 400, "Bad Request", "missing target host");
    }

    // Reject duplicate Host headers and verify Host (host + port) matches URI authority!
    let host_headers: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())
        .collect();
    if host_headers.len() > 1 {
        return send_error(&mut client, 400, "Bad Request", "duplicate Host headers");
    }
    if let Some(&hdr_host) = host_headers.first() {
        let (hh, hp) = match split_host_port(hdr_host, port) {
            Ok(hp) => hp,
            Err(msg) => return send_error(&mut client, 400, "Bad Request", msg),
        };
        if !hh.eq_ignore_ascii_case(&host) || hp != port {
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
            &format!("host '{host}' blocked by Verso egress policy"),
        );
    }

    let pinned_addr = match resolve_and_validate(&host, port, policy.allow_private_ips) {
        Ok(a) => a,
        Err(reason) => return send_error(&mut client, 403, "Forbidden", &reason),
    };

    let body = match read_request_body(&mut reader, &content_lengths, is_chunked, MAX_BODY_BYTES) {
        Ok(b) => b,
        Err(413) => {
            return send_error(
                &mut client,
                413,
                "Payload Too Large",
                "request body too large",
            );
        }
        Err(code) => {
            return send_error(
                &mut client,
                code,
                "Bad Request",
                "invalid or oversized request body",
            );
        }
    };

    let mut upstream = match TcpStream::connect_timeout(&pinned_addr, Duration::from_secs(10)) {
        Ok(s) => s,
        Err(e) => return send_error(&mut client, 502, "Bad Gateway", &e.to_string()),
    };
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = upstream.set_write_timeout(Some(Duration::from_secs(60)));

    // Security: NEVER inject real secrets over unencrypted plaintext HTTP to external hosts!
    // External API credentials MUST use the verified TLS 1.3 gateway (`$VERSO_HTTPS_GATEWAY`).
    // Plaintext injection is permitted ONLY for explicit local loopback test targets (`allow_private_ips`).
    let allow_plain_http_secret = policy.allow_private_ips && pinned_addr.ip().is_loopback();

    let canonical_host = format_host_header(&host, port, 80);
    let mut out = format!("{method} {path} {version}\r\nHost: {canonical_host}\r\n");
    let safe_path = is_safe_canonical_path(&path);
    let hop_headers = collect_connection_hop_headers(&headers);
    for (k, v) in &headers {
        // Strip hop-by-hop, proxy auth, framing, and duplicate Host headers before forwarding!
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("keep-alive")
            || k.eq_ignore_ascii_case("upgrade")
            || k.eq_ignore_ascii_case("te")
            || k.eq_ignore_ascii_case("proxy-connection")
            || k.eq_ignore_ascii_case("proxy-authorization")
            || k.eq_ignore_ascii_case("transfer-encoding")
            || k.eq_ignore_ascii_case("content-length")
            || hop_headers.iter().any(|h| k.eq_ignore_ascii_case(h))
        {
            continue;
        }
        let val = if allow_plain_http_secret {
            apply_secret_rules(policy, k, v, &host, method, &path, safe_path)
        } else {
            v.clone()
        };
        out.push_str(&format!("{k}: {val}\r\n"));
    }
    if !body.is_empty() || !content_lengths.is_empty() || is_chunked {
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

fn collect_connection_hop_headers(headers: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("connection") {
            for part in v.split(',') {
                let name = part.trim();
                if !name.is_empty() {
                    out.push(name.to_string());
                }
            }
        }
    }
    out
}

fn split_authority_and_path(rest: &str) -> (&str, String) {
    let split_idx = rest.find(['/', '?', '#']);
    match split_idx {
        Some(idx) if rest.as_bytes()[idx] == b'/' => (&rest[..idx], rest[idx..].to_string()),
        Some(idx) if rest.as_bytes()[idx] == b'?' => (&rest[..idx], format!("/{}", &rest[idx..])),
        Some(idx) => (&rest[..idx], "/".to_string()),
        None => (rest, "/".to_string()),
    }
}

struct BusRoute {
    token: String,
    channel: String,
    after_seq: u64,
    wait_ms: u64,
}

fn parse_bus_target(target: &str) -> Option<Result<BusRoute, &'static str>> {
    let raw_path = if target.starts_with(BUS_GATEWAY_PREFIX) {
        target
    } else {
        let rest = target.strip_prefix("http://")?;
        let idx = rest.find('/')?;
        let p = &rest[idx..];
        if !p.starts_with(BUS_GATEWAY_PREFIX) {
            return None;
        }
        p
    };

    let Some(after) = raw_path.strip_prefix(BUS_GATEWAY_PREFIX) else {
        return Some(Err("malformed bus URL"));
    };
    let Some((token, rest)) = after.split_once('/') else {
        return Some(Err("missing bus channel in URL"));
    };
    if token.is_empty() {
        return Some(Err("missing bus token in URL"));
    }
    let (channel_raw, query) = match rest.split_once('?') {
        Some((c, q)) => (c, Some(q)),
        None => (rest, None),
    };
    let channel = channel_raw.trim_matches('/');
    if channel.is_empty()
        || channel.len() > 128
        || channel.contains("..")
        || channel.contains('\\')
        || channel.contains('\0')
        || channel.contains('#')
        || channel.chars().any(char::is_whitespace)
    {
        return Some(Err("invalid bus channel name"));
    }
    let mut after_seq = 0u64;
    let mut wait_ms = 0u64;
    if let Some(q) = query {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            if let Some((k, v)) = pair.split_once('=') {
                if k == "after" {
                    after_seq = match v.parse::<u64>() {
                        Ok(n) => n,
                        Err(_) => {
                            return Some(Err("invalid 'after' query parameter (expected u64)"));
                        }
                    };
                } else if k == "wait_ms" {
                    wait_ms = match v.parse::<u64>() {
                        Ok(n) => n,
                        Err(_) => {
                            return Some(Err("invalid 'wait_ms' query parameter (expected u64)"));
                        }
                    };
                }
            }
        }
    }
    Some(Ok(BusRoute {
        token: token.to_string(),
        channel: channel.to_string(),
        after_seq,
        wait_ms,
    }))
}

struct TlsGatewayRoute {
    token: String,
    host: String,
    port: u16,
    path: String,
}

fn parse_tls_gateway_target(target: &str) -> Option<Result<TlsGatewayRoute, &'static str>> {
    let raw_path = if target.starts_with(TLS_GATEWAY_PREFIX) {
        target
    } else {
        let rest = target.strip_prefix("http://")?;
        let idx = rest.find('/')?;
        let p = &rest[idx..];
        if !p.starts_with(TLS_GATEWAY_PREFIX) {
            return None;
        }
        p
    };

    let Some(after) = raw_path.strip_prefix(TLS_GATEWAY_PREFIX) else {
        return Some(Err("malformed TLS gateway URL"));
    };
    let Some((token, rest)) = after.split_once('/') else {
        return Some(Err("missing upstream host in TLS gateway URL"));
    };
    if token.is_empty() {
        return Some(Err("missing token in TLS gateway URL"));
    }
    if rest.is_empty() || rest.starts_with('/') {
        return Some(Err("missing upstream host in TLS gateway URL"));
    }
    let (authority, path) = split_authority_and_path(rest);
    let (host, port) = match split_host_port(authority, 443) {
        Ok(hp) => hp,
        Err(msg) => return Some(Err(msg)),
    };
    if host.is_empty() {
        return Some(Err("missing upstream host in TLS gateway URL"));
    }
    Some(Ok(TlsGatewayRoute {
        token: token.to_string(),
        host,
        port,
        path,
    }))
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
    // RFC 9110 §9.3.8: NEVER send credentials on TRACE (reflection risk) or CONNECT
    if method.eq_ignore_ascii_case("TRACE") || method.eq_ignore_ascii_case("CONNECT") {
        return val;
    }
    if is_secret_header_allowed(header_name) {
        for rule in &policy.secret_rules {
            if rule.placeholder.is_empty()
                || rule
                    .real_value
                    .bytes()
                    .any(|b| b == b'\r' || b == b'\n' || b == 0)
            {
                continue;
            }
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
                        .any(|p| path_matches_prefix(path, p)));
            if host_ok && method_ok && path_ok && val.contains(&rule.placeholder) {
                val = val.replace(&rule.placeholder, &rule.real_value);
            }
        }
    }
    val
}

fn read_exact_incremental<R: Read>(
    reader: &mut R,
    out: &mut Vec<u8>,
    mut remaining: usize,
    deadline: Instant,
) -> Result<(), u16> {
    let mut chunk = [0u8; 64 * 1024];
    while remaining > 0 {
        if Instant::now() >= deadline {
            return Err(408);
        }
        let take = remaining.min(chunk.len());
        reader.read_exact(&mut chunk[..take]).map_err(|_| 400u16)?;
        out.extend_from_slice(&chunk[..take]);
        remaining -= take;
    }
    Ok(())
}

fn read_request_body<R: BufRead>(
    reader: &mut R,
    content_lengths: &[usize],
    is_chunked: bool,
    max_bytes: usize,
) -> Result<Vec<u8>, u16> {
    let body_deadline = Instant::now() + Duration::from_secs(60);
    if is_chunked {
        const MAX_CHUNKS: usize = 65_536;
        const MAX_TRAILER_LINES: usize = 64;
        const MAX_TRAILER_BYTES: usize = 8 * 1024;
        let mut out = Vec::new();
        let mut chunks = 0usize;
        loop {
            if Instant::now() >= body_deadline {
                return Err(408);
            }
            chunks += 1;
            if chunks > MAX_CHUNKS {
                return Err(400);
            }
            let line = match read_line_bounded(reader, 1024) {
                Ok(Some(l)) => l,
                _ => return Err(400),
            };
            let Some(raw_no_eol) = strip_line_eol_strict(&line) else {
                return Err(400);
            };
            let size_part = raw_no_eol.split(';').next().unwrap_or("");
            // RFC 9112 §7.1: chunk-size = 1*HEXDIG (forbid leading whitespace or non-hex!)
            if size_part.is_empty()
                || size_part.starts_with(char::is_whitespace)
                || !size_part.trim_end().bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(400);
            }
            let chunk_len = usize::from_str_radix(size_part.trim_end(), 16).map_err(|_| 400u16)?;
            if chunk_len == 0 {
                // Consume bounded trailing headers up to the mandatory terminating blank line
                let mut t_lines = 0usize;
                let mut t_bytes = 0usize;
                loop {
                    if Instant::now() >= body_deadline {
                        return Err(408);
                    }
                    match read_line_bounded(reader, 1024) {
                        Ok(Some(l)) if l == "\r\n" || l == "\n" => break,
                        Ok(Some(l)) => {
                            t_lines += 1;
                            t_bytes = t_bytes.saturating_add(l.len());
                            if t_lines > MAX_TRAILER_LINES || t_bytes > MAX_TRAILER_BYTES {
                                return Err(431);
                            }
                        }
                        _ => return Err(400),
                    }
                }
                break;
            }
            if out.len().saturating_add(chunk_len) > max_bytes {
                return Err(413);
            }
            // Read incrementally (never pre-allocate huge unreceived chunk buffers!)
            read_exact_incremental(reader, &mut out, chunk_len, body_deadline)?;
            // Assert mandatory CRLF after chunk payload
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).map_err(|_| 400u16)?;
            if crlf != *b"\r\n" {
                return Err(400);
            }
        }
        return Ok(out);
    }

    let content_len = content_lengths.first().copied().unwrap_or(0);
    if content_len > max_bytes {
        return Err(413);
    }
    // Read incrementally in bounded 64 KiB chunks so sending `Content-Length: 16777216`
    // and stalling CANNOT allocate 16 MiB per connection!
    let mut body = Vec::with_capacity(content_len.min(64 * 1024));
    read_exact_incremental(reader, &mut body, content_len, body_deadline)?;
    Ok(body)
}

fn split_host_port(raw: &str, default_port: u16) -> Result<(String, u16), &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("missing host");
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ip6, tail)) = rest.split_once(']') else {
            return Err("malformed IPv6 host bracket");
        };
        if ip6.is_empty() {
            return Err("empty IPv6 host");
        }
        if tail.is_empty() {
            return Ok((ip6.to_string(), default_port));
        }
        let Some(p_str) = tail.strip_prefix(':') else {
            return Err("malformed IPv6 authority");
        };
        let port = parse_valid_port(p_str)?;
        return Ok((ip6.to_string(), port));
    }
    if let Some((h, p_str)) = trimmed.rsplit_once(':') {
        if h.is_empty() {
            return Err("missing host before port");
        }
        // Reject unbracketed IPv6 or malformed port strings cleanly
        if h.contains(':') {
            return Err("IPv6 literals must be enclosed in brackets");
        }
        let port = parse_valid_port(p_str)?;
        return Ok((h.to_string(), port));
    }
    Ok((trimmed.to_string(), default_port))
}

fn parse_valid_port(p_str: &str) -> Result<u16, &'static str> {
    if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid port");
    }
    let port = p_str.parse::<u16>().map_err(|_| "port out of range")?;
    if port == 0 {
        return Err("port 0 is not allowed");
    }
    Ok(port)
}

fn parse_http_url(
    target: &str,
    headers: &[(String, String)],
) -> Result<(String, u16, String), &'static str> {
    if target.len() >= 7 && target[..7].eq_ignore_ascii_case("http://") {
        let rest = &target[7..];
        let (authority, path) = split_authority_and_path(rest);
        let (host, port) = split_host_port(authority, 80)?;
        return Ok((host, port, path));
    }
    if target.contains("://") {
        return Err("only http:// scheme is supported for plain HTTP proxy requests");
    }
    if !target.starts_with('/') {
        return Err("origin-form request target must start with '/'");
    }
    let host_hdr = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let (host, port) = split_host_port(host_hdr, 80)?;
    Ok((host, port, target.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use verso_policy::SandboxPolicy;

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
            assert!(
                resp.starts_with("HTTP/1.1 403"),
                "SSRF must be blocked: {resp}"
            );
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
            assert!(
                resp.contains("NO_SECRET"),
                "secret leaked on wrong path: {resp}"
            );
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
            s.write_all(b"GET /__verso_tls__/vrs_wrong_token/api.openai.com/v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(
                resp.starts_with("HTTP/1.1 407"),
                "bad token must be rejected: {resp}"
            );
            assert!(!resp.contains("Proxy-Authenticate"), "{resp}");
        }

        // 2. Unlisted domain -> 403
        {
            let mut s = TcpStream::connect(broker.addr()).unwrap();
            let req = format!(
                "GET /__verso_tls__/{}/evil.example/steal HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                lease.token()
            );
            s.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(
                resp.starts_with("HTTP/1.1 403"),
                "unlisted host must be blocked: {resp}"
            );
        }

        // 3. Anti-SSRF to metadata IP -> 403 even if listed in allowed_domains!
        {
            let mut s = TcpStream::connect(broker.addr()).unwrap();
            let req = format!(
                "GET /__verso_tls__/{}/169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                lease.token()
            );
            s.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(
                resp.starts_with("HTTP/1.1 403"),
                "SSRF via TLS gateway must be blocked: {resp}"
            );
        }

        // 4. Absolute-form target via HTTP_PROXY still routes to TLS gateway
        let parsed = parse_tls_gateway_target(&format!(
            "http://127.0.0.1:{}/__verso_tls__/{}/api.openai.com/v1/chat",
            lease.proxy_port(),
            lease.token()
        ))
        .expect("absolute TLS gateway route parses")
        .expect("valid TLS gateway route");
        assert_eq!(parsed.host, "api.openai.com");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.path, "/v1/chat");
    }

    #[test]
    fn broker_rejects_truncated_headers_bad_ports_and_malformed_framing() {
        let broker = EgressBroker::start().unwrap();
        let pol = SandboxPolicy::strict()
            .allow_domain("api.openai.com")
            .allow_bus_channel("room");
        let lease = broker.register(pol.network);

        // 1. Truncated headers (EOF without \r\n\r\n) must return 400 and NOT publish!
        {
            let mut s = TcpStream::connect(broker.addr()).unwrap();
            let req = format!(
                "POST /__verso_bus__/{}/room HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Partial: cut",
                lease.token()
            );
            s.write_all(req.as_bytes()).unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(
                resp.starts_with("HTTP/1.1 400"),
                "truncated headers must be 400: {resp}"
            );
            assert!(
                broker.bus().recv("room", 0, 0).is_empty(),
                "truncated POST must NOT publish"
            );
        }

        // 2. Out-of-range port & port 0 on TLS gateway must return 400!
        for bad in [
            format!(
                "GET /__verso_tls__/{}/api.openai.com:99999/v1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                lease.token()
            ),
            format!(
                "GET /__verso_tls__/{}/api.openai.com:0/v1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                lease.token()
            ),
            format!(
                "GET /__verso_tls__/{}/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                lease.token()
            ),
            format!(
                "POST /__verso_bus__/{}/room HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: +2\r\n\r\nhi",
                lease.token()
            ),
            format!(
                "POST /__verso_bus__/{}/room HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n",
                lease.token()
            ),
        ] {
            let mut s = TcpStream::connect(broker.addr()).unwrap();
            s.write_all(bad.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(
                resp.starts_with("HTTP/1.1 400"),
                "expected 400 for {bad:?}, got: {resp}"
            );
        }

        // 3. Duplicate Host, mismatched Host port, multi-coding TE, and truncated chunk trailer -> 400
        fn b64_encode(input: &str) -> String {
            const T: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            for chunk in input.as_bytes().chunks(3) {
                let (b0, b1, b2) = (
                    chunk[0],
                    *chunk.get(1).unwrap_or(&0),
                    *chunk.get(2).unwrap_or(&0),
                );
                out.push(T[(b0 >> 2) as usize] as char);
                out.push(T[(((b0 & 3) << 4) | (b1 >> 4)) as usize] as char);
                out.push(if chunk.len() > 1 {
                    T[(((b1 & 0xf) << 2) | (b2 >> 6)) as usize] as char
                } else {
                    '='
                });
                out.push(if chunk.len() > 2 {
                    T[(b2 & 0x3f) as usize] as char
                } else {
                    '='
                });
            }
            out
        }
        let auth = b64_encode(&format!("verso:{}", lease.token()));
        for bad in [
            format!(
                "GET http://api.openai.com/v1 HTTP/1.1\r\nHost: api.openai.com\r\nHost: evil.com\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
            ),
            format!(
                "GET http://api.openai.com:80/v1 HTTP/1.1\r\nHost: api.openai.com:8080\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
            ),
            format!(
                "POST /__verso_bus__/{}/room HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
                lease.token()
            ),
            format!(
                "POST /__verso_bus__/{}/room HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Trailer: cut",
                lease.token()
            ),
        ] {
            let mut s = TcpStream::connect(broker.addr()).unwrap();
            s.write_all(bad.as_bytes()).unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(
                resp.starts_with("HTTP/1.1 400"),
                "expected 400 for {bad:?}, got: {resp}"
            );
        }

        // 4. TRACE never injects secrets, and IPv6 6to4 / Teredo / IPv4-compatible are blocked!
        let rule_pol = SandboxPolicy::strict().inject_secret(
            "API_KEY",
            "DUMMY",
            "REAL_SECRET",
            vec!["api.openai.com".into()],
        );
        assert_eq!(
            apply_secret_rules(
                &rule_pol.network,
                "Authorization",
                "Bearer DUMMY",
                "api.openai.com",
                "TRACE",
                "/v1",
                true
            ),
            "Bearer DUMMY"
        );
        assert!(is_forbidden_ip("2002:7f00:0001::1".parse().unwrap()));
        assert!(is_forbidden_ip("2001:0::1".parse().unwrap()));
        assert!(is_forbidden_ip("::127.0.0.1".parse().unwrap()));

        // 5. MessageBus enforces MAX_BUS_BODY_BYTES directly & evicts oldest channel past MAX_BUS_CHANNELS
        let bus = MessageBus::default();
        assert!(
            bus.publish("c", "a".into(), "x".repeat(MAX_BUS_BODY_BYTES + 1))
                .is_err()
        );
        for i in 0..(MAX_BUS_CHANNELS + 5) {
            assert!(
                bus.publish(&format!("ch-{i}"), "a".into(), "ok".into())
                    .is_ok()
            );
        }
    }

    #[test]
    fn adversarial_http_smuggling_ssrf_ipv6_secret_paths_and_bus_hardening() {
        let broker = EgressBroker::start().unwrap();
        let pol = SandboxPolicy::strict()
            .allow_domain("api.openai.com")
            .allow_bus_channel("room");
        // Omit sender_id to verify bus NEVER leaks the auth token prefix as `from`!
        let lease = broker.register(pol.network.clone());

        // 1. Bare CR, obs-fold, whitespace before ':', invalid HTTP version, NUL byte -> 400
        for bad in [
            "GET http://api.openai.com/v1 HTTP/1.1\rHost: api.openai.com\r\n\r\n",
            "GET http://api.openai.com/v1 HTTP/1.1\r\nHost: api.openai.com\r\n obs-fold: x\r\n\r\n",
            "GET http://api.openai.com/v1 HTTP/1.1\r\nHost : api.openai.com\r\n\r\n",
            "GET http://api.openai.com/v1 HTTP/2.0\r\nHost: api.openai.com\r\n\r\n",
            "GET http://api.openai.com/v1 HTTP/1.1\r\nX-Null: a\x00b\r\n\r\n",
            "GET http://api.openai.com/v1#frag HTTP/1.1\r\nHost: api.openai.com\r\n\r\n",
        ] {
            let mut s = TcpStream::connect(broker.addr()).unwrap();
            s.write_all(bad.as_bytes()).unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(
                resp.starts_with("HTTP/1.1 400"),
                "expected 400 for {bad:?}, got: {resp}"
            );
        }

        // 2. Pre-allocation OOM check: MessageBus rejects >64 KiB Content-Length with 413 immediately!
        {
            let mut s = TcpStream::connect(broker.addr()).unwrap();
            let req = format!(
                "POST /__verso_bus__/{}/room HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 104857600\r\n\r\n",
                lease.token()
            );
            s.write_all(req.as_bytes()).unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(
                resp.starts_with("HTTP/1.1 413"),
                "expected 413 for huge bus CL, got: {resp}"
            );
        }

        // 3. Chunked trailer flood (>64 trailer lines) rejected with 431
        {
            let mut s = TcpStream::connect(broker.addr()).unwrap();
            let mut req = format!(
                "POST /__verso_bus__/{}/room HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n",
                lease.token()
            );
            for i in 0..70 {
                req.push_str(&format!("X-T{i}: v\r\n"));
            }
            req.push_str("\r\n");
            s.write_all(req.as_bytes()).unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(
                resp.starts_with("HTTP/1.1 431"),
                "expected 431 for trailer flood, got: {resp}"
            );
        }

        // 4. MessageBus anonymous sender MUST NOT expose token prefix in `from`
        {
            let mut s = TcpStream::connect(broker.addr()).unwrap();
            let req = format!(
                "POST /__verso_bus__/{}/room HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\n\r\nhello",
                lease.token()
            );
            s.write_all(req.as_bytes()).unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp}");
            let token_prefix = &lease.token()[..8];
            assert!(
                !resp.contains(token_prefix),
                "bus response leaked auth token prefix '{token_prefix}': {resp}"
            );
            assert!(
                resp.contains("sb-anon-"),
                "expected sb-anon-* sender, got: {resp}"
            );
        }

        // 5. Secret path bypasses (matrix params, double-encoding, segment boundary)
        let scoped = SandboxPolicy::strict().inject_secret_scoped(
            "API_KEY",
            "DUMMY",
            "REAL_SECRET",
            vec!["api.openai.com".into()],
            vec![],
            vec!["/v1/chat".into()],
        );
        for bypass_path in [
            "/v1/chat-admin",
            "/v1/..;/admin",
            "/v1/%252e%252e/admin",
            "/v1/chat%00/evil",
            "/v1/chat#frag",
            "/v1//chat",
        ] {
            assert_eq!(
                apply_secret_rules(
                    &scoped.network,
                    "Authorization",
                    "Bearer DUMMY",
                    "api.openai.com",
                    "POST",
                    bypass_path,
                    true
                ),
                "Bearer DUMMY",
                "secret rule MUST NOT fire on bypass path {bypass_path:?}"
            );
        }
        assert_eq!(
            apply_secret_rules(
                &scoped.network,
                "Authorization",
                "Bearer DUMMY",
                "api.openai.com",
                "POST",
                "/v1/chat/completions",
                true
            ),
            "Bearer REAL_SECRET"
        );

        // 6. IPv6 SIIT, NAT64, site-local, discard, documentation, benchmarking, ORCHID blocked
        for ip_str in [
            "::ffff:0:127.0.0.1",
            "64:ff9b::7f00:1",
            "64:ff9b:1::1",
            "fec0::1",
            "100::1",
            "2001:db8::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
        ] {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(is_forbidden_ip(ip), "anti-SSRF MUST block IPv6 {ip_str}");
        }
    }
}
