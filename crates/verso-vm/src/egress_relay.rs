//! Bounded per-VM egress relay bridging guest `vsock` port 5001 Unix socket
//! connections into the host `EgressBroker` (TCP or Unix socket).
//!
//! Security & DoS defenses:
//! - Only started when the sandbox holds an active `EgressLease` (air-gapped VMs
//!   have ZERO port-5001 listener and ZERO NICs!).
//! - Hard per-VM cap (`MAX_VM_EGRESS_CONNS = 32`) so one hostile microVM cannot
//!   exhaust the shared 512-slot `EgressBroker`.
//! - 35 s read/write idle timeout on relay sockets + clean shutdown on Drop.

#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::net::{Shutdown, SocketAddr, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(unix)]
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::thread::{self, JoinHandle};
#[cfg(unix)]
use std::time::Duration;

/// Maximum simultaneous egress relay streams permitted per microVM execution.
pub const MAX_VM_EGRESS_CONNS: usize = 32;

/// Target host `EgressBroker` endpoint for a microVM's egress relay.
#[derive(Debug, Clone)]
pub enum EgressTarget {
    Tcp(std::net::SocketAddr),
    #[cfg(unix)]
    Unix(std::path::PathBuf),
}

#[cfg(unix)]
enum TrackedSocket {
    Unix(UnixStream),
    Tcp(TcpStream),
}

#[cfg(unix)]
impl TrackedSocket {
    fn shutdown_both(&self) {
        match self {
            Self::Unix(s) => {
                let _ = s.shutdown(Shutdown::Both);
            }
            Self::Tcp(s) => {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
    }
}

#[cfg(unix)]
type ActiveSocketList = Arc<Mutex<Vec<(usize, TrackedSocket)>>>;

#[cfg(unix)]
struct SocketSlotGuard {
    list: ActiveSocketList,
    id: usize,
}

#[cfg(unix)]
impl Drop for SocketSlotGuard {
    fn drop(&mut self) {
        let mut g = self.list.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|(id, _)| *id != self.id);
    }
}

#[cfg(unix)]
fn register_socket(
    list: &ActiveSocketList,
    seq: &AtomicUsize,
    sock: TrackedSocket,
) -> SocketSlotGuard {
    let id = seq.fetch_add(1, Ordering::Relaxed);
    {
        let mut g = list.lock().unwrap_or_else(|e| e.into_inner());
        g.push((id, sock));
    }
    SocketSlotGuard {
        list: Arc::clone(list),
        id,
    }
}

/// Active per-VM Unix listener forwarding port-5001 guest connections to `EgressTarget`.
#[cfg(unix)]
pub struct VmEgressRelay {
    sock_path: PathBuf,
    stop: Arc<AtomicBool>,
    active_sockets: ActiveSocketList,
    handle: Option<JoinHandle<()>>,
}

#[cfg(unix)]
impl VmEgressRelay {
    pub fn start(sock_path: PathBuf, target: EgressTarget) -> io::Result<Self> {
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path)?;
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let active = Arc::new(AtomicUsize::new(0));
        let active_sockets: ActiveSocketList = Arc::new(Mutex::new(Vec::new()));
        let active_sockets_bg = Arc::clone(&active_sockets);
        let sock_seq = Arc::new(AtomicUsize::new(1));

        let handle = thread::Builder::new()
            .name("verso-vm-egress".into())
            .spawn(move || {
                while !stop_bg.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((client, _)) => {
                            if active.fetch_add(1, Ordering::AcqRel) >= MAX_VM_EGRESS_CONNS {
                                active.fetch_sub(1, Ordering::AcqRel);
                                drop(client);
                                continue;
                            }
                            let _ = client.set_nonblocking(false);
                            let _ = client.set_read_timeout(Some(Duration::from_secs(35)));
                            let _ = client.set_write_timeout(Some(Duration::from_secs(35)));
                            let tgt = target.clone();
                            let act = Arc::clone(&active);
                            let sockets = Arc::clone(&active_sockets_bg);
                            let seq = Arc::clone(&sock_seq);
                            if thread::Builder::new()
                                .spawn(move || {
                                    struct ConnGuard(Arc<AtomicUsize>);
                                    impl Drop for ConnGuard {
                                        fn drop(&mut self) {
                                            self.0.fetch_sub(1, Ordering::AcqRel);
                                        }
                                    }
                                    let _g = ConnGuard(act);
                                    let _ = proxy_one(client, &tgt, &sockets, &seq);
                                })
                                .is_err()
                            {
                                active.fetch_sub(1, Ordering::AcqRel);
                            }
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            })?;

        Ok(Self {
            sock_path,
            stop,
            active_sockets,
            handle: Some(handle),
        })
    }

    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }
}

#[cfg(unix)]
impl Drop for VmEgressRelay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        {
            let g = self
                .active_sockets
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (_, sock) in g.iter() {
                sock.shutdown_both();
            }
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let _ = std::fs::remove_file(&self.sock_path);
    }
}

#[cfg(unix)]
fn proxy_one(
    mut client: UnixStream,
    target: &EgressTarget,
    active_sockets: &ActiveSocketList,
    sock_seq: &AtomicUsize,
) -> io::Result<()> {
    let _c_guard = register_socket(
        active_sockets,
        sock_seq,
        TrackedSocket::Unix(client.try_clone()?),
    );
    match target {
        EgressTarget::Tcp(addr) => proxy_unix_to_tcp(client, *addr, active_sockets, sock_seq),
        EgressTarget::Unix(path) => {
            let mut upstream = UnixStream::connect(path)?;
            let _ = upstream.set_read_timeout(Some(Duration::from_secs(35)));
            let _ = upstream.set_write_timeout(Some(Duration::from_secs(35)));
            let _u_guard = register_socket(
                active_sockets,
                sock_seq,
                TrackedSocket::Unix(upstream.try_clone()?),
            );
            let mut c_read = client.try_clone()?;
            let mut u_write = upstream.try_clone()?;
            let t = thread::Builder::new().spawn(move || {
                let _ = io::copy(&mut c_read, &mut u_write);
                let _ = u_write.shutdown(Shutdown::Write);
            })?;
            let _ = io::copy(&mut upstream, &mut client);
            let _ = client.shutdown(Shutdown::Write);
            let _ = t.join();
            Ok(())
        }
    }
}

#[cfg(unix)]
fn proxy_unix_to_tcp(
    mut client: UnixStream,
    addr: SocketAddr,
    active_sockets: &ActiveSocketList,
    sock_seq: &AtomicUsize,
) -> io::Result<()> {
    let mut upstream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
    let _ = upstream.set_nodelay(true);
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(35)));
    let _ = upstream.set_write_timeout(Some(Duration::from_secs(35)));
    let _u_guard = register_socket(
        active_sockets,
        sock_seq,
        TrackedSocket::Tcp(upstream.try_clone()?),
    );
    let mut c_read = client.try_clone()?;
    let mut u_write = upstream.try_clone()?;
    let t = thread::Builder::new().spawn(move || {
        let _ = io::copy(&mut c_read, &mut u_write);
        let _ = u_write.shutdown(Shutdown::Write);
    })?;
    let _ = io::copy(&mut upstream, &mut client);
    let _ = client.shutdown(Shutdown::Write);
    let _ = t.join();
    Ok(())
}
