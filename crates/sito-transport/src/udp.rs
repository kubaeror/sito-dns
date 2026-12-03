//! High-performance multi-socket UDP listener with SO_REUSEPORT, PKTINFO, and EDNS0/TC support.

#[cfg(not(unix))]
compile_error!("sito-transport UDP listener requires a Unix-based operating system (Linux/macOS)");

use socket2::{Domain, Protocol, Socket, Type};
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::sync::watch::Receiver;
use tracing::{debug, error, info, trace, warn};

use sito_core::client::ClientContext;
use sito_proto::{client_edns_payload_size, decode_message, encode_message, set_edns_payload_size};

use crate::handler::QueryHandler;
use crate::limiter::RateLimiter;
use crate::pktinfo::{enable_pktinfo, recv_with_pktinfo, send_with_pktinfo};

/// Size of the per-worker receive buffer for inbound UDP datagrams.
const UDP_RECV_BUFFER_SIZE: usize = 4096;

/// Backoff applied after a transient receive error before retrying.
const RECV_ERROR_BACKOFF: Duration = Duration::from_millis(10);

/// Whether a failed `recvmsg` is transient (EINTR, ENOBUFS, ICMP-induced
/// connection errors) and the worker should retry rather than exit.
fn is_transient_recv_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::OutOfMemory
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
    ) || err.raw_os_error() == Some(libc::ENOBUFS)
}

/// Options for configuring a UDP listener instance.
#[derive(Debug, Clone)]
pub struct UdpConfig {
    pub bind_addr: SocketAddr,
    pub worker_count: usize,
    pub edns_udp_size: u16,
    pub rate_limit_per_ip: u32,
    /// Optional shared limiter; lets the server hot-reload the rate
    /// limit while keeping listener state. Built from `rate_limit_per_ip`
    /// when absent.
    pub rate_limiter: Option<Arc<RateLimiter>>,
}

impl Default for UdpConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:53".parse().expect("valid socket addr"),
            worker_count: 1,
            edns_udp_size: 1232,
            rate_limit_per_ip: 20,
            rate_limiter: None,
        }
    }
}

/// Create a single non-blocking UDP socket configured with SO_REUSEPORT and SO_REUSEADDR.
pub fn create_reuseport_udp_socket(addr: &SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    let domain = Domain::for_address(*addr);
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;

    socket.set_reuse_address(true)?;
    unsafe {
        let opt: libc::c_int = 1;
        let rc = libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEPORT,
            (&raw const opt).cast::<libc::c_void>(),
            std::mem::size_of_val(&opt) as libc::socklen_t,
        );
        if rc != 0 {
            // Without SO_REUSEPORT the multi-worker fan-out cannot bind the
            // same address repeatedly; surface the real cause instead of a
            // confusing EADDRINUSE on worker 2.
            return Err(std::io::Error::last_os_error());
        }
    }

    if addr.is_ipv6() {
        let _ = socket.set_only_v6(false);
    }

    socket.bind(&socket2::SockAddr::from(*addr))?;
    socket.set_nonblocking(true)?;

    enable_pktinfo(socket.as_raw_fd(), addr);

    Ok(socket.into())
}

/// Test-only failpoint used to prove a partially prepared UDP generation never
/// spawns detached tasks. Thread-local so concurrently running UDP tests do not
/// trip each other's injected failure.
#[cfg(test)]
mod failpoint {
    use std::cell::Cell;

    thread_local! {
        static FAIL_WORKER: Cell<Option<usize>> = const { Cell::new(None) };
    }

    pub(super) fn set_fail_worker(worker: Option<usize>) {
        FAIL_WORKER.with(|slot| slot.set(worker));
    }

    pub(super) fn maybe_fail(worker_id: usize) -> std::io::Result<()> {
        if FAIL_WORKER.with(Cell::get) == Some(worker_id) {
            return Err(std::io::Error::other(format!(
                "injected UDP worker {worker_id} bind failure"
            )));
        }
        Ok(())
    }
}

/// One fully bound UDP worker, created before any task is spawned.
#[derive(Debug)]
struct PreparedUdpWorker {
    worker_id: usize,
    local_addr: SocketAddr,
    async_fd: Arc<AsyncFd<std::net::UdpSocket>>,
    semaphore: Arc<tokio::sync::Semaphore>,
}

/// Start UDP worker listeners across `worker_count` tasks.
pub fn start_udp_listener<H: QueryHandler>(
    config: &UdpConfig,
    handler: &Arc<H>,
    shutdown_rx: &Receiver<bool>,
) -> std::io::Result<Vec<tokio::task::JoinHandle<()>>> {
    let rate_limiter = config.rate_limiter.clone().unwrap_or_else(|| {
        Arc::new(RateLimiter::new(
            config.rate_limit_per_ip,
            RateLimiter::burst_for_rate(config.rate_limit_per_ip),
        ))
    });

    // Bind and register every worker before spawning anything. A later worker
    // failure must not leave an earlier worker's socket owned by a detached
    // task: dropping the temporary collection closes every prepared socket.
    let mut prepared = Vec::with_capacity(config.worker_count);
    for worker_id in 0..config.worker_count {
        let std_socket = create_reuseport_udp_socket(&config.bind_addr)?;
        #[cfg(test)]
        failpoint::maybe_fail(worker_id)?;
        let local_addr = std_socket.local_addr()?;
        // SAFETY: `std_socket` is moved into the `AsyncFd` and is never
        // closed, replaced or duplicated through another handle while it is
        // owned; `register` is the I/O-safety-preserving constructor
        // (`AsyncFd::new` is deprecated as unsound).
        let async_fd = Arc::new(unsafe { AsyncFd::register(std_socket) }?);
        prepared.push(PreparedUdpWorker {
            worker_id,
            local_addr,
            async_fd,
            semaphore: Arc::new(tokio::sync::Semaphore::new(1024)),
        });
    }

    let mut tasks = Vec::with_capacity(prepared.len() + 1);
    tasks.push(rate_limiter.spawn_pruner(shutdown_rx.clone()));

    for worker in prepared {
        let PreparedUdpWorker {
            worker_id,
            local_addr,
            async_fd,
            semaphore,
        } = worker;

        let handler = Arc::clone(handler);
        let rate_limiter = Arc::clone(&rate_limiter);
        let mut shutdown_rx = shutdown_rx.clone();
        let edns_udp_size = config.edns_udp_size;

        info!(
            "Spawned UDP worker #{} listening on {}",
            worker_id, local_addr
        );

        let handle = tokio::spawn(async move {
            let mut buf = vec![0u8; UDP_RECV_BUFFER_SIZE];
            let fd = async_fd.get_ref().as_raw_fd();

            loop {
                tokio::select! {
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            debug!("UDP worker #{} stopping due to cancellation", worker_id);
                            break;
                        }
                    }
                    guard = async_fd.readable() => {
                        let mut guard = match guard {
                            Ok(g) => g,
                            Err(e) => {
                                error!("UDP worker #{} readable error: {}", worker_id, e);
                                break;
                            }
                        };

                        loop {
                            match recv_with_pktinfo(fd, &mut buf) {
                                Ok((len, peer_addr, dst_ip)) => {
                                    trace!("UDP received {} bytes from {} (dst: {:?})", len, peer_addr, dst_ip);

                                    let client_ip = peer_addr.ip();
                                    if !rate_limiter.check(client_ip) {
                                        debug!("Rate limit exceeded for client {}", client_ip);
                                        continue;
                                    }

                                    let query = match decode_message(&buf[..len]) {
                                        Ok(q) => q,
                                        Err(e) => {
                                            debug!("Failed to decode UDP DNS query from {}: {}", peer_addr, e);
                                            continue;
                                        }
                                    };

                                    let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                                        warn!(
                                            "UDP worker #{} concurrency limit reached; dropping query from {}",
                                            worker_id, peer_addr
                                        );
                                        continue;
                                    };

                                    let handler = Arc::clone(&handler);
                                    let async_fd = Arc::clone(&async_fd);

                                    // Process query concurrently to avoid head-of-line blocking
                                    tokio::spawn(async move {
                                        let _permit = permit;
                                        let fd = async_fd.get_ref().as_raw_fd();
                                        // Never amplify beyond the configured server maximum:
                                        // the effective bound is min(client-advertised, configured).
                                        let client_max_payload = client_edns_payload_size(&query);
                                        let max_payload = client_max_payload.min(edns_udp_size);
                                        let resp = handler.handle(query, ClientContext::new(client_ip)).await;

                                        if let Some(mut response) = resp {
                                            // Advertise server EDNS size if EDNS was present
                                            if response.edns.is_some() {
                                                set_edns_payload_size(&mut response, edns_udp_size);
                                            }

                                            let mut encoded = match encode_message(&response) {
                                                Ok(bytes) => bytes,
                                                Err(e) => {
                                                    warn!("Failed to encode response for {}: {}", peer_addr, e);
                                                    return;
                                                }
                                            };

                                            // If answer exceeds the negotiated payload, truncate (TC=1)
                                            if encoded.len() > max_payload as usize {
                                                debug!(
                                                    "Response size {} exceeds negotiated max payload {} (client {}, server {}), setting TC=1",
                                                    encoded.len(),
                                                    max_payload,
                                                    client_max_payload,
                                                    edns_udp_size
                                                );
                                                let mut truncated = response.truncate();
                                                if truncated.edns.is_some() {
                                                    set_edns_payload_size(&mut truncated, edns_udp_size);
                                                }
                                                if let Ok(truncated_bytes) = encode_message(&truncated) {
                                                    encoded = truncated_bytes;
                                                }
                                            }

                                            if let Err(e) = send_with_pktinfo(fd, &encoded, &peer_addr, dst_ip) {
                                                warn!("Failed to send UDP response to {}: {}", peer_addr, e);
                                            }
                                        }
                                    });
                                }
                                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                    guard.clear_ready();
                                    break;
                                }
                                // Oversized datagrams are dropped: the kernel consumed
                                // them already, so the worker can keep serving.
                                Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                                    debug!("UDP worker #{} dropping malformed/oversized datagram: {}", worker_id, e);
                                }
                                // Transient socket errors (EINTR, ENOBUFS, ICMP) must not
                                // kill the worker; retry with a small backoff.
                                Err(e) if is_transient_recv_error(&e) => {
                                    warn!(
                                        "UDP worker #{} transient recv error: {}; retrying after {:?}",
                                        worker_id, e, RECV_ERROR_BACKOFF
                                    );
                                    tokio::time::sleep(RECV_ERROR_BACKOFF).await;
                                }
                                Err(e) => {
                                    warn!("UDP worker #{} fatal recv error: {}; stopping", worker_id, e);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        });

        tasks.push(handle);
    }

    Ok(tasks)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// S1 residual: a UDP generation that fails on a later worker must leave
    /// no detached task holding the configured port. The old loop spawned the
    /// pruner and worker 0 before trying worker 1, so the socket stayed bound
    /// and the listener revert could hit EADDRINUSE.
    #[tokio::test]
    async fn test_partial_udp_worker_start_spawns_no_tasks() {
        use sito_proto::Message;

        let mut lease = sito_test_support::reserve_udp_port().expect("reserve a UDP port");
        let addr = lease.addr();
        lease.release_socket();

        let config = UdpConfig {
            bind_addr: addr,
            worker_count: 2,
            edns_udp_size: 1232,
            rate_limit_per_ip: 100,
            rate_limiter: None,
        };
        let handler = Arc::new(|query: Message, _client: ClientContext| async move {
            let mut resp = Message::response(query.metadata.id, query.metadata.op_code);
            resp.queries = query.queries.clone();
            Some(resp)
        });
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        failpoint::set_fail_worker(Some(1));
        let result = start_udp_listener(&config, &handler, &shutdown_rx);
        failpoint::set_fail_worker(None);

        let err = result.expect_err("worker 1 must fail after worker 0 succeeded");
        assert!(
            err.to_string().contains("injected UDP worker 1"),
            "unexpected error: {err}"
        );

        // A plain bind without SO_REUSEPORT only succeeds when no worker from
        // the failed generation still owns the address.
        let probe = std::net::UdpSocket::bind(addr)
            .expect("the configured UDP port must be free after the failed start");
        drop(probe);

        // A complete retry must bind both workers and shut them down cleanly.
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handles = start_udp_listener(&config, &handler, &shutdown_rx)
            .expect("a complete retry must bind every UDP worker");
        assert_eq!(handles.len(), 3, "two workers plus the rate-limiter pruner");
        shutdown_tx.send(true).expect("send shutdown");
        for handle in handles {
            tokio::time::timeout(Duration::from_secs(2), handle)
                .await
                .expect("UDP task must stop after shutdown")
                .expect("UDP task panicked");
        }
    }

    #[test]
    fn test_transient_recv_errors_are_retried() {
        assert!(is_transient_recv_error(&std::io::Error::from(
            std::io::ErrorKind::Interrupted
        )));
        assert!(is_transient_recv_error(&std::io::Error::from(
            std::io::ErrorKind::OutOfMemory
        )));
        assert!(is_transient_recv_error(&std::io::Error::from_raw_os_error(
            libc::ENOBUFS
        )));
        assert!(!is_transient_recv_error(&std::io::Error::from(
            std::io::ErrorKind::InvalidInput
        )));
        assert!(!is_transient_recv_error(&std::io::Error::from(
            std::io::ErrorKind::NotFound
        )));
    }
}
