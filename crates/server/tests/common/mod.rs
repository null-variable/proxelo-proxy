//! Helpers shared by the integration tests.

use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicU16, Ordering};

/// A loopback address free for both TCP and UDP right now, for a listener
/// the test starts later. Taken below the ephemeral range: a port the kernel
/// hands out there can go to another test's outgoing connection before the
/// listener binds it. Each test binary starts at its own offset, and a port
/// in use is skipped.
pub fn free_addr() -> SocketAddr {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    // Servers keep their ports until the process ends, so a suite needs one
    // for each it starts.
    const PORTS: u16 = 200;
    let base = 20000 + (std::process::id() % 50) as u16 * PORTS;
    for _ in 0..PORTS {
        let port = base + NEXT.fetch_add(1, Ordering::Relaxed) % PORTS;
        if TcpListener::bind(("127.0.0.1", port)).is_ok()
            && let Ok(u) = UdpSocket::bind(("127.0.0.1", port))
        {
            return u.local_addr().unwrap();
        }
    }
    panic!("no free port in {base}..{}", base + PORTS);
}
