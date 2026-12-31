use std::net::{TcpListener, UdpSocket};
use std::sync::atomic::{AtomicU16, Ordering};

/// A free port for the engine to listen on: below those the system gives a socket bound to port 0 or a connection, so no
/// other test takes it before the engine does.
pub fn port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    // Each test program starts elsewhere, as several may run at once.
    let from = std::process::id() * 64;
    loop {
        let p = 10_000 + ((from + u32::from(NEXT.fetch_add(1, Ordering::Relaxed))) % 20_000) as u16;
        if TcpListener::bind(("127.0.0.1", p)).is_ok() && UdpSocket::bind(("127.0.0.1", p)).is_ok() {
            return p;
        }
    }
}
