//! Which local process opened a TCP connection, for attributing proxy clients on this machine.

use std::net::SocketAddr;

#[cfg(windows)]
mod windows;

/// A process found to own a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionProcess {
    /// Operating system process id.
    pub pid: u32,
    /// Full path of the process image, when the process could be opened.
    pub path: Option<String>,
}

/// The process owning the TCP connection whose local end is `client` and whose remote end is
/// `server`, i.e. a client on this machine connected to the proxy listening at `server`.
///
/// One query of the OS connection table per call (no caching, so a reused PID is never
/// misreported); `None` where the platform offers no such table (currently all but Windows),
/// or when the connection is already gone.
pub fn tcp_client_process(client: SocketAddr, server: SocketAddr) -> Option<ConnectionProcess> {
    #[cfg(windows)]
    {
        windows::tcp_client_process(client, server)
    }
    #[cfg(not(windows))]
    {
        let _ = (client, server);
        None
    }
}
