//! A bridge endpoint: the real local socket that a virtual TCP connection is
//! piped to (the unchanged httplib private API server). Either a loopback TCP
//! socket or a Unix-domain socket. Non-blocking, driven by the stack's mio
//! event loop.

use std::io::{self, Read, Write};
use std::net::SocketAddr;
#[cfg(unix)]
use std::path::Path;

use mio::event::Source;
use mio::{Interest, Registry, Token};

pub enum BridgeTarget {
    Tcp(SocketAddr),
    Unix(String),
}

impl BridgeTarget {
    /// Parse a target spec: "tcp:127.0.0.1:9101" or "unix:/path" (a leading '@'
    /// in the path selects the Linux abstract namespace).
    pub fn parse(spec: &str) -> Option<BridgeTarget> {
        if let Some(rest) = spec.strip_prefix("tcp:") {
            rest.parse().ok().map(BridgeTarget::Tcp)
        } else if let Some(rest) = spec.strip_prefix("unix:") {
            Some(BridgeTarget::Unix(rest.to_string()))
        } else {
            None
        }
    }

    pub fn connect(&self) -> io::Result<Bridge> {
        match self {
            BridgeTarget::Tcp(addr) => Ok(Bridge::Tcp(mio::net::TcpStream::connect(*addr)?)),
            #[cfg(unix)]
            BridgeTarget::Unix(path) => {
                Ok(Bridge::Unix(mio::net::UnixStream::connect(Path::new(path))?))
            }
            #[cfg(not(unix))]
            BridgeTarget::Unix(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unix-socket bridge unsupported on this platform",
            )),
        }
    }
}

pub enum Bridge {
    Tcp(mio::net::TcpStream),
    #[cfg(unix)]
    Unix(mio::net::UnixStream),
}

impl Bridge {
    pub fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Bridge::Tcp(s) => s.read(buf),
            #[cfg(unix)]
            Bridge::Unix(s) => s.read(buf),
        }
    }

    pub fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Bridge::Tcp(s) => s.write(buf),
            #[cfg(unix)]
            Bridge::Unix(s) => s.write(buf),
        }
    }

    /// The local port of a TCP bridge socket, which the target sees as the
    /// connection's remote port. 0 for a Unix socket or an unbound stream.
    pub fn local_port(&self) -> u16 {
        match self {
            Bridge::Tcp(s) => s.local_addr().map(|a| a.port()).unwrap_or(0),
            #[cfg(unix)]
            Bridge::Unix(_) => 0,
        }
    }

    /// Shut down the write half (propagates a virtual-side FIN to the bridge).
    pub fn shutdown_write(&mut self) {
        match self {
            Bridge::Tcp(s) => {
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
            #[cfg(unix)]
            Bridge::Unix(s) => {
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
        }
    }

    /// Register with the stack's poll. WRITABLE interest belongs only to a
    /// bridge that has bytes it could not write, or whose connect has not
    /// finished: a socket that is writable at every poll makes a Windows
    /// mio poll return at once, forever (mio re-arms the poll after each
    /// WouldBlock, and a writable socket is ready the moment it is armed).
    pub fn register(&mut self, registry: &Registry, token: Token, write: bool) -> io::Result<()> {
        let interest = interest_for(write);
        match self {
            Bridge::Tcp(s) => s.register(registry, token, interest),
            #[cfg(unix)]
            Bridge::Unix(s) => s.register(registry, token, interest),
        }
    }

    /// Change the interest of an already registered bridge.
    pub fn set_write_interest(
        &mut self,
        registry: &Registry,
        token: Token,
        write: bool,
    ) -> io::Result<()> {
        let interest = interest_for(write);
        match self {
            Bridge::Tcp(s) => s.reregister(registry, token, interest),
            #[cfg(unix)]
            Bridge::Unix(s) => s.reregister(registry, token, interest),
        }
    }

    /// False while a non-blocking connect is still in flight.
    pub fn connected(&self) -> bool {
        match self {
            Bridge::Tcp(s) => s.peer_addr().is_ok(),
            #[cfg(unix)]
            Bridge::Unix(_) => true,
        }
    }

    pub fn deregister(&mut self, registry: &Registry) {
        match self {
            Bridge::Tcp(s) => {
                let _ = s.deregister(registry);
            }
            #[cfg(unix)]
            Bridge::Unix(s) => {
                let _ = s.deregister(registry);
            }
        }
    }
}

fn interest_for(write: bool) -> Interest {
    if write {
        Interest::READABLE | Interest::WRITABLE
    } else {
        Interest::READABLE
    }
}

/// Whether a bridge needs WRITABLE interest: bytes are waiting for it, or its
/// connect has not finished.
pub fn wants_write(pending_to_bridge: usize, connected: bool) -> bool {
    pending_to_bridge > 0 || !connected
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_idle_connected_bridge_does_not_ask_for_writable() {
        assert!(!wants_write(0, true));
    }

    #[test]
    fn a_bridge_with_pending_bytes_or_an_unfinished_connect_asks_for_writable() {
        assert!(wants_write(1, true));
        assert!(wants_write(0, false));
    }
}
