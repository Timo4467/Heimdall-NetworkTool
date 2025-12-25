// Port scanning functionality for TCP and UDP protocols
// This module implements the core scanning logic used throughout the tool

use crate::error::{ScanError, ScanResult};
use crate::port::Port;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;

// Represents the possible states of a scanned port
// Open: Port is accepting connections
// Closed: Port is actively refusing connections
// Filtered: Port is behind a firewall or not responding
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PortStatus {
    Open,
    Closed,
    Filtered,
}

// TCP-based port scanner using connect() system call
// This is the most reliable but also most detectable scanning method
pub struct TcpScanner {
    timeout_duration: Duration,
}

impl TcpScanner {
    // Creates a new TCP scanner with specified timeout
    pub fn new(timeout_duration: Duration) -> Self {
        Self { timeout_duration }
    }

    // Attempts to connect to a specific port on the target IP
    // Returns the port status based on connection result
    pub async fn scan(&self, target: IpAddr, port: Port) -> ScanResult<PortStatus> {
        let socket = SocketAddr::new(target, port.value());

        // Try to establish a TCP connection with timeout
        match timeout(self.timeout_duration, TcpStream::connect(socket)).await {
            // Connection successful means port is open
            Ok(Ok(_)) => Ok(PortStatus::Open),
            // Connection refused means port is closed but reachable
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                Ok(PortStatus::Closed)
            }
            // Other errors indicate filtering or network issues
            Ok(Err(_)) => Ok(PortStatus::Filtered),
            // Timeout means the port might be filtered
            Err(_) => Ok(PortStatus::Filtered),
        }
    }
}

// UDP-based port scanner
// UDP scanning is less reliable than TCP as UDP is connectionless
// We rely on ICMP port unreachable messages or application responses
pub struct UdpScanner {
    timeout_duration:  Duration,
}

impl UdpScanner {
    // Creates a new UDP scanner with specified timeout
    pub fn new(timeout_duration: Duration) -> Self {
        Self { timeout_duration }
    }

    // Attempts to probe a UDP port by sending a packet
    // Port state is inferred from response or lack thereof
    pub async fn scan(&self, target: IpAddr, port: Port) -> ScanResult<PortStatus> {
        use tokio::net::UdpSocket;

        // Bind to appropriate address based on target IP version
        let local_addr:  SocketAddr = if target.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        }
        .parse()
        .unwrap();

        let socket = UdpSocket::bind(local_addr).await?;
        let remote = SocketAddr::new(target, port.value());

        socket.connect(remote).await?;

        // Send a null byte as probe packet
        let probe = b"\x00";
        socket.send(probe).await?;

        // Wait for response to determine if port is open
        // UDP scanning is inherently unreliable due to protocol nature
        let mut buf = [0u8; 1024];
        match timeout(self.timeout_duration, socket.recv(&mut buf)).await {
            // Got a response, port is likely open
            Ok(Ok(_)) => Ok(PortStatus::Open),
            // Error receiving suggests filtering
            Ok(Err(_)) => Ok(PortStatus::Filtered),
            // Timeout could mean open or filtered, we assume open
            Err(_) => Ok(PortStatus::Open),
        }
    }
}