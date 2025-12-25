// Service detection and identification
// Attempts to identify what service is running on an open port

use crate::error::{ScanError, ScanResult};
use crate::port::Port;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;

// Information about a detected network service
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    pub version: Option<String>,
    pub product: Option<String>,
}

// Service detection engine
// Currently a placeholder for future banner grabbing and signature matching
pub struct ServiceDetector;

impl ServiceDetector {
    pub fn new() -> Self {
        Self
    }

    // Attempts to detect the service running on a given port
    // This is a placeholder that will be expanded with actual detection logic
    pub async fn detect(&self, _target: IpAddr, _port: Port) -> Option<ServiceInfo> {
        // Future implementation will grab banners and match against known signatures
        None
    }
}

// Port status enum - this is duplicated from scanner.rs
// Consider removing this duplication in future refactoring
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortStatus {
    Open,
    Closed,
    Filtered,
}

pub struct TcpScanner {
    timeout_duration: Duration,
}

impl TcpScanner {
    pub fn new(timeout_duration: Duration) -> Self {
        Self { timeout_duration }
    }

    pub async fn scan(&self, target: IpAddr, port: Port) -> ScanResult<PortStatus> {
        let socket = SocketAddr::new(target, port.value());

        match timeout(self.timeout_duration, TcpStream::connect(socket)).await {
            Ok(Ok(_)) => Ok(PortStatus::Open),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                Ok(PortStatus::Closed)
            }
            Ok(Err(_)) => Ok(PortStatus::Filtered),
            Err(_) => Ok(PortStatus::Filtered),
        }
    }
}

pub struct UdpScanner {
    timeout_duration: Duration,
}

impl UdpScanner {
    pub fn new(timeout_duration: Duration) -> Self {
        Self { timeout_duration }
    }

    pub async fn scan(&self, target: IpAddr, port: Port) -> ScanResult<PortStatus> {
        use tokio::net::UdpSocket;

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

        let probe = b"\x00";
        socket.send(probe).await?;

        let mut buf = [0u8; 1024];
        match timeout(self.timeout_duration, socket.recv(&mut buf)).await {
            Ok(Ok(_)) => Ok(PortStatus::Open),
            Ok(Err(_)) => Ok(PortStatus::Filtered),
            Err(_) => Ok(PortStatus::Open),
        }
    }
}