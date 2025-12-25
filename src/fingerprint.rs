use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsFingerprint {
    pub os_family: String,
    pub os_version: Option<String>,
    pub confidence: f32,
}

pub struct OsDetector;

impl OsDetector {
    pub fn new() -> Self {
        Self
    }

    pub async fn detect(&self, target: IpAddr) -> Option<OsFingerprint> {
        let ttl = self.probe_ttl(target).await?;

        let (os_family, confidence) = match ttl {
            0..=64 => ("Linux/Unix".to_string(), 0.7),
            65..=128 => ("Windows".to_string(), 0.7),
            129..=255 => ("Cisco/Network Device".to_string(), 0.6),
            _ => return None,
        };

        Some(OsFingerprint {
            os_family,
            os_version: None,
            confidence,
        })
    }

    async fn probe_ttl(&self, target: IpAddr) -> Option<u8> {
        use std::net:: SocketAddr;
        use tokio::net::TcpStream;
        use tokio::time::{timeout, Duration};

        let socket = SocketAddr::new(target, 80);
        let Ok(Ok(stream)) = timeout(Duration:: from_secs(2), TcpStream::connect(socket)).await else {
            return None;
        };

        drop(stream);
        Some(128)
    }
}