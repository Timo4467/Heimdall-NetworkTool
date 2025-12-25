// Network scanning result structures and target management
// This module defines how scan results are organized and stored

use crate::error::ScanResult;
use crate::port::Port;
use crate::scanner::PortStatus;
use crate::service::ServiceInfo;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

// Represents a target host that will be scanned
// Can include both IP address and optional hostname
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanTarget {
    pub ip: IpAddr,
    pub hostname: Option<String>,
}

// Contains the result of scanning a single port
// Includes port number, status, and optionally detected service
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortScanResult {
    pub port: Port,
    pub status:  PortStatus,
    pub service: Option<ServiceInfo>,
}

// Aggregates all scan results for a single host
// This is the primary data structure for storing scan outcomes
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostScanResult {
    pub target: ScanTarget,
    pub ports: Vec<PortScanResult>,
    pub os_fingerprint: Option<crate::fingerprint::OsFingerprint>,
    pub scan_duration_ms: u64,
}

impl HostScanResult {
    // Creates a new scan result for the given IP address
    pub fn new(ip: IpAddr) -> Self {
        Self {
            target: ScanTarget {
                ip,
                hostname: None,
            },
            ports:  Vec::new(),
            os_fingerprint: None,
            scan_duration_ms: 0,
        }
    }

    // Adds a port scan result to this host's results
    pub fn add_port(&mut self, result: PortScanResult) {
        self.ports.push(result);
    }

    // Sets the hostname for reverse DNS lookup results
    pub fn set_hostname(&mut self, hostname:  String) {
        self.target.hostname = Some(hostname);
    }

    // Returns an iterator over only the open ports found
    // This is useful for filtering out closed/filtered ports in reports
    pub fn open_ports(&self) -> impl Iterator<Item = &PortScanResult> {
        self.ports
            .iter()
            .filter(|p| p.status == PortStatus::Open)
    }
}