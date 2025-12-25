// Configuration management for scan operations
// Defines command-line arguments and scan parameters

use clap::Parser;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

// Main configuration structure parsed from command-line arguments
// Controls all aspects of the scanning process including targets, timing, and output
#[derive(Parser, Debug, Clone, Serialize, Deserialize)]
#[clap(author, version, about)]
pub struct ScanConfig {
    // Target IP addresses or hostnames to scan
    // Can specify multiple targets
    #[clap(short, long, value_parser, num_args = 1.. )]
    pub target: Vec<String>,

    // Port range to scan (e.g., "1-1000" or "80,443,8080")
    #[clap(short, long, default_value = "1-1000")]
    pub ports: String;

    // Number of concurrent scanning threads
    // Higher values = faster scans but more network load
    #[clap(short = 'j', long, default_value = "200")]
    pub concurrency: usize,

    // Timeout in milliseconds for each port probe
    #[clap(short = 'T', long, default_value = "3000")]
    pub timeout_ms: u64,

    // Maximum number of packets per second to send
    #[clap(short, long, default_value = "1000")]
    pub rate_limit:  u32,

    // Enable UDP scanning instead of TCP
    #[clap(long)]
    pub udp: bool,

    // Attempt to identify services running on open ports
    #[clap(long)]
    pub service_detection: bool,

    // Attempt to fingerprint the target operating system
    #[clap(long)]
    pub os_detection: bool,

    // File path to write scan results
    #[clap(short, long)]
    pub output_file: Option<PathBuf>,

    // Format for output file (json, csv, etc.)
    #[clap(long, default_value = "json")]
    pub output_format:  crate::output::OutputFormat,

    // Enable verbose logging output
    #[clap(long)]
    pub verbose: bool,
}

impl ScanConfig {
    // Converts timeout from milliseconds to Duration type
    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.timeout_ms)
    }

    // Parses target strings into IP addresses
    // Supports both individual IPs and CIDR notation for ranges
    pub fn parse_targets(&self) -> crate::error::ScanResult<Vec<IpAddr>> {
        use ipnetwork::IpNetwork;
        let mut addresses = Vec::new();

        for target in &self.target {
            // Try parsing as network range first
            if let Ok(network) = target.parse::<IpNetwork>() {
                addresses.extend(network.iter());
            // Then try as single IP address
            } else if let Ok(addr) = target.parse::<IpAddr>() {
                addresses.push(addr);
            } else {
                return Err(crate::error::ScanError::InvalidTarget(target.clone()));
            }
        }

        Ok(addresses)
    }
}