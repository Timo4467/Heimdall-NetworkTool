// SYN scanner module for TCP port scanning
// Uses TCP connect() method for reliable port state detection
// This is a full TCP connection scan, not a stealth SYN scan

use crate::shell::{Module, ShellContext};
use anyhow::{Context, Result};
use colored::Colorize;
use std::net::ToSocketAddrs;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio::time::{timeout, Duration};

pub struct SynScanner {}

impl SynScanner {
    pub async fn new() -> Result<Self> {
        Ok(Self {})
    }

    // Scans a single port on the target host
    // Returns true if port is open, false otherwise
    async fn scan_port(&self, target: &str, port: u16, timeout_ms: u64) -> bool {
        let address = format!("{}:{}", target, port);
        
        // Attempt TCP connection with timeout
        match timeout(
            Duration::from_millis(timeout_ms),
            TcpStream::connect(&address)
        ).await {
            // Connection successful means port is open
            Ok(Ok(_)) => true,
            // Any failure (timeout, refused, etc.) means port is not open
            _ => false,
        }
    }

    // Parses port specification string into list of port numbers
    // Supports formats like "80,443" and "1000-2000"
    fn parse_ports(&self, port_str: &str) -> Vec<u16> {
        let mut ports = Vec::new();
        
        for part in port_str.split(',') {
            let part = part.trim();
            // Handle range notation (e.g., "80-443")
            if part.contains('-') {
                let range: Vec<&str> = part.split('-').collect();
                if range.len() == 2 {
                    if let (Ok(start), Ok(end)) = (range[0].parse::<u16>(), range[1].parse::<u16>()) {
                        for p in start..=end {
                            ports.push(p);
                        }
                    }
                }
            // Handle single port
            } else if let Ok(port) = part.parse::<u16>() {
                ports.push(port);
            }
        }
        
        ports
    }
}

#[async_trait::async_trait]
impl Module for SynScanner {
    fn name(&self) -> &str {
        "syn"
    }

    fn description(&self) -> &str {
        "TCP port scanner (connect scan)"
    }

    async fn execute(&self, ctx: &ShellContext, args: Vec<String>) -> Result<String> {
        if args.is_empty() || args[0] != "scan" {
            return Ok("Usage: syn scan".to_string());
        }

        // Retrieve target and port configuration from shell context
        let target = ctx.target.as_ref().context("Target not set. Use: set target <ip/domain>")?;
        let ports_str = ctx.ports.as_ref().context("Ports not set. Use: set ports <range>")?;
        
        // Build output header with scan parameters
        let mut output = String::new();
        output.push_str(&format!("{} Starting TCP port scan on {}\n", "[*]".blue(), target));
        output.push_str(&format!("{} Concurrent threads: {}\n", "[*]".blue(), ctx.threads));
        output.push_str(&format!("{} Timeout per port: {}ms\n\n", "[*]".blue(), ctx.timeout));

        let ports = self.parse_ports(ports_str);
        
        if ports.is_empty() {
            return Ok(format!("{} No valid ports to scan\n", "[-]".red()));
        }

        output.push_str(&format!("{} Scanning {} ports...\n\n", "[*]".blue(), ports.len()));

        // Use semaphore to control concurrent connections
        // This prevents overwhelming the network or target system
        let semaphore = Arc::new(tokio::sync::Semaphore::new(ctx.threads));
        let mut tasks = Vec::new();

        // Spawn async task for each port
        for port in ports.clone() {
            let target = target.to_string();
            let timeout_ms = ctx.timeout;
            let sem = semaphore.clone();
            
            let task = tokio::spawn(async move {
                // Acquire semaphore permit before scanning
                let _permit = sem.acquire().await.unwrap();
                let address = format!("{}:{}", target, port);
                
                match timeout(
                    Duration::from_millis(timeout_ms),
                    TcpStream::connect(&address)
                ).await {
                    Ok(Ok(_)) => Some(port),
                    _ => None,
                }
            });
            
            tasks.push(task);
        }

        // Collect results from all async tasks
        let mut open_ports = Vec::new();
        for task in tasks {
            if let Ok(Some(port)) = task.await {
                open_ports.push(port);
            }
        }

        // Sort ports numerically for better readability
        open_ports.sort();
        for port in &open_ports {
            output.push_str(&format!("  {} Port {} is {}\n", 
                "●".bright_green(), 
                port.to_string().bright_cyan(), 
                "OPEN".bright_green().bold()
            ));
        }

        output.push_str(&format!("\n{} Scan complete: {}/{} ports open\n", 
            "[+]".green(), 
            open_ports.len(), 
            ports.len()
        ));

        Ok(output)
    }
}
