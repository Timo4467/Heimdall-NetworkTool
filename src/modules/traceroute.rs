use crate::shell::{Module, ShellContext};
use anyhow::{Context, Result};
use colored::Colorize;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

pub struct TracerouteScanner;

impl TracerouteScanner {
    pub fn new() -> Self {
        Self
    }

    async fn trace(&self, target: &str) -> Result<Vec<(u8, Option<IpAddr>, Duration)>> {
        let mut results = Vec::new();
        
        // Parse target to IpAddr
        let target_ip: IpAddr = target.parse()
            .or_else(|_| {
                // Try DNS resolution if not an IP
                use std::net::ToSocketAddrs;
                format!("{}:0", target)
                    .to_socket_addrs()
                    .ok()
                    .and_then(|mut addrs| addrs.next())
                    .map(|addr| addr.ip())
                    .ok_or_else(|| anyhow::anyhow!("Cannot resolve target"))
            })?;
        
        let local_addr:  SocketAddr = if target_ip.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]: 0"
        }.parse()?;

        for ttl in 1..=30u8 {
            let socket = UdpSocket::bind(local_addr).await?;
            socket.set_ttl(ttl as u32)?;

            let start = Instant::now();
            let remote = SocketAddr::new(target_ip, 33434);

            socket.send_to(b"TRACE", remote).await?;

            let mut buf = [0u8; 512];
            let hop_ip = match tokio::time::timeout(
                Duration::from_secs(2),
                socket.recv_from(&mut buf)
            ).await {
                Ok(Ok((_, addr))) => Some(addr. ip()),
                _ => None,
            };

            let rtt = start.elapsed();
            results.push((ttl, hop_ip, rtt));

            if hop_ip == Some(target_ip) {
                break;
            }
        }

        Ok(results)
    }
}

#[async_trait::async_trait]
impl Module for TracerouteScanner {
    fn name(&self) -> &str {
        "traceroute"
    }

    fn description(&self) -> &str {
        "Network path tracing to target"
    }

    async fn execute(&self, ctx: &ShellContext, args: Vec<String>) -> Result<String> {
        // Accepts both 'traceroute' and 'traceroute trace'
        if !args.is_empty() && args[0] != "trace" {
            return Ok("Usage: traceroute [trace]".to_string());
        }

        let target = ctx.target.as_ref().context("Target not set")?;

        let mut output = format!("{} Tracing route to {}\n\n", "[*]". blue(), target);

        match self.trace(target.as_str()).await {
            Ok(hops) => {
                for (ttl, ip, rtt) in hops {
                    let ip_str = ip.map(|i| i.to_string()).unwrap_or_else(|| "* * *".to_string());
                    output.push_str(&format!("{:2}  {:15}  {:.2}ms\n", 
                        ttl, 
                        ip_str.bright_cyan(), 
                        rtt.as_secs_f64() * 1000.0
                    ));
                }
            }
            Err(e) => output.push_str(&format!("{} Trace failed: {}\n", "[-]".red(), e)),
        }

        Ok(output)
    }
}