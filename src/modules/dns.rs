// DNS enumeration module
// Queries various DNS record types for information gathering

use crate::shell::{Module, ShellContext};
use anyhow::{Context, Result};
use colored::Colorize;
use trust_dns_resolver::config::*;
use trust_dns_resolver::TokioAsyncResolver;

pub struct DnsScanner {
    resolver: TokioAsyncResolver,
}

impl DnsScanner {
    // Creates a new DNS scanner with default resolver configuration
    pub async fn new() -> Result<Self> {
        let resolver = TokioAsyncResolver::tokio(
            ResolverConfig::default(),
            ResolverOpts::default(),
        )?;

        Ok(Self { resolver })
    }

    // Performs comprehensive DNS record enumeration
    // Queries A, MX, and TXT records
    async fn scan(&self, domain: &str) -> Result<String> {
        let mut output = String::new();

        output.push_str(&format!("{} A Records:\n", "[+]".green()));
        if let Ok(response) = self.resolver.lookup_ip(domain).await {
            for ip in response. iter() {
                output.push_str(&format!("  {}\n", ip.to_string().bright_cyan()));
            }
        }

        output.push_str(&format!("\n{} MX Records:\n", "[+]".green()));
        if let Ok(response) = self.resolver.mx_lookup(domain).await {
            for mx in response.iter() {
                output.push_str(&format! ("  {} (priority: {})\n", 
                    mx.exchange().to_string().bright_cyan(),
                    mx.preference()
                ));
            }
        }

        output.push_str(&format!("\n{} TXT Records:\n", "[+]".green()));
        if let Ok(response) = self.resolver.txt_lookup(domain).await {
            for txt in response.iter() {
                for data in txt.iter() {
                    output.push_str(&format!("  {}\n", String::from_utf8_lossy(data)));
                }
            }
        }

        Ok(output)
    }
}

#[async_trait::async_trait]
impl Module for DnsScanner {
    fn name(&self) -> &str {
        "dns"
    }

    fn description(&self) -> &str {
        "DNS enumeration and zone transfer detection"
    }

    async fn execute(&self, ctx: &ShellContext, args: Vec<String>) -> Result<String> {
        if args.is_empty() || args[0] != "scan" {
            return Ok("Usage: dns scan".to_string());
        }

        let target = ctx.target.as_ref().context("Target not set")?;
        let domain = target.to_string();

        let mut output = format!("{} DNS enumeration for {}\n\n", "[*]".blue(), domain);

        match self.scan(&domain).await {
            Ok(result) => output.push_str(&result),
            Err(e) => output.push_str(&format!("{} Scan failed: {}\n", "[-]".red(), e)),
        }

        Ok(output)
    }
}