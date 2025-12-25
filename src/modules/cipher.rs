use crate::shell::{Module, ShellContext};
use anyhow::{Context, Result};
use colored::Colorize;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

pub struct CipherScanner;

impl CipherScanner {
    pub fn new() -> Self {
        Self
    }

    async fn scan_ciphers(&self, target: &str, port: u16) -> Result<Vec<String>> {
        let mut root_store = RootCertStore::empty();
        root_store.add_trust_anchors(webpki_roots::TLS_SERVER_ROOTS.iter().map(|ta| {
            rustls:: OwnedTrustAnchor::from_subject_spki_name_constraints(
                ta.subject,
                ta.spki,
                ta.name_constraints,
            )
        }));

        let config = ClientConfig::builder()
            .with_safe_defaults()
            .with_root_certificates(root_store)
            .with_no_client_auth();

        let server_name = rustls::ServerName::try_from(target)
            .unwrap_or_else(|_| {
                // Try parsing as IP address
                if let Ok(ip) = target.parse::<IpAddr>() {
                    rustls::ServerName::IpAddress(ip)
                } else {
                    // Fallback to DNS name
                    rustls::ServerName::try_from("localhost").unwrap()
                }
            });
        let mut conn = ClientConnection::new(Arc::new(config), server_name)?;

        let addr = format!("{}:{}", target, port);
        let mut stream = TcpStream::connect_timeout(
            &addr. parse()?,
            Duration::from_secs(5),
        )?;

        let mut tls = StreamOwned::new(conn, stream);

        let request = format!("GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", target);
        tls.write_all(request.as_bytes())?;

        let mut response = Vec::new();
        let _ = tls.read_to_end(&mut response);

        let negotiated = tls.conn.negotiated_cipher_suite()
            .map(|cs| cs.suite().as_str().unwrap_or("Unknown").to_string())
            .unwrap_or_else(|| "None".to_string());

        Ok(vec![negotiated])
    }
}

#[async_trait::async_trait]
impl Module for CipherScanner {
    fn name(&self) -> &str {
        "cipher"
    }

    fn description(&self) -> &str {
        "TLS/SSL cipher suite enumeration"
    }

    async fn execute(&self, ctx: &ShellContext, args: Vec<String>) -> Result<String> {
        // Accepts both 'cipher test' and 'cipher scan'
        if !args.is_empty() && args[0] != "test" && args[0] != "scan" {
            return Ok("Usage: cipher test".to_string());
        }

        let target = ctx.target.as_ref().context("Target not set")?;
        let port = 443u16;

        let mut output = format!("{} Scanning TLS ciphers on {}:{}\n", 
            "[*]".blue(), target, port);

        match self.scan_ciphers(target.as_str(), port).await {
            Ok(ciphers) => {
                output.push_str(&format!("{} Supported cipher suites:\n", "[+]".green()));
                for cipher in ciphers {
                    output.push_str(&format!("  - {}\n", cipher.bright_cyan()));
                }
            }
            Err(e) => {
                output.push_str(&format!("{} Failed to scan:  {}\n", "[-]".red(), e));
            }
        }

        Ok(output)
    }
}