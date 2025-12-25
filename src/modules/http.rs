// HTTP/HTTPS analysis module
// Performs header analysis and security configuration checks

use crate::shell::{Module, ShellContext};
use anyhow::{Context, Result};
use colored::Colorize;
use reqwest::Client;
use std::time::Duration;

pub struct HttpAnalyzer {
    client: Client,
}

impl HttpAnalyzer {
    pub fn new() -> Self {
        // Build HTTP client that accepts self-signed certificates
        // This is needed for testing HTTPS sites with invalid certs
        let client = Client::builder()
            .timeout(Duration::from_secs(10))
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap();

        Self { client }
    }

    // Analyzes HTTP headers and checks for security headers
    async fn analyze(&self, target: &str) -> Result<String> {
        let url = if target.starts_with("http") {
            target.to_string()
        } else {
            format!("http://{}", target)
        };

        let response = self.client.get(&url).send().await?;
        
        let mut output = String::new();
        output.push_str(&format! ("{} Status:  {}\n", "[+]". green(), response.status()));
        output.push_str(&format!("{} Headers:\n", "[+]".green()));

        for (name, value) in response.headers() {
            output.push_str(&format!("  {}: {}\n", 
                name.as_str().bright_cyan(), 
                value.to_str().unwrap_or("<binary>")
            ));
        }

        let security_headers = [
            "Strict-Transport-Security",
            "Content-Security-Policy",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "X-XSS-Protection",
        ];

        output.push_str(&format!("\n{} Security Headers Check:\n", "[*]".blue()));
        for header in security_headers {
            let present = response.headers().contains_key(header);
            let status = if present {
                format!("{}", "PRESENT".green())
            } else {
                format!("{}", "MISSING".red())
            };
            output.push_str(&format!("  {}: {}\n", header, status));
        }

        Ok(output)
    }
}

#[async_trait::async_trait]
impl Module for HttpAnalyzer {
    fn name(&self) -> &str {
        "http"
    }

    fn description(&self) -> &str {
        "HTTP/HTTPS header analysis and security checks"
    }

    async fn execute(&self, ctx: &ShellContext, args: Vec<String>) -> Result<String> {
        if args.is_empty() || args[0] != "analyze" {
            return Ok("Usage: http analyze".to_string());
        }

        let target = ctx.target.as_ref().context("Target not set")?;
        
        let mut output = format!("{} Analyzing HTTP headers for {}\n\n", 
            "[*]".blue(), target);

        match self.analyze(&target. to_string()).await {
            Ok(result) => output.push_str(&result),
            Err(e) => output.push_str(&format!("{} Analysis failed: {}\n", "[-]".red(), e)),
        }

        Ok(output)
    }
}