use crate::error::ScanResult;
use crate::network::HostScanResult;
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Write;
use std::path::Path;

#[derive(Debug, Clone, ValueEnum, Serialize, Deserialize)]
pub enum OutputFormat {
    Json,
    JsonPretty,
    Csv,
    Text,
}

#[derive(Serialize)]
pub struct ScanReport {
    pub timestamp: chrono::DateTime<chrono:: Utc>,
    pub total_hosts: usize,
    pub total_open_ports: usize,
    pub results: Vec<HostScanResult>,
}

pub struct Reporter {
    format: OutputFormat,
}

impl Reporter {
    pub fn new(format: OutputFormat) -> Self {
        Self { format }
    }

    pub fn generate(&self, results: &[HostScanResult], output_path: Option<&Path>) -> ScanResult<()> {
        let report = ScanReport {
            timestamp:  chrono::Utc::now(),
            total_hosts: results.len(),
            total_open_ports: results.iter().map(|r| r.open_ports().count()).sum(),
            results: results.to_vec(),
        };

        let output = match self.format {
            OutputFormat::Json => serde_json::to_string(&report)?,
            OutputFormat::JsonPretty => serde_json::to_string_pretty(&report)?,
            OutputFormat::Csv => self.to_csv(&report),
            OutputFormat::Text => self.to_text(&report),
        };

        if let Some(path) = output_path {
            let mut file = File::create(path)?;
            file. write_all(output.as_bytes())?;
        } else {
            println!("{}", output);
        }

        Ok(())
    }

    fn to_csv(&self, report: &ScanReport) -> String {
        let mut output = String::from("IP,Port,Status,Service,Version\n");

        for host in &report.results {
            for port_result in &host.ports {
                let service_name = port_result
                    .service
                    . as_ref()
                    . map(|s| s.name.as_str())
                    .unwrap_or("");
                let version = port_result
                    .service
                    .as_ref()
                    .and_then(|s| s.version.as_deref())
                    .unwrap_or("");

                output.push_str(&format!(
                    "{},{},{:?},{},{}\n",
                    host.target.ip, port_result.port, port_result.status, service_name, version
                ));
            }
        }

        output
    }

    fn to_text(&self, report: &ScanReport) -> String {
        let mut output = format!(
            "Scan Report - {}\n",
            report.timestamp.format("%Y-%m-%d %H:%M:%S UTC")
        );
        output.push_str(&format! ("Total Hosts: {}\n", report. total_hosts));
        output.push_str(&format!("Total Open Ports: {}\n\n", report.total_open_ports));

        for host in &report.results {
            output. push_str(&format! ("\n{}\n", "=". repeat(60)));
            output.push_str(&format!("Host: {}\n", host.target.ip));

            if let Some(hostname) = &host.target.hostname {
                output.push_str(&format!("Hostname: {}\n", hostname));
            }

            if let Some(os) = &host.os_fingerprint {
                output.push_str(&format!("OS: {} (confidence: {:.0}%)\n", os.os_family, os.confidence * 100.0));
            }

            output.push_str(&format!("Scan Duration: {}ms\n\n", host.scan_duration_ms));

            let open_ports: Vec<_> = host.open_ports().collect();
            if !open_ports.is_empty() {
                output.push_str("Open Ports:\n");
                for port in open_ports {
                    output. push_str(&format!("  {}/tcp", port.port));

                    if let Some(service) = &port.service {
                        output.push_str(&format!(" - {}", service.name));
                        if let Some(version) = &service.version {
                            output. push_str(&format!(" {}", version));
                        }
                    }
                    output.push('\n');
                }
            } else {
                output.push_str("No open ports found\n");
            }
        }

        output
    }
}