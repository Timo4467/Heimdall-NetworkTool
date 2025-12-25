use crate::shell::{Module, ShellContext};
use anyhow::Result;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CveEntry {
    id: String,
    description: String,
    severity: String,
    affected_versions: Vec<String>,
}

pub struct CveDatabase {
    database: HashMap<String, Vec<CveEntry>>,
}

impl CveDatabase {
    pub async fn new() -> Result<Self> {
        let mut database = HashMap::new();

        database.insert("openssh".to_string(), vec![
            CveEntry {
                id: "CVE-2021-41617".to_string(),
                description: "Privilege escalation via supplemental groups".to_string(),
                severity: "HIGH".to_string(),
                affected_versions: vec!["7.0".to_string(), "7.1".to_string()],
            },
        ]);

        database.insert("apache".to_string(), vec![
            CveEntry {
                id: "CVE-2021-41773".to_string(),
                description: "Path traversal and RCE". to_string(),
                severity:  "CRITICAL".to_string(),
                affected_versions: vec!["2.4.49".to_string(), "2.4.50".to_string()],
            },
        ]);

        Ok(Self { database })
    }

    fn search(&self, service: &str) -> Vec<&CveEntry> {
        self.database
            .get(&service.to_lowercase())
            .map(|entries| entries.iter().collect())
            .unwrap_or_default()
    }
}

#[async_trait:: async_trait]
impl Module for CveDatabase {
    fn name(&self) -> &str {
        "cve"
    }

    fn description(&self) -> &str {
        "CVE database search and matching"
    }

    async fn execute(&self, ctx: &ShellContext, args: Vec<String>) -> Result<String> {
        if args.len() < 2 || args[0] != "search" {
            return Ok("Usage: cve search <service>".to_string());
        }

        let service = &args[1];
        let mut output = format!("{} Searching CVE database for:  {}\n\n", 
            "[*]".blue(), service);

        let results = self.search(service);

        if results.is_empty() {
            output.push_str(&format!("{} No CVEs found\n", "[+]".green()));
        } else {
            output.push_str(&format!("{} Found {} CVEs:\n\n", "[-]".red(), results.len()));
            for cve in results {
                let severity_color = match cve.severity. as_str() {
                    "CRITICAL" => cve.severity.bright_red(),
                    "HIGH" => cve.severity.red(),
                    "MEDIUM" => cve.severity.yellow(),
                    _ => cve.severity.normal(),
                };

                output. push_str(&format!("  {} [{}]\n", cve.id.bright_cyan(), severity_color));
                output. push_str(&format!("    Description: {}\n", cve.description));
                output.push_str(&format!("    Affected:  {}\n\n", cve.affected_versions.join(", ")));
            }
        }

        Ok(output)
    }
}