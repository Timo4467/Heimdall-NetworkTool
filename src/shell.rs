use crate::modules::{
    cipher::CipherScanner,
    cve::CveDatabase,
    dns::DnsScanner,
    http::HttpAnalyzer,
    syn::SynScanner,
    traceroute::TracerouteScanner,
    vuln::VulnerabilityScanner,
    websocket::WebSocketProber,
};
use anyhow::{Context, Result};
use colored::Colorize;
use rustyline::error::ReadlineError;
use rustyline::history::FileHistory;
use rustyline::{DefaultEditor, Editor};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::RwLock;

pub struct InteractiveShell {
    editor: Editor<(), FileHistory>,
    context: Arc<RwLock<ShellContext>>,
    modules: HashMap<String, Box<dyn Module>>,
}

#[derive(Default)]
pub struct ShellContext {
    pub target: Option<String>,
    pub ports: Option<String>,
    pub timeout: u64,
    pub threads: usize,
    pub output_file: Option<String>,
}

#[async_trait:: async_trait]
pub trait Module: Send + Sync {
    fn name(&self) -> &str;
    fn description(&self) -> &str;
    async fn execute(&self, ctx: &ShellContext, args: Vec<String>) -> Result<String>;
}

impl InteractiveShell {
    pub async fn new() -> Result<Self> {
        let editor = DefaultEditor::new()?;
        let mut modules:  HashMap<String, Box<dyn Module>> = HashMap::new();

        modules.insert("syn".to_string(), Box::new(SynScanner::new().await? ));
        modules.insert("cipher".to_string(), Box::new(CipherScanner::new()));
        modules.insert("vuln".to_string(), Box::new(VulnerabilityScanner::new()));
        modules.insert("traceroute".to_string(), Box::new(TracerouteScanner::new()));
        modules.insert("dns".to_string(), Box::new(DnsScanner::new().await?));
        modules.insert("http".to_string(), Box::new(HttpAnalyzer::new()));
        modules.insert("websocket".to_string(), Box::new(WebSocketProber::new()));
        modules.insert("cve".to_string(), Box::new(CveDatabase::new().await?));

        Ok(Self {
            editor,
            context: Arc::new(RwLock::new(ShellContext {
                timeout: 3000,
                threads: 200,
                .. Default::default()
            })),
            modules,
        })
    }

    pub async fn run(&mut self) -> Result<()> {
        self.print_banner();

        loop {
            // More visible prompt with emoji and color
            let prompt = format!("{} {} ", 
                "heimdall".bright_red().bold(),
                "❯".bright_yellow().bold()
            );
            
            let readline = self.editor.readline(&prompt);

            match readline {
                Ok(line) => {
                    let _ = self.editor.add_history_entry(line.as_str());

                    if let Err(e) = self.process_command(&line).await {
                        eprintln!("{} {}", "[-]".red().bold(), e);
                    }
                }
                Err(ReadlineError::Interrupted) => {
                    println!("Use 'exit' or 'quit' to exit");
                    continue;
                }
                Err(ReadlineError::Eof) => break,
                Err(e) => {
                    eprintln!("Error:  {}", e);
                    break;
                }
            }
        }

        Ok(())
    }

    fn print_banner(&self) {
        use colored::*;
        use std::thread;
        use std::time::Duration;
        
        // Clear screen
        print!("\x1b[2J\x1b[H");
        
        // Animated eye versions (optional - user can skip with Ctrl+C)
        let eye_frames = vec![
            r#"
    ⠀⠀⠀⠀⠀⠀⠀⣀⣤⣶⣾⣿⣿⣿⣿⣿⣷⣶⣤⣀⠀⠀⠀⠀⠀⠀⠀
    ⠀⠀⠀⠀⣠⣴⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣦⣄⠀⠀⠀⠀
    ⠀⠀⣠⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⣄⠀⠀
    ⠀⣼⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣧⠀
    ⢰⣿⣿⣿⣿⣿⠿⠛⠛⠛⠛⠛⠛⠛⠛⠛⠛⠛⠿⣿⣿⣿⣿⣿⣿⣿⡆
    ⣾⣿⣿⡿⠋⠀⠀⢀⣀⣤⣤⣤⣤⣤⣤⣀⡀⠀⠀⠙⢿⣿⣿⣿⣿⣿⣷
    ⣿⣿⡟⠀⠀⣠⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⣄⠀⠀⢻⣿⣿⣿⣿⣿
    ⣿⣿⠀⠀⣼⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣧⠀⠀⣿⣿⣿⣿⣿
    ⣿⣿⠀⠀⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠀⠀⣿⣿⣿⣿⣿
    ⣿⣿⡀⠀⢿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⠀⢀⣿⣿⣿⣿⣿
    ⢻⣿⣷⡀⠈⢿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⠁⢀⣾⣿⣿⣿⣿⡟
    ⠈⢿⣿⣿⣦⡀⠙⠿⣿⣿⣿⣿⣿⣿⣿⣿⠿⠋⢀⣴⣿⣿⣿⣿⣿⡿⠁
    ⠀⠈⢿⣿⣿⣿⣷⣤⣀⣉⣉⣉⣉⣉⣁⣤⣾⣿⣿⣿⣿⣿⣿⣿⡿⠁⠀
    ⠀⠀⠀⠙⢿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⠋⠀⠀⠀
    ⠀⠀⠀⠀⠀⠙⠻⢿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⠟⠋⠀⠀⠀⠀⠀⠀
    ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠉⠉⠛⠛⠛⠛⠉⠉⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
"#,
        ];
        
        
        // Clear and show final version
        print!("\x1b[2J\x1b[H");
        println!("{}", eye_frames[0].bright_red());
        
        println!("{}", r#"
    ╦ ╦╔═╗╦╔╦╗╔╦╗╔═╗╦  ╦    ╔╗╔╔═╗╔╦╗╦ ╦╔═╗╦═╗╦╔═  ╔╦╗╔═╗╔═╗╦  
    ╠═╣║╣ ║║║║ ║║╠═╣║  ║    ║║║║╣  ║ ║║║║ ║╠╦╝╠╩╗   ║ ║ ║║ ║║  
    ╩ ╩╚═╝╩╩ ╩═╩╝╩ ╩╩═╝╩═╝  ╝╚╝╚═╝ ╩ ╚╩╝╚═╝╩╚═╩ ╩   ╩ ╚═╝╚═╝╩═╝
"#.bright_red().bold());

        println!("{}", "        [ The All-Seeing Guardian of Network Security ]".bright_yellow());
        println!();
        println!("    {} {}", "Version:".bright_white().bold(), "0.1.0 - Alpha".bright_green());
        println!("    {} {}", "Codename:".bright_white().bold(), "Heimdall".bright_magenta());
        println!("    {} {}", "Author:".bright_white().bold(), "Timo Werninghaus".bright_blue());
        println!();
        println!("{}", "    =[ Heimdall Network Tool v0.1.0-alpha                    ]=".bright_white());
        println!("{}", "+ -- --=[ 8 modules loaded                                   ]=".bright_white());
        println!("{}", "+ -- --=[ SYN Scanner | DNS | HTTP | Cipher | CVE | More    ]=".bright_white());
        println!();
        
        // Quick examples
        println!("{}", "Quick Start Examples:".bright_yellow().bold());
        println!("  {} {}          {}", "➜".bright_cyan(), "help".bright_white(), "- Show all commands & usage".dimmed());
        println!("  {} {}    {}", "➜".bright_cyan(), "set target 192.168.1.1".bright_white(), "- Set scan target".dimmed());
        println!("  {} {}     {}", "➜".bright_cyan(), "set ports 80,443".bright_white(), "- Set port range".dimmed());
        println!("  {} {}          {}", "➜".bright_cyan(), "syn scan".bright_white(), "- Start SYN scan".dimmed());
        println!("  {} {}      {}", "➜".bright_cyan(), "http analyze".bright_white(), "- Analyze HTTP headers".dimmed());
        println!("  {} {} {}", "➜".bright_cyan(), "cve search nginx".bright_white(), "- Search for vulnerabilities".dimmed());
        println!();
    }

    async fn process_command(&self, line: &str) -> Result<()> {
        let parts: Vec<&str> = line.trim().split_whitespace().collect();
        if parts.is_empty() {
            return Ok(());
        }

        let command = parts[0]. to_lowercase();
        let args:  Vec<String> = parts[1..].iter().map(|s| s.to_string()).collect();

        match command.as_str() {
            "help" | "?" => self.show_help(),
            "exit" | "quit" => std::process::exit(0),
            "clear" => {
                print!("\x1B[2J\x1B[1;1H");
                self.print_banner();
            }
            "set" => self.handle_set(args).await?,
            "show" => self. handle_show(args).await?,
            "use" => self.handle_use(args).await?,
            "modules" => self.list_modules(),
            cmd if self.modules.contains_key(cmd) => {
                self.execute_module(cmd, args).await? ;
            }
            _ => println!("{} Unknown command:  {}", "[-]".red(), command),
        }

        Ok(())
    }

    fn show_help(&self) {
        println!();
        println!("{}", "╔════════════════════════════════════════════════════════════════╗".bright_cyan());
        println!("{}", "║              HEIMDALL COMMAND REFERENCE                        ║".bright_cyan());
        println!("{}", "╚════════════════════════════════════════════════════════════════╝".bright_cyan());
        println!();
        
        println!("{}", "Core Commands:".bright_green().bold());
        println!("  {} {}    - Set context variables (target, ports, timeout, threads)", "set".bright_white().bold(), "<key> <value>".dimmed());
        println!("  {} {}      - Show current context or module options", "show".bright_white().bold(), "[options]".dimmed());
        println!("  {}         - List all available modules", "modules".bright_white().bold());
        println!("  {}          - Clear the screen", "clear".bright_white().bold());
        println!("  {} / {}       - Show this help message", "help".bright_white().bold(), "?".bright_white().bold());
        println!("  {} / {}       - Exit Heimdall", "exit".bright_white().bold(), "quit".bright_white().bold());
        println!();

        println!("{}", "Available Modules & Usage:".bright_green().bold());
        println!("  {} {}         - {}", "●".bright_cyan(), "syn scan".bright_white().bold(), "SYN port scan (requires target + ports)".dimmed());
        println!("  {} {}      - {}", "●".bright_cyan(), "http analyze".bright_white().bold(), "HTTP header analysis (requires target)".dimmed());
        println!("  {} {}         - {}", "●".bright_cyan(), "dns scan".bright_white().bold(), "DNS enumeration (requires target as domain)".dimmed());
        println!("  {} {} - {}", "●".bright_cyan(), "cve search <service>".bright_white().bold(), "Search CVE database (e.g., openssh)".dimmed());
        println!("  {} {}        - {}", "●".bright_cyan(), "vuln scan".bright_white().bold(), "Vulnerability assessment (requires target)".dimmed());
        println!("  {} {}      - {}", "●".bright_cyan(), "cipher test".bright_white().bold(), "SSL/TLS cipher analysis (requires target)".dimmed());
        println!("  {} {}    - {}", "●".bright_cyan(), "traceroute".bright_white().bold(), "Network path tracing (requires target)".dimmed());
        println!("  {} {}   - {}", "●".bright_cyan(), "websocket test".bright_white().bold(), "WebSocket connection test (requires target)".dimmed());
        println!();
        println!("{}", "Complete Workflow Example:".bright_yellow().bold());
        println!("  {} {}", "1.".bright_cyan(), "set target 192.168.1.1       # Set your target IP".dimmed());
        println!("  {} {}", "2.".bright_cyan(), "set ports 1-1000             # Define port range".dimmed());
        println!("  {} {}", "3.".bright_cyan(), "show                         # Verify configuration".dimmed());
        println!("  {} {}", "4.".bright_cyan(), "syn scan                     # Run SYN scan".dimmed());
        println!("  {} {}", "5.".bright_cyan(), "http analyze                 # Analyze HTTP service".dimmed());
        println!("  {} {}", "6.".bright_cyan(), "cve search openssh           # Search for CVEs".dimmed());
        println!();
        println!("{}", "Tip: Use TAB for command completion, ↑/↓ for history".bright_yellow().italic());
        println!();
    }

    fn list_modules(&self) {
        println!("\n{}", "Available Modules:".bright_green().bold());
        let mut module_list: Vec<_> = self.modules.iter().collect();
        module_list.sort_by_key(|(k, _)| *k);

        for (name, module) in module_list {
            println!("  {} - {}", name.bright_cyan().bold(), module.description());
        }
        println!();
    }

    async fn handle_set(&self, args: Vec<String>) -> Result<()> {
        if args.len() < 2 {
            println!("Usage: set <key> <value>");
            return Ok(());
        }

        let key = &args[0];
        let value = args[1.. ].join(" ");
        let mut ctx = self.context.write().await;

        match key.as_str() {
            "target" => {
                ctx.target = Some(value.clone());
                println!("{} Target set to: {}", "[+]".green(), value);
            }
            "ports" => {
                ctx.ports = Some(value. clone());
                println!("{} Ports set to: {}", "[+]".green(), value);
            }
            "timeout" => {
                ctx.timeout = value. parse().context("Invalid timeout value")?;
                println!("{} Timeout set to: {}ms", "[+]".green(), value);
            }
            "threads" => {
                ctx. threads = value.parse().context("Invalid thread count")?;
                println! ("{} Threads set to: {}", "[+]".green(), value);
            }
            "output" => {
                ctx. output_file = Some(value. clone());
                println!("{} Output file set to: {}", "[+]".green(), value);
            }
            _ => println! ("{} Unknown variable:  {}", "[-]".red(), key),
        }

        Ok(())
    }

    async fn handle_show(&self, args: Vec<String>) -> Result<()> {
        if args.is_empty() || args[0] == "options" {
            let ctx = self.context.read().await;
            println!("\n{}", "Current Configuration:".bright_green().bold());
            println!("  Target:    {}", ctx.target.as_deref().unwrap_or("not set"));
            println!("  Ports:    {}", ctx.ports.as_deref().unwrap_or("not set"));
            println!("  Timeout:  {}ms", ctx.timeout);
            println!("  Threads:  {}", ctx.threads);
            println!("  Output:   {}", ctx.output_file.as_deref().unwrap_or("not set"));
            println!();
        }
        Ok(())
    }

    async fn handle_use(&self, args: Vec<String>) -> Result<()> {
        if args.is_empty() {
            println!("Usage: use <module>");
            return Ok(());
        }

        let module_name = &args[0];
        if self.modules.contains_key(module_name) {
            println!("{} Module '{}' loaded.  Use '{} <command>' to execute", 
                "[+]".green(), module_name, module_name);
        } else {
            println!("{} Module '{}' not found", "[-]".red(), module_name);
        }

        Ok(())
    }

    async fn execute_module(&self, module_name: &str, args: Vec<String>) -> Result<()> {
        let ctx = self.context.read().await;
        
        if let Some(module) = self.modules.get(module_name) {
            println!("{} Executing {}.. .", "[*]".blue(), module_name);
            match module.execute(&ctx, args).await {
                Ok(result) => println!("{}", result),
                Err(e) => eprintln!("{} Module execution failed: {}", "[-]". red(), e),
            }
        }

        Ok(())
    }
}