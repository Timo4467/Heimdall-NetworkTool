// Main entry point for the Heimdall Network Tool
// This tool provides an interactive shell for network scanning and security analysis

use anyhow::Result;
use heimdall::shell::InteractiveShell;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[tokio::main]
async fn main() -> Result<()> {
    // Initialize the logging system to track application activity
    // The log level can be controlled via the RUST_LOG environment variable
    // Default level is 'info' if RUST_LOG is not set
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()),
        ))
        .with(tracing_subscriber::fmt::layer())
        .init();

    // Create and start the interactive shell interface
    // The shell handles user commands and coordinates different scanning modules
    let mut shell = InteractiveShell::new().await?;
    shell.run().await?;

    Ok(())
}