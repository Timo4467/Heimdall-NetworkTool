use crate::shell::{Module, ShellContext};
use anyhow::{Context, Result};
use colored::Colorize;
use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::{connect_async, tungstenite::Message};

pub struct WebSocketProber;

impl WebSocketProber {
    pub fn new() -> Self {
        Self
    }

    async fn probe(&self, url: &str) -> Result<String> {
        let (ws_stream, response) = connect_async(url).await?;
        
        let mut output = format!("{} WebSocket connection established\n", "[+]".green());
        output.push_str(&format!("  Status: {}\n", response.status()));
        
        let (mut write, mut read) = ws_stream.split();

        write.send(Message::Text(r#"{"type":"ping"}"#.to_string())).await?;

        if let Some(Ok(msg)) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            read.next()
        ).await.ok().flatten() {
            output.push_str(&format!("  Response: {:?}\n", msg));
        }

        Ok(output)
    }
}

#[async_trait::async_trait]
impl Module for WebSocketProber {
    fn name(&self) -> &str {
        "websocket"
    }

    fn description(&self) -> &str {
        "WebSocket connection probing and testing"
    }

    async fn execute(&self, ctx: &ShellContext, args: Vec<String>) -> Result<String> {
        // Accepts both 'websocket test' and 'websocket probe'
        if !args.is_empty() && args[0] != "test" && args[0] != "probe" {
            return Ok("Usage: websocket test".to_string());
        }

        let target = ctx.target.as_ref().context("Target not set")?;;
        let url = format!("ws://{}: 80", target);

        let mut output = format!("{} Probing WebSocket at {}\n", "[*]".blue(), url);

        match self.probe(&url).await {
            Ok(result) => output.push_str(&result),
            Err(e) => output.push_str(&format!("{} Probe failed: {}\n", "[-]".red(), e)),
        }

        Ok(output)
    }
}