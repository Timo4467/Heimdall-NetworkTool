# Heimdall Network Tool

![Version](https://img.shields.io/badge/version-0.1.0--alpha-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Rust](https://img.shields.io/badge/rust-1.70+-orange)

> The All-Seeing Guardian of Network Security

Heimdall is a comprehensive network security tool written in Rust that provides various scanning and analysis capabilities. Named after the Norse god who guards the Bifrost bridge, this tool helps you monitor and analyze network infrastructure.

## Features

### Core Scanning Capabilities

- **TCP Port Scanning** - Fast and reliable port scanning using concurrent connections
- **UDP Port Scanning** - Detection of open UDP services
- **Service Detection** - Identify services running on open ports
- **OS Fingerprinting** - Attempt to determine target operating system

### Analysis Modules

- **HTTP/HTTPS Analyzer** - Header analysis and security configuration checks
- **DNS Scanner** - Comprehensive DNS record enumeration (A, MX, TXT records)
- **Cipher Scanner** - SSL/TLS cipher suite analysis
- **WebSocket Prober** - WebSocket endpoint detection and testing
- **Traceroute** - Network path discovery
- **Vulnerability Scanner** - Basic vulnerability detection
- **CVE Database** - Common Vulnerabilities and Exposures lookup

## Installation

### Prerequisites

- Rust 1.70 or higher
- Cargo (comes with Rust)

### Building from Source

```bash
git clone https://github.com/Timo4467/Heimdall-NetworkTool.git
cd Heimdall-NetworkTool
cargo build --release
```

The compiled binary will be available at `target/release/heimdall`.

### Quick Build

```bash
cargo build --release
```

## Usage

### Interactive Shell Mode

Start Heimdall in interactive mode:

```bash
./target/release/heimdall
```

This launches an interactive shell with the following capabilities:

### Basic Commands

#### Setting up a scan target

```
set target <ip or domain>
```

Examples:
```
set target 192.168.1.1
set target example.com
set target 10.0.0.0/24
```

#### Configuring port range

```
set ports <port specification>
```

Examples:
```
set ports 1-1000
set ports 80,443,8080
set ports 20-25,80,443,3000-4000
```

#### Adjusting scan parameters

```
set threads <number>    # Default: 200
set timeout <ms>        # Default: 3000
```

### Scanning Modules

#### TCP Port Scan

```
syn scan
```

Performs a TCP connect scan on the configured target and ports. This is a full connection scan that is reliable but detectable.

#### DNS Enumeration

```
dns scan
```

Queries various DNS record types including:
- A records (IPv4 addresses)
- MX records (mail servers)
- TXT records (SPF, DKIM, etc.)

#### HTTP Header Analysis

```
http analyze
```

Analyzes HTTP/HTTPS headers and checks for security headers:
- Strict-Transport-Security (HSTS)
- Content-Security-Policy (CSP)
- X-Frame-Options
- X-Content-Type-Options
- X-XSS-Protection

#### Cipher Suite Analysis

```
cipher scan
```

Analyzes SSL/TLS configuration and supported cipher suites.

#### Traceroute

```
traceroute run
```

Traces the network path to the target host.

#### Vulnerability Scan

```
vuln scan
```

Performs basic vulnerability checks on open services.

#### WebSocket Testing

```
websocket probe
```

Tests for WebSocket endpoint availability.

#### CVE Lookup

```
cve search <keyword>
```

Searches the CVE database for known vulnerabilities.

### Example Session

```
heimdall > set target example.com
[+] Target set to: example.com

heimdall > set ports 80,443,8080-8090
[+] Ports set to: 80,443,8080-8090

heimdall > syn scan
[*] Starting TCP port scan on example.com
[*] Concurrent threads: 200
[*] Timeout per port: 3000ms

[*] Scanning 13 ports...

  ● Port 80 is OPEN
  ● Port 443 is OPEN

[+] Scan complete: 2/13 ports open

heimdall > http analyze
[*] Analyzing HTTP headers for example.com

[+] Status: 200 OK
[+] Headers:
  server: nginx/1.18.0
  content-type: text/html
  ...

[*] Security Headers Check:
  Strict-Transport-Security: PRESENT
  Content-Security-Policy: MISSING
  X-Frame-Options: PRESENT
  X-Content-Type-Options: PRESENT
  X-XSS-Protection: MISSING
```

## Configuration

### Environment Variables

- `RUST_LOG` - Controls logging verbosity (trace, debug, info, warn, error)

Example:
```bash
RUST_LOG=debug ./heimdall
```

### Scan Configuration

Configure scans using the shell commands:

| Parameter | Command | Default | Description |
|-----------|---------|---------|-------------|
| Target | `set target <value>` | None | IP, domain, or CIDR range |
| Ports | `set ports <value>` | None | Port range or list |
| Threads | `set threads <value>` | 200 | Concurrent connections |
| Timeout | `set timeout <value>` | 3000 | Timeout in milliseconds |

## Architecture

### Project Structure

```
src/
├── main.rs              # Entry point
├── shell.rs             # Interactive shell implementation
├── config.rs            # Configuration management
├── scanner.rs           # Core scanning logic
├── network.rs           # Network result structures
├── port.rs              # Port handling
├── service.rs           # Service detection
├── fingerprint.rs       # OS fingerprinting
├── error.rs             # Error types
├── output.rs            # Output formatting
├── engine.rs            # Scan engine coordination
└── modules/
    ├── syn.rs           # TCP scanner module
    ├── dns.rs           # DNS enumeration
    ├── http.rs          # HTTP analysis
    ├── cipher.rs        # SSL/TLS analysis
    ├── websocket.rs     # WebSocket probing
    ├── traceroute.rs    # Path tracing
    ├── vuln.rs          # Vulnerability scanning
    └── cve.rs           # CVE database
```

### Core Components

1. **Interactive Shell** - User interface and command processing
2. **Scan Engine** - Coordinates scanning operations
3. **Module System** - Pluggable scanning modules
4. **Network Layer** - Low-level network operations
5. **Result Processing** - Output formatting and storage

## Technical Details

### Concurrency

Heimdall uses Tokio for asynchronous I/O, enabling:
- High-performance concurrent scanning
- Efficient resource utilization
- Configurable connection limits via semaphores

### Port Scanning Methods

- **TCP Connect Scan** - Full TCP three-way handshake
- Reliable but easily detectable
- No special privileges required

### Dependencies

Key dependencies include:
- `tokio` - Async runtime
- `trust-dns-resolver` - DNS operations
- `reqwest` - HTTP client
- `rustls` - TLS implementation
- `pnet` - Packet manipulation
- `colored` - Terminal output formatting

## Security Considerations

### Legal Notice

This tool is intended for:
- Network administration
- Security testing of systems you own or have permission to test
- Educational purposes

**WARNING:** Unauthorized port scanning or network probing may be illegal in your jurisdiction. Always obtain proper authorization before scanning networks or systems you do not own.

### Responsible Use

- Only scan systems you own or have explicit permission to test
- Respect rate limits and avoid overwhelming target systems
- Be aware that scanning activities are logged by most systems
- Consider the impact on production systems

## Development

### Building for Development

```bash
cargo build
```

### Running Tests

```bash
cargo test
```

### Code Style

This project follows standard Rust formatting:

```bash
cargo fmt
cargo clippy
```

### Contributing

Contributions are welcome! Please:
1. Fork the repository
2. Create a feature branch
3. Make your changes with clear commit messages
4. Add tests for new functionality
5. Submit a pull request

## Roadmap

### Planned Features

- [ ] SYN stealth scanning (requires raw sockets)
- [ ] More comprehensive service detection
- [ ] Advanced OS fingerprinting
- [ ] Export results to multiple formats (JSON, CSV, XML)
- [ ] Web interface
- [ ] Distributed scanning
- [ ] Custom vulnerability plugins
- [ ] Integration with existing vulnerability databases

### Known Limitations

- UDP scanning is inherently unreliable due to protocol nature
- Some features require elevated privileges
- Service detection is currently basic
- OS fingerprinting needs expansion

## Troubleshooting

### Common Issues

**Permission denied errors**
- Some scanning techniques require root/administrator privileges
- Try running with `sudo` on Linux/macOS

**Connection timeout errors**
- Increase timeout value: `set timeout 5000`
- Check network connectivity
- Verify firewall rules

**High CPU/memory usage**
- Reduce concurrent threads: `set threads 50`
- Scan smaller port ranges
- Increase timeout to reduce retry attempts

## Performance Tips

1. **Optimize thread count** - More threads aren't always better. Start with 200 and adjust.
2. **Use appropriate timeouts** - Longer timeouts = more accurate but slower
3. **Scan strategically** - Focus on commonly used ports first
4. **Rate limiting** - Be respectful of target systems

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Author

**Timo Werninghaus**

## Acknowledgments

- Inspired by tools like Nmap and Masscan
- Built with the amazing Rust ecosystem
- Named after Heimdall, the all-seeing guardian from Norse mythology

## Disclaimer

This tool is provided for educational and legitimate security testing purposes only. The author assumes no liability for misuse or damage caused by this program. Users are responsible for complying with applicable laws and regulations.

---

**Note:** This is an alpha release. Features and APIs may change. Use in production environments is not recommended.
