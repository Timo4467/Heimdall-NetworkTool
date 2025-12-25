use crate::config::ScanConfig;
use crate::error::ScanResult;
use crate::fingerprint::OsDetector;
use crate::network::{HostScanResult, PortScanResult};
use crate::port::PortRange;
use crate::scanner::{PortStatus, TcpScanner, UdpScanner};
use crate::service::ServiceDetector;
use dashmap::DashMap;
use futures::stream::{self, StreamExt};
use governor::{Quota, RateLimiter};
use nonzero_ext::nonzero;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;
use tracing::{debug, info, warn};

pub struct ScanEngine {
    config: ScanConfig,
    tcp_scanner: TcpScanner,
    udp_scanner: UdpScanner,
    service_detector: Arc<ServiceDetector>,
    os_detector: Arc<OsDetector>,
    rate_limiter: Arc<RateLimiter<governor::state::direct::NotKeyed, governor::state::InMemoryState, governor::clock::DefaultClock>>,
}

impl ScanEngine {
    pub async fn new(config: ScanConfig) -> ScanResult<Self> {
        let quota = Quota::per_second(unsafe { std::num::NonZeroU32::new_unchecked(config.rate_limit.max(1)) });
        let rate_limiter = Arc::new(RateLimiter::direct(quota));

        Ok(Self {
            tcp_scanner: TcpScanner::new(config.timeout()),
            udp_scanner: UdpScanner::new(config.timeout()),
            service_detector: Arc::new(ServiceDetector::new()),
            os_detector: Arc::new(OsDetector::new()),
            rate_limiter,
            config,
        })
    }

    pub async fn execute(&self) -> ScanResult<Vec<HostScanResult>> {
        let targets = self.config.parse_targets()?;
        let port_range = PortRange::parse(&self.config.ports)?;

        info!(
            "Starting scan:  {} targets, {} ports",
            targets.len(),
            port_range.len()
        );

        let results = Arc::new(DashMap::new());

        stream::iter(targets)
            .for_each_concurrent(self.config.concurrency, |target| {
                let results = Arc::clone(&results);
                let port_range = port_range.clone();
                async move {
                    match self.scan_host(target, &port_range).await {
                        Ok(result) => {
                            results.insert(target, result);
                        }
                        Err(e) => warn!("Failed to scan {}: {}", target, e),
                    }
                }
            })
            .await;

        let mut final_results: Vec<_> = results
            .iter()
            .map(|entry| entry.value().clone())
            .collect();

        final_results.sort_by_key(|r| r.target.ip);

        Ok(final_results)
    }

    async fn scan_host(
        &self,
        target: IpAddr,
        port_range: &PortRange,
    ) -> ScanResult<HostScanResult> {
        let start = Instant::now();
        let mut result = HostScanResult::new(target);

        debug!("Scanning host:  {}", target);

        let port_results: Vec<_> = stream::iter(port_range.iter())
            .map(|port| async move {
                self.rate_limiter.until_ready().await;
                self.scan_port(target, port).await
            })
            .buffer_unordered(self.config.concurrency)
            .filter_map(|r| async { r.ok() })
            .collect()
            .await;

        for port_result in port_results {
            result.add_port(port_result);
        }

        if self.config.os_detection {
            if let Some(fingerprint) = self.os_detector.detect(target).await {
                result.os_fingerprint = Some(fingerprint);
            }
        }

        result.scan_duration_ms = start.elapsed().as_millis() as u64;

        info!(
            "Completed scan for {}: {} open ports",
            target,
            result. open_ports().count()
        );

        Ok(result)
    }

    async fn scan_port(&self, target: IpAddr, port: crate::port::Port) -> ScanResult<PortScanResult> {
        let status = if self.config.udp {
            self.udp_scanner.scan(target, port).await?
        } else {
            self.tcp_scanner.scan(target, port).await?
        };

        let service = if status == PortStatus::Open && self.config.service_detection {
            self.service_detector. detect(target, port).await
        } else {
            None
        };

        Ok(PortScanResult {
            port,
            status,
            service,
        })
    }
}