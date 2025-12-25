// Port number handling and range parsing
// Provides type-safe port representation and flexible range specification

use crate::error::{ScanError, ScanResult};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::ops::RangeInclusive;

// Type-safe wrapper around port numbers
// Ensures ports are handled consistently throughout the codebase
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
pub struct Port(u16);

impl Port {
    // Creates a new Port from a raw port number
    pub fn new(port: u16) -> Self {
        Self(port)
    }

    // Returns the underlying port number
    pub fn value(&self) -> u16 {
        self.0
    }
}

// Display implementation for pretty printing port numbers
impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

// Represents a collection of port ranges to scan
// Supports parsing strings like "80,443,8000-9000"
#[derive(Debug, Clone)]
pub struct PortRange {
    ranges: Vec<RangeInclusive<u16>>,
}

impl PortRange {
    // Parses a port specification string into PortRange
    // Format: comma-separated ports or ranges (e.g., "22,80-443,8080")
    pub fn parse(spec: &str) -> ScanResult<Self> {
        let mut ranges = Vec::new();

        for part in spec.split(',') {
            // Handle range notation (e.g., "80-443")
            if let Some((start, end)) = part.split_once('-') {
                let start:  u16 = start
                    .trim()
                    .parse()
                    .map_err(|_| ScanError:: PortRangeError(part.to_string()))?;
                let end: u16 = end
                    .trim()
                    .parse()
                    .map_err(|_| ScanError::PortRangeError(part.to_string()))?;

                // Validate that range is in correct order
                if start > end {
                    return Err(ScanError::PortRangeError(format!(
                        "Invalid range: {}-{}",
                        start, end
                    )));
                }
                ranges.push(start..=end);
            } else {
                // Handle single port specification
                let port: u16 = part
                    .trim()
                    .parse()
                    .map_err(|_| ScanError::PortRangeError(part.to_string()))?;
                ranges.push(port..=port);
            }
        }

        Ok(Self { ranges })
    }

    // Returns an iterator over all ports in this range
    pub fn iter(&self) -> impl Iterator<Item = Port> + '_ {
        self.ranges
            .iter()
            .flat_map(|range| range.clone())
            .map(Port::new)
    }

    // Calculates total number of ports in all ranges
    pub fn len(&self) -> usize {
        self.ranges.iter().map(|r| (r.end() - r.start() + 1) as usize).sum()
    }
}