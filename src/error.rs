use thiserror:: Error;

#[derive( Error, Debug)]
pub enum ScanError {
    #[error("Network operation failed: {0}")]
    NetworkError(#[from] std::io::Error),

    #[error("invalid target specification: {0}")]
    InvalidTarget(String),

    #[error("Port range error: {0}")]
    PortRangeError(String),

    #[error("DNS resolution failed for {0}:")]
    DnsError(String),

    #[error("Timeout exceeded")]
    Timeout,
    
    #[error("Rate limit exceeded")]
    RateLimitExceeded,

    #[error("Serialization error: {0}")]
    SerializationError(#[from] serde_json::Error),
}

pub type ScanResult<T> = Result<T, ScanError>;

