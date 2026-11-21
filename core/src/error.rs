use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("Cryptographic error: {0}")]
    Crypto(String),

    #[error("Authentication verification failed: expected {expected}, got {actual}")]
    AuthMismatch { expected: String, actual: String },

    #[error("Token expired or invalid: {0}")]
    TokenExpired(String),

    #[error("Malformed packet or payload: {0}")]
    MalformedPayload(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("Network connection error: {0}")]
    Network(String),

    #[error("Firewall rule blocked connection: {0}")]
    FirewallBlocked(String),

    #[error("Storage error: {0}")]
    Storage(String),

    #[error("Rate limit exceeded: {0}")]
    RateLimited(String),
}

pub type Result<T> = std::result::Result<T, Error>;
