use thiserror::Error;

/// Unified error hierarchy across Sovereign Edge Agent subsystems.
#[derive(Debug, Error)]
pub enum AgentError {
    #[error("invalid sovereign configuration: {0}")]
    Config(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TLS 1.3 configuration error: {0}")]
    Tls(#[from] rustls::Error),

    #[error("X.509 / CSR generation error: {0}")]
    CertGen(#[from] rcgen::Error),

    #[error("gRPC transport error: {0}")]
    Transport(#[from] tonic::transport::Error),

    #[error("gRPC status error ({code}): {message}")]
    Rpc {
        code: tonic::Code,
        message: String,
    },

    #[error("Protobuf decode error: {0}")]
    ProtoDecode(#[from] prost::DecodeError),

    #[error("WAL storage error: {0}")]
    Wal(String),

    #[error("WAL disk budget exceeded ({current_bytes} + {incoming_bytes} > {max_bytes} bytes)")]
    WalDiskBudgetExceeded {
        current_bytes: u64,
        incoming_bytes: u64,
        max_bytes: u64,
    },

    #[error("identity attestation or renewal error: {0}")]
    Identity(String),
}

impl From<tonic::Status> for AgentError {
    fn from(status: tonic::Status) -> Self {
        Self::Rpc {
            code: status.code(),
            message: status.message().to_string(),
        }
    }
}
