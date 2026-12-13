#![forbid(unsafe_code)]

//! Sovereign Edge Agent Core Library.
//!
//! Enforces strict TLS 1.3 mTLS (via `rustls` `ring` provider with TLS <= 1.2 omitted at compile time),
//! Ed25519 hardware attestation, 70%-TTL zero-downtime certificate rotation, segmented CRC32C + Zstd
//! disk Write-Ahead Logging (WAL), inline allocation-minimal DLP classification, and AIMD backpressure.

pub mod aimd;
pub mod dlp;
pub mod error;
pub mod identity;
pub mod streamer;
pub mod tls;
pub mod wal;

pub mod proto {
    pub mod sovereign {
        pub mod v1 {
            #![allow(clippy::all)]
            tonic::include_proto!("sovereign.v1");
        }
    }
}

/// Supported sovereign jurisdictions enforced at compile and runtime boundaries.
pub const SUPPORTED_REGIONS: &[&str] = &["eu-central", "in-west", "us-east"];

/// Magic header bytes ("SOVW") for segmented WAL frames (`0x534F5657`).
pub const WAL_FRAME_MAGIC: u32 = 0x534F_5657;

/// Installs the `ring` cryptographic provider for `rustls` (TLS 1.3 only).
///
/// `ring` is intentionally selected for deterministic cross-platform builds without CMake/NASM.
#[allow(deprecated)]
pub fn init_tls13_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Validates that a region identifier belongs to a configured sovereign boundary.
pub fn is_valid_sovereign_region(region: &str) -> bool {
    SUPPORTED_REGIONS.contains(&region)
}
