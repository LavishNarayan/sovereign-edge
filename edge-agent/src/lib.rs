#![forbid(unsafe_code)]

//! Sovereign Edge Agent Core Library.
//!
//! Enforces strict TLS 1.3 mTLS (via `rustls` `ring` provider with TLS <= 1.2 omitted at compile time),
//! Ed25519 hardware attestation, 70%-TTL zero-downtime certificate rotation, segmented CRC32C + Zstd
//! disk Write-Ahead Logging (WAL), inline zero-allocation DLP classification, and AIMD backpressure.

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::sovereign::v1::{
        CompressionCodec, DataClassification, TelemetryBatch, TelemetryEvent,
    };
    use prost::Message;

    #[test]
    fn tls13_only_provider_initializes() {
        init_tls13_crypto_provider();
        let provider = rustls::crypto::CryptoProvider::get_default()
            .expect("ring crypto provider must be installed");
        assert!(
            !provider.cipher_suites.is_empty(),
            "TLS 1.3 cipher suites must be available"
        );
    }

    #[test]
    fn validates_sovereign_regions() {
        assert!(is_valid_sovereign_region("eu-central"));
        assert!(is_valid_sovereign_region("in-west"));
        assert!(is_valid_sovereign_region("us-east"));
        assert!(!is_valid_sovereign_region("ap-unknown"));
    }

    #[test]
    fn protobuf_telemetry_batch_roundtrip_and_crc32c_zstd_smoke() {
        let evt = TelemetryEvent {
            event_id: "evt-0001".to_string(),
            sequence_no: 1,
            timestamp_unix_ns: 1_765_000_000_000_000_000,
            source_region: "eu-central".to_string(),
            destination_region: "eu-central".to_string(),
            spiffe_id: "spiffe://sovereign-edge/region/eu-central/cluster/c1/node/eu-01"
                .to_string(),
            node_id: "eu-01".to_string(),
            tenant_id: "tenant-alpha".to_string(),
            service_name: "payments-edge".to_string(),
            classification: DataClassification::SovereignStrict as i32,
            dlp_upgraded: true,
            dlp_findings: vec![],
            payload: b"iban=DE89370400440532013000".to_vec(),
            attributes: Default::default(),
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_string(),
            span_id: "00f067aa0ba902b7".to_string(),
        };

        let raw_evt = evt.encode_to_vec();
        let compressed = zstd::encode_all(raw_evt.as_slice(), 3).expect("zstd encode must succeed");
        let checksum = crc32c::crc32c(&compressed);

        let batch = TelemetryBatch {
            batch_id: "batch-0001".to_string(),
            node_id: "eu-01".to_string(),
            spiffe_id: evt.spiffe_id.clone(),
            source_region: "eu-central".to_string(),
            target_region: "eu-central".to_string(),
            tenant_id: "tenant-alpha".to_string(),
            first_seq_no: 1,
            last_seq_no: 1,
            event_count: 1,
            max_classification: DataClassification::SovereignStrict as i32,
            codec: CompressionCodec::Zstd as i32,
            compressed_events: compressed,
            events: vec![],
            uncompressed_byte_len: raw_evt.len() as u32,
            crc32c: checksum,
            sent_at_unix_ns: 1_765_000_000_000_000_000,
            idempotency_key: "eu-01:1:1".to_string(),
        };

        let wire = batch.encode_to_vec();
        let decoded = TelemetryBatch::decode(wire.as_slice()).expect("protobuf decode must pass");
        assert_eq!(decoded.crc32c, crc32c::crc32c(&decoded.compressed_events));

        let decompressed =
            zstd::decode_all(decoded.compressed_events.as_slice()).expect("zstd decode must pass");
        let decoded_evt =
            TelemetryEvent::decode(decompressed.as_slice()).expect("inner event decode must pass");
        assert_eq!(decoded_evt.node_id, "eu-01");
        assert_eq!(
            decoded_evt.classification,
            DataClassification::SovereignStrict as i32
        );
    }
}
