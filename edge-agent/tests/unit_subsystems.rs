#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::time::Instant;

use prost::Message;
use sovereign_edge_agent::aimd::{AimdConfig, AimdController};
use sovereign_edge_agent::dlp::{
    validate_aadhaar_verhoeff, validate_eu_iban_mod97, validate_us_ssn, DlpClassifier, VERHOEFF_INV,
};
use sovereign_edge_agent::error::AgentError;
use sovereign_edge_agent::identity::{
    build_attestation_transcript, generate_p256_csr, ATTEST_NONCE_LEN, ATTEST_TRANSCRIPT_PREFIX,
};
use sovereign_edge_agent::proto::sovereign::v1::{
    BackpressureLevel, DataClassification, TelemetryAck, TelemetryBatch, TelemetryEvent,
};
use sovereign_edge_agent::wal::{SegmentedWal, WalConfig, WAL_HEADER_LEN};
use sovereign_edge_agent::WAL_FRAME_MAGIC;

fn make_event(seq: u64, payload: &[u8]) -> TelemetryEvent {
    TelemetryEvent {
        event_id: format!("evt-{seq}"),
        sequence_no: seq,
        timestamp_unix_ns: 1_765_000_000_000_000_000 + seq as i64,
        source_region: "eu-central".to_string(),
        destination_region: "eu-central".to_string(),
        spiffe_id: "spiffe://sovereign-edge/region/eu-central/cluster/c1/node/eu-01".to_string(),
        node_id: "eu-01".to_string(),
        tenant_id: "tenant-alpha".to_string(),
        service_name: "edge-svc".to_string(),
        classification: DataClassification::SovereignStrict as i32,
        dlp_upgraded: false,
        dlp_findings: Vec::new(),
        payload: payload.to_vec(),
        attributes: Default::default(),
        trace_id: String::new(),
        span_id: String::new(),
    }
}

/// Computes the Verhoeff check digit for an 11-digit prefix so tests use mathematically genuine 12-digit Aadhaar numbers.
fn build_valid_verhoeff_12(prefix11: &[u8; 11]) -> String {
    const MULT: [[u8; 10]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
        [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
        [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
        [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
        [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
        [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
        [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
        [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
        [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    ];
    const PERM: [[u8; 10]; 8] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
        [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
        [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
        [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
        [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
        [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
        [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
    ];

    let mut c = 0u8;
    for (idx, &ch) in prefix11.iter().rev().enumerate() {
        let pos = idx + 1; // Position 0 is reserved for the check digit
        let d = ch - b'0';
        let p = PERM[pos % 8][d as usize];
        c = MULT[c as usize][p as usize];
    }
    let check = VERHOEFF_INV[c as usize];
    let mut s = String::from_utf8(prefix11.to_vec()).expect("ascii");
    s.push((b'0' + check) as char);
    s
}

#[test]
fn crash_safe_segmented_wal_recovery_corrupted_tail_truncation_and_compaction() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = WalConfig::new(temp_dir.path());
    cfg.max_segment_bytes = 350; // Force segment roll every 1-2 Zstd batches (~220B each)

    // Phase 1: Write 60 events across 6 batches (10 events each) and acknowledge up to seq 20
    {
        let mut wal = SegmentedWal::open(cfg.clone()).expect("open fresh WAL");
        for batch_idx in 0..6u64 {
            let mut batch: Vec<TelemetryEvent> = (1..=10u64)
                .map(|k| {
                    let seq = batch_idx * 10 + k;
                    make_event(seq, format!("payload-record-{seq:04}").as_bytes())
                })
                .collect();
            let (first, last) = wal.append_events(&mut batch).expect("append batch");
            assert_eq!(first, batch_idx * 10 + 1);
            assert_eq!(last, (batch_idx + 1) * 10);
        }
        assert!(
            wal.segment_count() >= 2,
            "expected multi-segment roll under 900-byte segment threshold"
        );

        // Commit gateway ACK watermark at seq 20 -> compactor unlinks acknowledged segments
        let removed = wal.commit_ack(20).expect("commit_ack 20");
        assert!(removed >= 1, "expected >=1 fully acked segment compacted");
        assert_eq!(wal.acked_seq_no(), 20);
        assert_eq!(wal.last_seq_no(), 60);
        wal.close().expect("explicit close before crash injection");
    }

    // Phase 2: Simulate SIGKILL mid-header torn tail write (append 19 partial bytes to highest segment)
    let tail_seg_path = {
        let mut segs: Vec<_> = fs::read_dir(temp_dir.path())
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("wal"))
            .collect();
        segs.sort();
        segs.pop().expect("at least one unacked segment exists")
    };
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&tail_seg_path)
            .expect("open tail for torn write");
        f.write_all(&[0x57, 0x56, 0x4F, 0x53, 0xAA, 0xBB, 0xCC, 0xDD, 0x01])
            .expect("write torn tail bytes");
        f.sync_data().expect("sync torn tail");
    }

    // Reopen and assert clean truncation of torn tail with 0 lost committed frames (21..=60)
    {
        let mut wal = SegmentedWal::open(cfg.clone()).expect("recover after torn header");
        let stats = wal.recovery_stats();
        assert_eq!(stats.truncated_corrupt_tail_frames, 1);
        assert_eq!(stats.acked_seq_no, 20);
        assert_eq!(stats.last_seq_no, 60);
        assert_eq!(stats.unacked_events_recovered, 40);
        wal.close().expect("close after torn header check");
    }

    // Phase 3: Simulate bit-rotted CRC32C frame at tail (full header + payload with corrupted CRC32C)
    {
        let mut bad_frame = Vec::with_capacity(WAL_HEADER_LEN + 16);
        bad_frame.extend_from_slice(&WAL_FRAME_MAGIC.to_le_bytes());
        bad_frame.extend_from_slice(&0xDEADBEEFu32.to_le_bytes()); // Invalid CRC32C
        bad_frame.extend_from_slice(&61u64.to_le_bytes());
        bad_frame.extend_from_slice(&123456789u64.to_le_bytes());
        bad_frame.push(0x01); // FLAG_ZSTD
        bad_frame.push(1); // Version 1
        bad_frame.extend_from_slice(&1u16.to_le_bytes());
        bad_frame.extend_from_slice(&16u32.to_le_bytes());
        bad_frame.extend_from_slice(&[0x42u8; 16]);

        let mut f = OpenOptions::new()
            .append(true)
            .open(&tail_seg_path)
            .expect("open tail for bad CRC write");
        f.write_all(&bad_frame).expect("write bad CRC frame");
        f.sync_data().expect("sync bad CRC frame");
    }

    // Reopen, verify corrupted CRC32C tail is truncated, append 10 new events (61..=70),
    // and drain ALL unacked events (21..=70) under varying AIMD window sizes (7, 16, 32)
    {
        let mut wal = SegmentedWal::open(cfg.clone()).expect("recover after bad CRC32C");
        assert_eq!(wal.recovery_stats().truncated_corrupt_tail_frames, 1);
        assert_eq!(wal.last_seq_no(), 60);

        let mut post_crash: Vec<TelemetryEvent> = (61..=70u64)
            .map(|seq| make_event(seq, format!("post-crash-{seq}").as_bytes()))
            .collect();
        let (f_seq, l_seq) = wal
            .append_events(&mut post_crash)
            .expect("append post-crash events");
        assert_eq!((f_seq, l_seq), (61, 70));

        let mut drained_seqs = Vec::new();
        let window_sizes = [7usize, 13, 16, 32];
        let mut step = 0usize;

        while let Some(batch) = wal
            .drain_next_batch(window_sizes[step % window_sizes.len()])
            .expect("drain_next_batch")
        {
            let decompressed =
                zstd::decode_all(batch.compressed_events.as_slice()).expect("zstd decode");
            assert_eq!(batch.crc32c, crc32c::crc32c(&batch.compressed_events));
            let inner = TelemetryBatch::decode(decompressed.as_slice()).expect("decode inner");
            for ev in inner.events {
                drained_seqs.push(ev.sequence_no);
            }
            wal.commit_ack(batch.last_seq_no).expect("commit_ack step");
            step += 1;
        }

        let expected: Vec<u64> = (21..=70).collect();
        assert_eq!(
            drained_seqs, expected,
            "WAL must recover and drain 21..=70 with 0 drops and strict ordering"
        );
        assert_eq!(wal.segment_count(), 0);
        assert_eq!(wal.total_disk_bytes(), 0);
        wal.close().expect("final close");
    }

    // Phase 4: Verify hard disk budget enforcement
    let mut tiny_budget_cfg = WalConfig::new(temp_dir.path());
    tiny_budget_cfg.max_disk_bytes = 64;
    let mut tiny_wal = SegmentedWal::open(tiny_budget_cfg).expect("open tiny budget WAL");
    let mut ev = [make_event(71, &[b'X'; 512])];
    let err = tiny_wal
        .append_events(&mut ev)
        .expect_err("must reject write exceeding max_disk_bytes");
    assert!(matches!(err, AgentError::WalDiskBudgetExceeded { .. }));
    tiny_wal.close().expect("close tiny WAL");
}

#[test]
fn inline_dlp_matrix_false_positive_resistance_and_throughput_benchmark() {
    let dlp = DlpClassifier::new();

    // 1. EU IBAN (Valid ISO 13616 Mod-97 vs Invalid Checksum)
    assert!(validate_eu_iban_mod97(b"DE89370400440532013000"));
    assert!(validate_eu_iban_mod97(b"FR76 3000 6000 0112 3456 7890 189"));
    assert!(!validate_eu_iban_mod97(b"DE00370400440532013000")); // Bad Mod-97

    let iban_hit = dlp.scan(
        b"customer wire transfer acct=DE89370400440532013000 eur=500",
        DataClassification::Public,
    );
    assert!(iban_hit.upgraded);
    assert_eq!(
        iban_hit.effective_classification,
        DataClassification::SovereignStrict
    );
    assert_eq!(iban_hit.findings[0].pattern_type, "EU_IBAN");
    assert!(!iban_hit.findings[0]
        .redacted_sample
        .contains("37040044053201"));

    let iban_bad = dlp.scan(
        b"customer wire transfer acct=DE00370400440532013000 eur=500",
        DataClassification::Public,
    );
    assert!(
        !iban_bad.upgraded,
        "invalid Mod-97 IBAN must not trigger false positive"
    );

    // 2. India UIDAI Aadhaar (Valid 12-digit Verhoeff vs Corrupted Check Digit)
    let valid_aadhaar = build_valid_verhoeff_12(b"23456789012");
    assert!(validate_aadhaar_verhoeff(valid_aadhaar.as_bytes()));

    let mut invalid_aadhaar_bytes = valid_aadhaar.clone().into_bytes();
    invalid_aadhaar_bytes[11] = if invalid_aadhaar_bytes[11] == b'9' {
        b'8'
    } else {
        invalid_aadhaar_bytes[11] + 1
    };
    assert!(!validate_aadhaar_verhoeff(&invalid_aadhaar_bytes));

    let aadhaar_hit = dlp.scan(
        format!("kyc uid={valid_aadhaar} verified=true").as_bytes(),
        DataClassification::Public,
    );
    assert!(aadhaar_hit.upgraded);
    assert_eq!(
        aadhaar_hit.effective_classification,
        DataClassification::SovereignStrict
    );
    assert_eq!(aadhaar_hit.findings[0].pattern_type, "IN_AADHAAR");

    let aadhaar_bad = dlp.scan(
        format!(
            "kyc uid={} verified=false",
            String::from_utf8_lossy(&invalid_aadhaar_bytes)
        )
        .as_bytes(),
        DataClassification::Public,
    );
    assert!(
        !aadhaar_bad.upgraded,
        "invalid Verhoeff Aadhaar must not trigger false positive"
    );

    // 3. India Income Tax PAN
    let pan_hit = dlp.scan(
        b"taxpayer pan=ABCPD1234F fy=2026",
        DataClassification::Public,
    );
    assert!(pan_hit.upgraded);
    assert_eq!(
        pan_hit.effective_classification,
        DataClassification::RestrictedPii
    );
    assert_eq!(pan_hit.findings[0].pattern_type, "IN_PAN");

    // 4. US Social Security Number (Valid vs SSA Excluded Ranges)
    assert!(validate_us_ssn(b"123-45-6789"));
    assert!(!validate_us_ssn(b"000-45-6789"));
    assert!(!validate_us_ssn(b"666-45-6789"));
    assert!(!validate_us_ssn(b"911-45-6789"));
    assert!(!validate_us_ssn(b"123-00-6789"));
    assert!(!validate_us_ssn(b"123-45-0000"));

    let ssn_hit = dlp.scan(b"employee ssn=123-45-6789", DataClassification::Public);
    assert!(ssn_hit.upgraded);
    assert_eq!(
        ssn_hit.effective_classification,
        DataClassification::RestrictedPii
    );

    let ssn_bad = dlp.scan(b"employee ssn=666-45-6789", DataClassification::Public);
    assert!(!ssn_bad.upgraded);

    // 5. Cloud / API Secrets & Private Key Headers
    for secret_payload in [
        &b"aws_key=AKIAIOSFODNN7EXAMPLE"[..],
        &b"token=ghp_1234567890abcdef1234567890abcdef1234"[..],
        &b"openai=sk-live-9876543210abcdefghijklmnopqrstuv"[..],
        &b"key=-----BEGIN EC PRIVATE KEY-----"[..],
    ] {
        let hit = dlp.scan(secret_payload, DataClassification::Public);
        assert!(hit.upgraded);
        assert_eq!(
            hit.effective_classification,
            DataClassification::SovereignStrict
        );
        assert_eq!(hit.findings[0].pattern_type, "API_CLOUD_SECRET");
    }

    // 6. Throughput Micro-Benchmark (100,000 mixed payloads)
    let corpus: Vec<&[u8]> = vec![
        b"service=checkout status=ok latency_ms=3 region=eu-central host=edge-node",
        b"cpu_usage_pct=42 mem_rss_mb=128 disk_avail_gb=94 net_rx_pkts=881",
        b"payment_wire iban=DE89370400440532013000 settlement=instant",
        b"audit_event actor=worker-a result=allow trace_id=abcdef",
    ];
    let iterations = 100_000usize;
    let mut total_bytes = 0usize;
    let mut upgraded_count = 0usize;

    let start = Instant::now();
    for i in 0..iterations {
        let sample = corpus[i % corpus.len()];
        total_bytes += sample.len();
        let res = dlp.scan(sample, DataClassification::Public);
        if res.upgraded {
            upgraded_count += 1;
        }
    }
    let elapsed = start.elapsed().as_secs_f64().max(1e-6);
    let events_per_sec = (iterations as f64) / elapsed;
    let mib_per_sec = (total_bytes as f64) / (1024.0 * 1024.0) / elapsed;

    assert_eq!(upgraded_count, iterations / 4);
    println!(
        "Inline DLP Pre-Classifier Throughput ({iterations} payloads, {:.2} MiB): {:.0} events/sec | {:.2} MiB/s",
        (total_bytes as f64) / (1024.0 * 1024.0),
        events_per_sec,
        mib_per_sec
    );
    assert!(
        events_per_sec > 20_000.0,
        "DLP scan speed {:.0} events/sec unexpectedly slow",
        events_per_sec
    );
}

#[test]
fn aimd_backpressure_state_machine_transitions() {
    let mut aimd = AimdController::new(AimdConfig {
        min_batch_size: 16,
        max_batch_size: 256,
        initial_batch_size: 64,
        additive_increase_step: 32,
        min_flush_interval_ms: 5,
        max_flush_interval_ms: 1_000,
        initial_flush_interval_ms: 20,
        base_reconnect_backoff_ms: 50,
        max_reconnect_backoff_ms: 1_000,
    });

    assert_eq!(aimd.batch_size(), 64);

    // NORMAL -> Additive Increase (64 -> 96 -> 128)
    aimd.on_ack(&TelemetryAck {
        backpressure: BackpressureLevel::Normal as i32,
        recommended_batch_size: 256,
        recommended_flush_interval_ms: 10,
        ..Default::default()
    });
    assert_eq!(aimd.batch_size(), 96);
    assert_eq!(aimd.flush_interval_ms(), 15);

    aimd.on_ack(&TelemetryAck {
        backpressure: BackpressureLevel::Normal as i32,
        recommended_batch_size: 256,
        recommended_flush_interval_ms: 10,
        ..Default::default()
    });
    assert_eq!(aimd.batch_size(), 128);
    assert_eq!(aimd.flush_interval_ms(), 10);

    // ELEVATED -> 0.75x Multiplicative Reduction (128 -> 96)
    aimd.on_ack(&TelemetryAck {
        backpressure: BackpressureLevel::Elevated as i32,
        recommended_batch_size: 128,
        recommended_flush_interval_ms: 50,
        ..Default::default()
    });
    assert_eq!(aimd.batch_size(), 96);
    assert!(aimd.flush_interval_ms() >= 50);

    // CONGESTED -> 0.5x Multiplicative Decrease (96 -> 48)
    aimd.on_ack(&TelemetryAck {
        backpressure: BackpressureLevel::Congested as i32,
        recommended_batch_size: 64,
        recommended_flush_interval_ms: 150,
        ..Default::default()
    });
    assert_eq!(aimd.batch_size(), 48);
    assert!(aimd.flush_interval_ms() >= 150);

    // SHED -> Hard Drop to Min Floor (16) + Holdoff (>= 250ms)
    aimd.on_ack(&TelemetryAck {
        backpressure: BackpressureLevel::Shed as i32,
        recommended_batch_size: 16,
        recommended_flush_interval_ms: 500,
        ..Default::default()
    });
    assert_eq!(aimd.batch_size(), 16);
    assert_eq!(aimd.flush_interval_ms(), 500);
    assert_eq!(aimd.shed_count(), 1);

    // Recovery back to NORMAL -> Additive Increase (16 -> 48)
    aimd.on_ack(&TelemetryAck {
        backpressure: BackpressureLevel::Normal as i32,
        recommended_batch_size: 256,
        recommended_flush_interval_ms: 10,
        ..Default::default()
    });
    assert_eq!(aimd.batch_size(), 48);

    // Disconnect exponential backoff with jitter
    let b1 = aimd.on_disconnect(10);
    let b2 = aimd.on_disconnect(10);
    assert!(b2 > b1, "reconnect backoff must grow exponentially");
}

#[test]
fn canonical_attestation_transcript_and_p256_csr_generation() {
    let (csr_der, pkcs8_der) = generate_p256_csr("eu-node-01").expect("generate CSR");
    assert!(!csr_der.is_empty());
    assert!(!pkcs8_der.is_empty());

    let nonce = [0xABu8; ATTEST_NONCE_LEN];
    let transcript =
        build_attestation_transcript("eu-node-01", "eu-central", "cluster-a", &nonce, &csr_der)
            .expect("build transcript");
    assert!(transcript.starts_with(ATTEST_TRANSCRIPT_PREFIX));
}
