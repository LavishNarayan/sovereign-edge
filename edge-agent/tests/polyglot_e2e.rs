#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap};
use std::env;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde::Deserialize;
use sovereign_edge_agent::proto::sovereign::v1::DataClassification;
use sovereign_edge_agent::streamer::{EdgeAgent, EdgeAgentConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Deserialize)]
struct DevstackReady {
    region: String,
    control_plane_addr: String,
    gateway_addr: String,
    admin_http_url: String,
}

#[derive(Debug, Deserialize)]
struct InspectedEvent {
    #[allow(dead_code)]
    event_id: String,
    sequence_no: u64,
    #[allow(dead_code)]
    node_id: String,
    #[allow(dead_code)]
    tenant_id: String,
    classification: i32,
    dlp_upgraded: bool,
}

#[derive(Debug, Deserialize)]
struct InspectionResponse {
    envelope_count: usize,
    events: Vec<InspectedEvent>,
    active_cert_serial: String,
    node_trust_state: String,
    gateway_running: bool,
}

struct GoDevstackProcess {
    child: Child,
    ready: DevstackReady,
    _bin_dir: Option<tempfile::TempDir>,
}

impl GoDevstackProcess {
    fn spawn(leaf_ttl: &str) -> Self {
        let (bin_path, temp_bin_dir) = resolve_or_build_devstack_binary();

        let mut child = Command::new(&bin_path)
            .args(["--region=eu-central", &format!("--leaf-ttl={leaf_ttl}")])
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap_or_else(|e| panic!("failed to spawn {}: {e}", bin_path.display()));

        let stdout = child.stdout.take().expect("child stdout piped");
        let mut reader = BufReader::new(stdout);
        let mut first_line = String::new();
        reader
            .read_line(&mut first_line)
            .expect("read readiness JSON from sovereign-devstack");

        let ready: DevstackReady = serde_json::from_str(first_line.trim()).unwrap_or_else(|e| {
            panic!("invalid readiness JSON from sovereign-devstack ('{first_line}'): {e}")
        });

        // Drain remaining stdout asynchronously so pipe never blocks
        std::thread::spawn(move || {
            let mut sink = String::new();
            while reader.read_line(&mut sink).unwrap_or(0) > 0 {
                sink.clear();
            }
        });

        Self {
            child,
            ready,
            _bin_dir: temp_bin_dir,
        }
    }
}

impl Drop for GoDevstackProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn resolve_or_build_devstack_binary() -> (PathBuf, Option<tempfile::TempDir>) {
    if let Ok(prebuilt) = env::var("SOVEREIGN_DEVSTACK_BIN") {
        let p = PathBuf::from(prebuilt);
        if p.exists() {
            return (p, None);
        }
    }

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repo root");
    let tmp_dir = tempfile::tempdir().expect("tempdir for devstack bin");
    let exe_name = if cfg!(windows) {
        "sovereign-devstack.exe"
    } else {
        "sovereign-devstack"
    };
    let out_bin = tmp_dir.path().join(exe_name);

    // Discover go binary even if running from an IDE shell without updated user PATH
    let mut go_cmd = PathBuf::from("go");
    if cfg!(windows) {
        if let Ok(profile) = env::var("USERPROFILE") {
            let candidate = PathBuf::from(profile)
                .join(".local")
                .join("toolchains")
                .join("go")
                .join("bin")
                .join("go.exe");
            if candidate.exists() {
                go_cmd = candidate;
            }
        }
    }

    let status = Command::new(&go_cmd)
        .current_dir(repo_root)
        .arg("build")
        .arg("-o")
        .arg(&out_bin)
        .arg("./cmd/sovereign-devstack")
        .status()
        .expect("invoke go build ./cmd/sovereign-devstack");
    assert!(status.success(), "go build ./cmd/sovereign-devstack failed");

    (out_bin, Some(tmp_dir))
}

async fn simple_http_request(base_url: &str, method: &str, path: &str) -> String {
    let host_port = base_url
        .trim_start_matches("http://")
        .trim_end_matches('/');
    let mut stream = TcpStream::connect(host_port)
        .await
        .expect("connect devstack admin HTTP");
    // Use HTTP/1.0 so Go's net/http writes raw unchunked JSON followed by EOF (no Transfer-Encoding: chunked framing)
    let req = format!("{method} {path} HTTP/1.0\r\nHost: {host_port}\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .expect("write HTTP request");

    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .await
        .expect("read HTTP response");
    let text = String::from_utf8_lossy(&resp);
    let (headers, body) = text
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("malformed HTTP response: {text}"));
    assert!(
        headers.contains("200 OK"),
        "HTTP {method} {path} failed: {headers} | {body}"
    );
    body.to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_polyglot_rust_edge_agent_to_go_control_plane_and_tls13_gateway_e2e() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info")
        .with_test_writer()
        .try_init();
    // Boot real Go Raft Control Plane + Go eu-central TLS 1.3 mTLS Boundary Gateway with 2s leaf TTL
    // (70% TTL = 1.4s -> exercises live mid-stream mTLS rotation + make-before-break cutover!)
    let devstack = GoDevstackProcess::spawn("2s");
    assert_eq!(devstack.ready.region, "eu-central");

    let wal_temp = tempfile::tempdir().expect("tempdir for Rust agent WAL");
    let mut cfg = EdgeAgentConfig::new(
        "rust-eu-01",
        "eu-central",
        &devstack.ready.control_plane_addr,
        &devstack.ready.gateway_addr,
        wal_temp.path(),
    );
    cfg.tenant_id = "tenant-polyglot-eu".to_string();
    cfg.aimd_config.base_reconnect_backoff_ms = 30;
    cfg.aimd_config.max_reconnect_backoff_ms = 250;

    // 1. Ed25519 Attestation + SPIFFE Leaf Cert & GeoClaimToken Bootstrap
    let agent = EdgeAgent::start(cfg)
        .await
        .expect("Rust EdgeAgent bootstrap attestation against Go Control Plane");

    let initial_creds = agent.identity().current_credentials();
    assert_eq!(
        initial_creds.spiffe_id,
        "spiffe://sovereign-edge/region/eu-central/cluster/cluster-edge/node/rust-eu-01"
    );
    let initial_serial = initial_creds.cert_serial_hex.clone();

    // 2. Stream Phase A (Events 1..=40) with inline DLP upgrading EU IBANs & AWS secrets from PUBLIC -> SOVEREIGN_STRICT
    for i in 1..=40u64 {
        let payload = if i % 5 == 0 {
            format!("wire_event={i} iban=DE89370400440532013000").into_bytes()
        } else if i % 7 == 0 {
            format!("secret_leak={i} key=AKIAIOSFODNN7EXAMPLE").into_bytes()
        } else {
            format!("normal_metric={i} status=healthy").into_bytes()
        };
        let seq = agent
            .ingest_payload(DataClassification::Public, payload, HashMap::new())
            .await
            .expect("ingest Phase A");
        assert_eq!(seq, i);
    }
    agent
        .wait_until_acked(40, Duration::from_secs(10))
        .await
        .expect("Gateway must ACK events 1..=40 over TLS 1.3 mTLS");

    // 3. Stream Phase B (Events 41..=80) across >1.6s to trigger live 70%-TTL mTLS rotation & make-before-break cutover
    for i in 41..=80u64 {
        tokio::time::sleep(Duration::from_millis(45)).await;
        let seq = agent
            .ingest_payload(
                DataClassification::Public,
                format!("rotation_window_evt={i} iban=FR7630006000011234567890189").into_bytes(),
                HashMap::new(),
            )
            .await
            .expect("ingest Phase B during cert rotation");
        assert_eq!(seq, i);
    }
    agent
        .wait_until_acked(80, Duration::from_secs(10))
        .await
        .expect("Gateway must ACK events 41..=80 across live cert rotation");

    let rotated_creds = agent.identity().current_credentials();
    assert!(
        agent.stats().cert_rotations >= 1,
        "expected >=1 automatic 70%-TTL certificate rotation"
    );
    assert_ne!(
        rotated_creds.cert_serial_hex, initial_serial,
        "rotated leaf certificate serial must differ from initial serial"
    );

    // 4. Kill/Stop Go Boundary Gateway Mid-Stream & Buffer 120 Events (81..=200) into Disk WAL!
    let _ = simple_http_request(&devstack.ready.admin_http_url, "POST", "/gateway/stop").await;

    let stopped_json = simple_http_request(
        &devstack.ready.admin_http_url,
        "GET",
        "/inspected-events?node_id=rust-eu-01",
    )
    .await;
    let stopped_state: InspectionResponse =
        serde_json::from_str(&stopped_json).expect("parse inspection while stopped");
    assert!(!stopped_state.gateway_running);

    for i in 81..=200u64 {
        let seq = agent
            .ingest_payload(
                DataClassification::Public,
                format!("blackout_buffered_evt={i} pan=ABCPD1234F").into_bytes(),
                HashMap::new(),
            )
            .await
            .expect("ingest into disk WAL during Gateway blackout");
        assert_eq!(seq, i);
    }
    assert!(
        agent.stats().buffered_wal_events >= 100,
        "events must accumulate safely in disk WAL while Gateway is offline"
    );

    // 5. Heal/Restart Go Boundary Gateway & Prove 100% In-Order Delivery with 0 Dropped Events!
    let _ = simple_http_request(&devstack.ready.admin_http_url, "POST", "/gateway/start").await;

    agent
        .wait_until_acked(200, Duration::from_secs(15))
        .await
        .expect("Rust agent must reconnect and drain all 200 WAL events upon Gateway heal");

    let final_stats = agent.stats();
    assert_eq!(final_stats.acked_seq_no, 200);
    assert_eq!(final_stats.buffered_wal_events, 0);

    let final_json = simple_http_request(
        &devstack.ready.admin_http_url,
        "GET",
        "/inspected-events?node_id=rust-eu-01",
    )
    .await;
    let inspected: InspectionResponse =
        serde_json::from_str(&final_json).expect("parse final decrypted inspection");

    assert!(inspected.gateway_running);
    assert!(inspected.envelope_count > 0);
    assert_eq!(inspected.node_trust_state, "NODE_TRUST_STATE_ACTIVE");
    assert_ne!(inspected.active_cert_serial, initial_serial);

    // Verify 100% of sequence numbers 1..=200 arrived strictly monotonically per envelope with 0 drops!
    let mut prev_seq = 0u64;
    let mut unique_seqs = BTreeSet::new();
    let mut upgraded_on_wire = 0usize;

    for ev in &inspected.events {
        assert!(
            ev.sequence_no > prev_seq,
            "out-of-order or duplicate event delivered to RegionalKMS sink: seq {} after {}",
            ev.sequence_no,
            prev_seq
        );
        prev_seq = ev.sequence_no;
        unique_seqs.insert(ev.sequence_no);
        if ev.dlp_upgraded {
            upgraded_on_wire += 1;
            assert!(ev.classification >= DataClassification::RestrictedPii as i32);
        }
    }

    let expected_seqs: BTreeSet<u64> = (1..=200).collect();
    assert_eq!(
        unique_seqs, expected_seqs,
        "expected 0 dropped events across cert rotation + Gateway kill/heal (got {} of 200)",
        unique_seqs.len()
    );
    assert!(
        upgraded_on_wire >= 160,
        "expected DLP-upgraded events to preserve elevated classification in Go RegionalKMS envelopes"
    );

    println!(
        "Polyglot E2E Verified: 200/200 events decrypted in order | envelopes={} | rotations={} | cutovers={} | reconnects={} | dlp_upgraded={}",
        inspected.envelope_count,
        final_stats.cert_rotations,
        final_stats.stream_cutovers,
        final_stats.reconnects,
        upgraded_on_wire
    );

    // Clean teardown before TempDir drops on Windows
    agent.shutdown().await.expect("clean agent shutdown");
    let _ = simple_http_request(&devstack.ready.admin_http_url, "POST", "/shutdown").await;
}
