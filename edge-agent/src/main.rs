#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::env;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use sovereign_edge_agent::aimd::{AimdConfig, AimdController};
use sovereign_edge_agent::dlp::DlpClassifier;
use sovereign_edge_agent::proto::sovereign::v1::{
    BackpressureLevel, DataClassification, TelemetryAck, TelemetryEvent,
};
use sovereign_edge_agent::streamer::{EdgeAgent, EdgeAgentConfig};
use sovereign_edge_agent::wal::{SegmentedWal, WalConfig};
use sovereign_edge_agent::{init_tls13_crypto_provider, is_valid_sovereign_region};
use tracing::info;

#[derive(Debug)]
struct CliArgs {
    region: String,
    node_id: String,
    control_plane: String,
    gateway: String,
    wal_dir: PathBuf,
    self_check: bool,
    bench: bool,
    emit_count: u64,
    emit_interval_ms: u64,
    drain_and_exit: bool,
}

impl CliArgs {
    fn parse() -> Result<Self, String> {
        let mut region =
            env::var("SOVEREIGN_REGION").unwrap_or_else(|_| "eu-central".to_string());
        let mut node_id =
            env::var("SOVEREIGN_NODE_ID").unwrap_or_else(|_| "eu-edge-01".to_string());
        let mut control_plane = env::var("SOVEREIGN_CONTROL_PLANE_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:18000".to_string());
        let mut gateway =
            env::var("SOVEREIGN_GATEWAY_ADDR").unwrap_or_else(|_| "127.0.0.1:19443".to_string());
        let mut wal_dir = env::var("SOVEREIGN_WAL_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| env::temp_dir().join("sovereign-edge-wal"));
        let mut self_check = false;
        let mut bench = false;
        let mut emit_count: u64 = env::var("SOVEREIGN_EMIT_COUNT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut emit_interval_ms: Option<u64> = env::var("SOVEREIGN_EMIT_INTERVAL_MS")
            .ok()
            .and_then(|v| v.parse().ok());
        let mut drain_and_exit = env::var("SOVEREIGN_DRAIN_AND_EXIT")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

        let args: Vec<String> = env::args().skip(1).collect();
        let mut idx = 0;
        while idx < args.len() {
            match args[idx].as_str() {
                "--self-check" => {
                    self_check = true;
                    idx += 1;
                }
                "--bench" => {
                    bench = true;
                    idx += 1;
                }
                "--drain-and-exit" => {
                    drain_and_exit = true;
                    idx += 1;
                }
                "--region" => {
                    idx += 1;
                    region = args.get(idx).ok_or("--region requires a value")?.clone();
                    idx += 1;
                }
                "--node-id" => {
                    idx += 1;
                    node_id = args.get(idx).ok_or("--node-id requires a value")?.clone();
                    idx += 1;
                }
                "--control-plane" => {
                    idx += 1;
                    control_plane = args
                        .get(idx)
                        .ok_or("--control-plane requires a value")?
                        .clone();
                    idx += 1;
                }
                "--gateway" => {
                    idx += 1;
                    gateway = args.get(idx).ok_or("--gateway requires a value")?.clone();
                    idx += 1;
                }
                "--wal-dir" => {
                    idx += 1;
                    wal_dir = PathBuf::from(args.get(idx).ok_or("--wal-dir requires a value")?);
                    idx += 1;
                }
                "--emit-count" => {
                    idx += 1;
                    let raw = args.get(idx).ok_or("--emit-count requires a u64")?;
                    emit_count = raw
                        .parse::<u64>()
                        .map_err(|e| format!("invalid --emit-count '{raw}': {e}"))?;
                    idx += 1;
                }
                "--emit-interval-ms" => {
                    idx += 1;
                    let raw = args.get(idx).ok_or("--emit-interval-ms requires a u64")?;
                    let parsed = raw
                        .parse::<u64>()
                        .map_err(|e| format!("invalid --emit-interval-ms '{raw}': {e}"))?;
                    emit_interval_ms = Some(parsed);
                    idx += 1;
                }
                other => {
                    return Err(format!("unknown CLI flag: {other}"));
                }
            }
        }

        if !is_valid_sovereign_region(&region) {
            return Err(format!("unsupported --region '{region}'"));
        }

        let resolved_interval = emit_interval_ms.unwrap_or(if emit_count > 0 { 10 } else { 1500 });

        Ok(Self {
            region,
            node_id,
            control_plane,
            gateway,
            wal_dir,
            self_check,
            bench,
            emit_count,
            emit_interval_ms: resolved_interval,
            drain_and_exit,
        })
    }
}

fn run_self_check(cli: &CliArgs) -> Result<(), String> {
    init_tls13_crypto_provider();

    // 1. Verify DLP inline classifier
    let dlp = DlpClassifier::new();
    let iban_res = dlp.scan(
        b"transfer iban=DE89370400440532013000",
        DataClassification::Public,
    );
    if !iban_res.upgraded || iban_res.effective_classification != DataClassification::SovereignStrict
    {
        return Err("DLP self-check failed to upgrade EU IBAN to SOVEREIGN_STRICT".to_string());
    }

    // 2. Verify segmented CRC32C+Zstd WAL write, reopen, and drain
    let tmp_dir = env::temp_dir().join(format!("sovereign-selfcheck-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    {
        let mut wal =
            SegmentedWal::open(WalConfig::new(&tmp_dir)).map_err(|e| format!("WAL open: {e}"))?;
        let mut ev = [TelemetryEvent {
            event_id: "selfcheck-1".to_string(),
            sequence_no: 1,
            source_region: cli.region.clone(),
            classification: DataClassification::SovereignStrict as i32,
            payload: b"ok".to_vec(),
            ..Default::default()
        }];
        wal.append_events(&mut ev)
            .map_err(|e| format!("WAL append: {e}"))?;
        wal.close().map_err(|e| format!("WAL close: {e}"))?;
    }
    {
        let mut reopened = SegmentedWal::open(WalConfig::new(&tmp_dir))
            .map_err(|e| format!("WAL reopen: {e}"))?;
        let batch = reopened
            .drain_next_batch(16)
            .map_err(|e| format!("WAL drain: {e}"))?
            .ok_or("WAL drain returned empty batch")?;
        if batch.first_seq_no != 1 || batch.last_seq_no != 1 {
            return Err("WAL self-check sequence mismatch".to_string());
        }
        reopened
            .commit_ack(1)
            .map_err(|e| format!("WAL commit_ack: {e}"))?;
        reopened.close().map_err(|e| format!("WAL close 2: {e}"))?;
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // 3. Verify AIMD controller state transitions
    let mut aimd = AimdController::new(AimdConfig::default());
    let init_bs = aimd.batch_size();
    aimd.on_ack(&TelemetryAck {
        backpressure: BackpressureLevel::Normal as i32,
        ..Default::default()
    });
    if aimd.batch_size() <= init_bs {
        return Err("AIMD additive increase failed".to_string());
    }
    aimd.on_ack(&TelemetryAck {
        backpressure: BackpressureLevel::Shed as i32,
        ..Default::default()
    });
    if aimd.batch_size() != 16 {
        return Err("AIMD shed floor transition failed".to_string());
    }

    println!(
        "sovereign-edge-agent self-check OK region={} node_id={} tls=1.3-only wal=crc32c+zstd dlp=active aimd=active",
        cli.region, cli.node_id
    );
    Ok(())
}

fn run_release_benchmarks() -> Result<(), String> {
    init_tls13_crypto_provider();
    let dlp = DlpClassifier::new();

    // 1. Inline Sovereign DLP Pre-Classifier Benchmark (500,000 mixed regional telemetry payloads)
    let samples: [&[u8]; 5] = [
        b"svc=sepa-settlement account_iban=DE89370400440532013000 amount=4200.00",
        b"svc=kyc-india aadhaar=499118665246 pan_card=ABCDE1234F status=verified",
        b"svc=payroll-us taxpayer_ssn=123-45-6789 dept=federal-cloud",
        b"svc=ci-runner token=AKIAIOSFODNN7EXAMPLE region=eu-central",
        b"svc=gateway-edge metric=cpu_utilization_pct value=41.8 host=edge-node-07",
    ];
    let dlp_iters: usize = 500_000;
    let mut total_bytes: usize = 0;
    let mut upgraded_count: usize = 0;

    let t_dlp = Instant::now();
    for i in 0..dlp_iters {
        let payload = samples[i % samples.len()];
        total_bytes += payload.len();
        let res = dlp.scan(payload, DataClassification::Public);
        if res.upgraded {
            upgraded_count += 1;
        }
    }
    let dlp_secs = t_dlp.elapsed().as_secs_f64().max(1e-6);
    let dlp_ev_per_sec = (dlp_iters as f64) / dlp_secs;
    let dlp_mib_per_sec = (total_bytes as f64 / (1024.0 * 1024.0)) / dlp_secs;

    // 2. Crash-Safe Segmented CRC32C + Zstd Disk WAL Append & Recovery Drain Benchmark (100,000 events)
    let wal_dir = env::temp_dir().join(format!("sovereign-rust-bench-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&wal_dir);

    let batch_count: u64 = 400;
    let batch_size: u64 = 250;
    let total_wal_events = batch_count * batch_size;
    let payload_template =
        b"sovereign_edge_telemetry_frame_payload_region=eu-central_seq_ok_1234567890".to_vec();
    let approx_raw_bytes = (total_wal_events as usize) * (payload_template.len() + 48);

    let t_append = Instant::now();
    {
        let mut cfg = WalConfig::new(&wal_dir);
        cfg.max_segment_bytes = 16 * 1024 * 1024;
        cfg.max_disk_bytes = 128 * 1024 * 1024;
        let mut wal = SegmentedWal::open(cfg).map_err(|e| format!("bench WAL open: {e}"))?;
        let mut seq: u64 = 1;
        for _ in 0..batch_count {
            let mut batch = Vec::with_capacity(batch_size as usize);
            for _ in 0..batch_size {
                batch.push(TelemetryEvent {
                    event_id: format!("b-{seq}"),
                    sequence_no: seq,
                    source_region: "eu-central".to_string(),
                    destination_region: "eu-central".to_string(),
                    classification: DataClassification::RestrictedPii as i32,
                    payload: payload_template.clone(),
                    ..Default::default()
                });
                seq += 1;
            }
            wal.append_events(&mut batch)
                .map_err(|e| format!("bench WAL append: {e}"))?;
        }
        wal.close().map_err(|e| format!("bench WAL close: {e}"))?;
    }
    let append_secs = t_append.elapsed().as_secs_f64().max(1e-6);
    let wal_append_ev_sec = (total_wal_events as f64) / append_secs;
    let wal_append_mib_sec = (approx_raw_bytes as f64 / (1024.0 * 1024.0)) / append_secs;

    let t_recover = Instant::now();
    let mut drained_events: u64 = 0;
    {
        let mut cfg = WalConfig::new(&wal_dir);
        cfg.max_segment_bytes = 16 * 1024 * 1024;
        cfg.max_disk_bytes = 128 * 1024 * 1024;
        let mut reopened = SegmentedWal::open(cfg).map_err(|e| format!("bench WAL reopen: {e}"))?;
        while let Some(frame) = reopened
            .drain_next_batch(512)
            .map_err(|e| format!("bench WAL drain: {e}"))?
        {
            drained_events += frame.events.len() as u64;
            reopened
                .commit_ack(frame.last_seq_no)
                .map_err(|e| format!("bench WAL ack: {e}"))?;
        }
        reopened
            .close()
            .map_err(|e| format!("bench WAL close 2: {e}"))?;
    }
    let recover_secs = t_recover.elapsed().as_secs_f64().max(1e-6);
    let _ = std::fs::remove_dir_all(&wal_dir);

    if drained_events != total_wal_events {
        return Err(format!(
            "WAL bench drained {drained_events} events, expected {total_wal_events}"
        ));
    }
    let wal_drain_ev_sec = (drained_events as f64) / recover_secs;
    let wal_drain_mib_sec = (approx_raw_bytes as f64 / (1024.0 * 1024.0)) / recover_secs;

    println!(
        "{{\"dlp_iters\":{dlp_iters},\"dlp_upgraded\":{upgraded_count},\"dlp_events_per_sec\":{dlp_ev_per_sec:.1},\"dlp_mib_per_sec\":{dlp_mib_per_sec:.2},\"wal_events\":{total_wal_events},\"wal_append_events_per_sec\":{wal_append_ev_sec:.1},\"wal_append_mib_per_sec\":{wal_append_mib_sec:.2},\"wal_recover_drain_events_per_sec\":{wal_drain_ev_sec:.1},\"wal_recover_drain_mib_per_sec\":{wal_drain_mib_sec:.2}}}"
    );
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = match CliArgs::parse() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("CLI argument error: {err}");
            return ExitCode::from(2);
        }
    };

    if cli.self_check {
        return match run_self_check(&cli) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("self-check failed: {err}");
                ExitCode::from(1);
            }
        };
    }

    if cli.bench {
        return match run_release_benchmarks() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("benchmark failed: {err}");
                ExitCode::from(1);
            }
        };
    }

    let cfg = EdgeAgentConfig::new(
        cli.node_id.clone(),
        cli.region.clone(),
        cli.control_plane.clone(),
        cli.gateway.clone(),
        cli.wal_dir.clone(),
    );

    let agent = match EdgeAgent::start(cfg).await {
        Ok(a) => a,
        Err(err) => {
            eprintln!("failed to start Sovereign Edge Agent: {err}");
            return ExitCode::from(1);
        }
    };

    info!(
        node_id = %cli.node_id,
        region = %cli.region,
        gateway = %cli.gateway,
        "Sovereign Edge Agent active; streaming telemetry over TLS 1.3 mTLS"
    );

    if cli.emit_count > 0 {
        for i in 1..=cli.emit_count {
            let payload =
                format!("edge_telemetry_idx={i} iban=DE89370400440532013000").into_bytes();
            match agent
                .ingest_payload(DataClassification::Public, payload, HashMap::new())
                .await
            {
                Ok(seq) => {
                    println!("WAL_COMMITTED seq_no={seq}");
                    let _ = std::io::stdout().flush();
                }
                Err(err) => {
                    eprintln!("WAL ingest error at idx {i}: {err}");
                    return ExitCode::from(1);
                }
            }
            if cli.emit_interval_ms > 0 && i < cli.emit_count {
                tokio::time::sleep(Duration::from_millis(cli.emit_interval_ms)).await;
            }
        }

        if cli.drain_and_exit {
            let target_seq = agent.stats().last_wal_seq_no;
            if target_seq > 0 {
                if let Err(err) = agent
                    .wait_until_acked(target_seq, Duration::from_secs(30))
                    .await
                {
                    eprintln!("drain_and_exit wait_until_acked({target_seq}) failed: {err}");
                    return ExitCode::from(1);
                }
            }
            let _ = tokio::time::timeout(Duration::from_secs(3), agent.shutdown()).await;
            println!("EDGE_AGENT_DRAINED last_seq_no={target_seq}");
            let _ = std::io::stdout().flush();
            return ExitCode::SUCCESS;
        }

        let _ = tokio::signal::ctrl_c().await;
    } else if cli.drain_and_exit {
        let target_seq = agent.stats().last_wal_seq_no;
        if target_seq > 0 {
            if let Err(err) = agent
                .wait_until_acked(target_seq, Duration::from_secs(30))
                .await
            {
                eprintln!("drain_and_exit recovery failed: {err}");
                return ExitCode::from(1);
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(3), agent.shutdown()).await;
        println!("EDGE_AGENT_DRAINED last_seq_no={target_seq}");
        let _ = std::io::stdout().flush();
        return ExitCode::SUCCESS;
    } else {
        let mut interval =
            tokio::time::interval(Duration::from_millis(cli.emit_interval_ms.max(100)));
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                _ = interval.tick() => {
                    let _ = agent
                        .ingest_payload(
                            DataClassification::Public,
                            b"agent_daemon_heartbeat=1".to_vec(),
                            HashMap::new(),
                        )
                        .await;
                }
            }
        }
    }

    info!("received shutdown signal; draining and closing WAL handles...");
    let _ = tokio::time::timeout(Duration::from_secs(3), agent.shutdown()).await;
    ExitCode::SUCCESS
}
