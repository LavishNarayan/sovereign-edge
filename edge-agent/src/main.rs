#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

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

        let args: Vec<String> = env::args().skip(1).collect();
        let mut idx = 0;
        while idx < args.len() {
            match args[idx].as_str() {
                "--self-check" => {
                    self_check = true;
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
                other => {
                    return Err(format!("unknown CLI flag: {other}"));
                }
            }
        }

        if !is_valid_sovereign_region(&region) {
            return Err(format!("unsupported --region '{region}'"));
        }

        Ok(Self {
            region,
            node_id,
            control_plane,
            gateway,
            wal_dir,
            self_check,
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

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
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
                ExitCode::from(1)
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

    let _ = agent
        .ingest_payload(
            DataClassification::Public,
            b"agent_startup_heartbeat=1".to_vec(),
            HashMap::new(),
        )
        .await;

    let _ = tokio::signal::ctrl_c().await;
    info!("received shutdown signal; draining and closing WAL handles...");
    let _ = tokio::time::timeout(Duration::from_secs(3), agent.shutdown()).await;
    ExitCode::SUCCESS
}
