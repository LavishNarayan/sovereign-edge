use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::RngCore;
use tokio::sync::{mpsc, watch, Mutex, Notify};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::MetadataValue;
use tonic::Streaming;
use tracing::{info, warn};

use crate::aimd::{AimdConfig, AimdController};
use crate::dlp::DlpClassifier;
use crate::error::AgentError;
use crate::identity::{IdentityManager, METADATA_KEY_GEO_TOKEN};
use crate::proto::sovereign::v1::telemetry_ingress_service_client::TelemetryIngressServiceClient;
use crate::proto::sovereign::v1::{
    BackpressureLevel, DataClassification, TelemetryAck, TelemetryBatch, TelemetryEvent,
};
use crate::tls::connect_tls13_gateway_channel;
use crate::wal::{SegmentedWal, WalConfig};

/// Configuration for the autonomous Sovereign Edge Agent runtime.
#[derive(Debug, Clone)]
pub struct EdgeAgentConfig {
    pub node_id: String,
    pub region: String,
    pub cluster_id: String,
    pub tenant_id: String,
    pub service_name: String,
    pub control_plane_addr: String,
    pub gateway_addr: String,
    pub gateway_tls_server_name: Option<String>,
    pub client_subnet_cidr: String,
    pub client_asn: u32,
    pub wal_config: WalConfig,
    pub aimd_config: AimdConfig,
}

impl EdgeAgentConfig {
    pub fn new(
        node_id: impl Into<String>,
        region: impl Into<String>,
        control_plane_addr: impl Into<String>,
        gateway_addr: impl Into<String>,
        wal_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            node_id: node_id.into(),
            region: region.into(),
            cluster_id: "cluster-edge".to_string(),
            tenant_id: "tenant-sovereign".to_string(),
            service_name: "edge-forwarder".to_string(),
            control_plane_addr: control_plane_addr.into(),
            gateway_addr: gateway_addr.into(),
            gateway_tls_server_name: None,
            client_subnet_cidr: "127.0.0.0/8".to_string(),
            client_asn: 64512,
            wal_config: WalConfig::new(wal_dir),
            aimd_config: AimdConfig::default(),
        }
    }
}

/// Live runtime metrics exposed by `EdgeAgent`.
#[derive(Debug, Clone, Copy)]
pub struct EdgeAgentStats {
    pub ingested_events: u64,
    pub acked_seq_no: u64,
    pub last_wal_seq_no: u64,
    pub buffered_wal_events: u64,
    pub dlp_upgrades: u64,
    pub cert_rotations: u64,
    pub stream_cutovers: u64,
    pub reconnects: u64,
}

struct LiveStream {
    generation: u64,
    tx: mpsc::Sender<TelemetryBatch>,
    inbound: Streaming<TelemetryAck>,
}

/// High-Performance Zero-Trust Edge Agent combining autonomous Ed25519 attestation,
/// 70%-TTL zero-downtime certificate rotation, inline Sovereign DLP classification,
/// crash-safe segmented CRC32C+Zstd WAL persistence, and AIMD store-and-forward streaming.
pub struct EdgeAgent {
    cfg: EdgeAgentConfig,
    identity: Arc<IdentityManager>,
    dlp: Arc<DlpClassifier>,
    wal: Arc<Mutex<SegmentedWal>>,
    wal_notify: Arc<Notify>,
    shutdown_tx: watch::Sender<bool>,
    rotation_task: Mutex<Option<JoinHandle<()>>>,
    forwarder_task: Mutex<Option<JoinHandle<()>>>,

    ingested_events: Arc<AtomicU64>,
    acked_watermark: Arc<AtomicU64>,
    last_written_watermark: Arc<AtomicU64>,
    dlp_upgrades: Arc<AtomicU64>,
    stream_cutovers: Arc<AtomicU64>,
    reconnects: Arc<AtomicU64>,
}

impl EdgeAgent {
    /// Bootstraps identity attestation, opens/recovers the segmented disk WAL, and spawns the
    /// background 70%-TTL certificate rotator and resilient AIMD gRPC forwarder.
    pub async fn start(cfg: EdgeAgentConfig) -> Result<Arc<Self>, AgentError> {
        let identity = IdentityManager::bootstrap_attest(
            cfg.node_id.clone(),
            cfg.region.clone(),
            cfg.cluster_id.clone(),
            cfg.control_plane_addr.clone(),
            cfg.client_subnet_cidr.clone(),
            cfg.client_asn,
            Some(cfg.wal_config.dir.as_path()),
        )
        .await?;

        let wal = SegmentedWal::open(cfg.wal_config.clone())?;
        let initial_acked = wal.acked_seq_no();
        let initial_last = wal.last_seq_no();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let wal_arc = Arc::new(Mutex::new(wal));
        let wal_notify = Arc::new(Notify::new());
        let dlp = Arc::new(DlpClassifier::new());

        let acked_watermark = Arc::new(AtomicU64::new(initial_acked));
        let last_written_watermark = Arc::new(AtomicU64::new(initial_last));
        let stream_cutovers = Arc::new(AtomicU64::new(0));
        let reconnects = Arc::new(AtomicU64::new(0));

        let rot_handle = identity.spawn_rotation_daemon(shutdown_rx.clone());

        let fwd_handle = spawn_forwarder_loop(
            cfg.clone(),
            Arc::clone(&identity),
            Arc::clone(&wal_arc),
            Arc::clone(&wal_notify),
            shutdown_rx,
            Arc::clone(&acked_watermark),
            Arc::clone(&stream_cutovers),
            Arc::clone(&reconnects),
        );

        // Kick forwarder immediately if unacknowledged events were recovered from WAL on startup
        if initial_last > initial_acked {
            wal_notify.notify_one();
        }

        Ok(Arc::new(Self {
            cfg,
            identity,
            dlp,
            wal: wal_arc,
            wal_notify,
            shutdown_tx,
            rotation_task: Mutex::new(Some(rot_handle)),
            forwarder_task: Mutex::new(Some(fwd_handle)),
            ingested_events: Arc::new(AtomicU64::new(0)),
            acked_watermark,
            last_written_watermark,
            dlp_upgrades: Arc::new(AtomicU64::new(0)),
            stream_cutovers,
            reconnects,
        }))
    }

    /// Runs inline Sovereign DLP pre-classification over `payload`, elevates its residency
    /// classification if sensitive regional PII/secrets are present, and durably commits the
    /// event to the segmented disk WAL (`sync_data()`) before returning its assigned `sequence_no`.
    pub async fn ingest_payload(
        &self,
        declared_classification: DataClassification,
        payload: Vec<u8>,
        attributes: HashMap<String, String>,
    ) -> Result<u64, AgentError> {
        let scan = self.dlp.scan(&payload, declared_classification);
        if scan.upgraded {
            self.dlp_upgrades.fetch_add(1, Ordering::Relaxed);
        }

        let creds = self.identity.current_credentials();
        let now_ns = unix_now_ns() as i64;
        let (_, trace_id, span_id) = generate_w3c_traceparent();

        let mut evt = TelemetryEvent {
            event_id: String::new(),
            sequence_no: 0,
            timestamp_unix_ns: now_ns,
            source_region: self.cfg.region.clone(),
            destination_region: self.cfg.region.clone(),
            spiffe_id: creds.spiffe_id.clone(),
            node_id: self.cfg.node_id.clone(),
            tenant_id: self.cfg.tenant_id.clone(),
            service_name: self.cfg.service_name.clone(),
            classification: scan.effective_classification as i32,
            dlp_upgraded: scan.upgraded,
            dlp_findings: scan.findings,
            payload,
            attributes,
            trace_id,
            span_id,
        };

        let assigned_seq = {
            let mut wal_guard = self.wal.lock().await;
            let next_seq = wal_guard.next_seq_no();
            evt.sequence_no = next_seq;
            evt.event_id = format!("{}-evt-{next_seq}", self.cfg.node_id);
            let (_, last_seq) = wal_guard.append_events(std::slice::from_mut(&mut evt))?;
            self.last_written_watermark.store(last_seq, Ordering::SeqCst);
            last_seq
        };

        self.ingested_events.fetch_add(1, Ordering::Relaxed);
        self.wal_notify.notify_one();
        Ok(assigned_seq)
    }

    /// Waits until all WAL events up to `target_seq_no` have been durably acknowledged by the Gateway.
    pub async fn wait_until_acked(
        &self,
        target_seq_no: u64,
        timeout: Duration,
    ) -> Result<(), AgentError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.acked_watermark.load(Ordering::SeqCst) >= target_seq_no {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(AgentError::Wal(format!(
                    "timed out waiting for Gateway ACK of seq {target_seq_no} (current acked={})",
                    self.acked_watermark.load(Ordering::SeqCst)
                )));
            }
            self.wal_notify.notify_one();
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }

    pub fn identity(&self) -> &Arc<IdentityManager> {
        &self.identity
    }

    pub fn stats(&self) -> EdgeAgentStats {
        let acked = self.acked_watermark.load(Ordering::SeqCst);
        let last = self.last_written_watermark.load(Ordering::SeqCst);
        EdgeAgentStats {
            ingested_events: self.ingested_events.load(Ordering::Relaxed),
            acked_seq_no: acked,
            last_wal_seq_no: last,
            buffered_wal_events: last.saturating_sub(acked),
            dlp_upgrades: self.dlp_upgrades.load(Ordering::Relaxed),
            cert_rotations: self.identity.rotations_completed(),
            stream_cutovers: self.stream_cutovers.load(Ordering::SeqCst),
            reconnects: self.reconnects.load(Ordering::SeqCst),
        }
    }

    /// Gracefully stops background rotation and streaming tasks and closes all WAL file handles.
    pub async fn shutdown(&self) -> Result<(), AgentError> {
        let _ = self.shutdown_tx.send(true);
        self.wal_notify.notify_waiters();

        if let Some(handle) = self.forwarder_task.lock().await.take() {
            let _ = handle.await;
        }
        if let Some(handle) = self.rotation_task.lock().await.take() {
            let _ = handle.await;
        }
        self.wal.lock().await.close()?;
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_forwarder_loop(
    cfg: EdgeAgentConfig,
    identity: Arc<IdentityManager>,
    wal: Arc<Mutex<SegmentedWal>>,
    wal_notify: Arc<Notify>,
    mut shutdown_rx: watch::Receiver<bool>,
    acked_watermark: Arc<AtomicU64>,
    stream_cutovers: Arc<AtomicU64>,
    reconnects: Arc<AtomicU64>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut aimd = AimdController::new(cfg.aimd_config.clone());
        let mut live_stream: Option<LiveStream> = None;
        let mut rotation_rx = identity.subscribe_rotations();

        loop {
            if *shutdown_rx.borrow() {
                drop(live_stream.take());
                return;
            }

            // 1. Check for 70%-TTL certificate rotation -> Make-Before-Break Stream Cutover!
            if let Some(existing) = &live_stream {
                let latest_gen = identity.current_credentials().generation;
                if latest_gen > existing.generation {
                    match open_live_gateway_stream(&cfg, &identity).await {
                        Ok(next_stream) => {
                            let old = live_stream.replace(next_stream);
                            drop(old); // Clean CloseSend AFTER new stream is established!
                            let cutovers = stream_cutovers.fetch_add(1, Ordering::SeqCst) + 1;
                            info!(
                                node_id = %cfg.node_id,
                                new_generation = latest_gen,
                                cutovers,
                                "make-before-break TLS 1.3 stream cutover completed with 0 dropped packets"
                            );
                        }
                        Err(err) => {
                            warn!(error = %err, "make-before-break stream dial failed; keeping active stream or retrying");
                        }
                    }
                }
            }

            // 2. Peek next unacknowledged batch from WAL according to AIMD batch window
            let maybe_batch = {
                let mut wal_guard = wal.lock().await;
                wal_guard.drain_next_batch(aimd.batch_size())
            };

            let drained = match maybe_batch {
                Ok(Some(b)) => b,
                Ok(None) => {
                    // WAL caught up: wait for new ingestion, rotation trigger, or shutdown
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                drop(live_stream.take());
                                return;
                            }
                        }
                        _ = rotation_rx.changed() => {}
                        _ = wal_notify.notified() => {}
                    }
                    continue;
                }
                Err(err) => {
                    warn!(error = %err, "WAL drain read error; backing off");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };

            // 3. Ensure active TLS 1.3 Gateway stream is connected
            if live_stream.is_none() {
                match open_live_gateway_stream(&cfg, &identity).await {
                    Ok(opened) => {
                        live_stream = Some(opened);
                    }
                    Err(err) => {
                        reconnects.fetch_add(1, Ordering::SeqCst);
                        let backoff = aimd.on_disconnect(unix_now_ns());
                        warn!(
                            error = ?err,
                            backoff_ms = backoff.as_millis() as u64,
                            "Gateway unreachable; preserving frames in WAL and backing off"
                        );
                        tokio::select! {
                            _ = shutdown_rx.changed() => {
                                if *shutdown_rx.borrow() {
                                    return;
                                }
                            }
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        continue;
                    }
                }
            }

            let active = live_stream.as_mut().expect("checked Some");
            let spiffe_id = identity.current_credentials().spiffe_id.clone();
            let proto_batch = SegmentedWal::to_proto_batch(
                drained,
                &cfg.node_id,
                &spiffe_id,
                &cfg.region,
                &cfg.region,
                &cfg.tenant_id,
            );

            // 4. Send batch & await Gateway TelemetryAck
            if active.tx.send(proto_batch).await.is_err() {
                live_stream = None;
                reconnects.fetch_add(1, Ordering::SeqCst);
                let backoff = aimd.on_disconnect(unix_now_ns());
                tokio::time::sleep(backoff).await;
                continue;
            }

            let ack_res =
                tokio::time::timeout(Duration::from_secs(5), active.inbound.message()).await;
            match ack_res {
                Ok(Ok(Some(ack))) => {
                    aimd.on_ack(&ack);

                    let bp = BackpressureLevel::try_from(ack.backpressure)
                        .unwrap_or(BackpressureLevel::Normal);
                    if bp == BackpressureLevel::Shed || ack.accepted_count == 0 {
                        // Gateway shed load: keep unacknowledged batch in WAL and pace according to AIMD
                        tokio::time::sleep(aimd.flush_interval()).await;
                        continue;
                    }

                    if ack.acked_up_to_seq_no > 0 {
                        let mut wal_guard = wal.lock().await;
                        if let Err(err) = wal_guard.commit_ack(ack.acked_up_to_seq_no) {
                            warn!(error = %err, "failed to persist WAL cursor watermark");
                        } else {
                            acked_watermark.store(wal_guard.acked_seq_no(), Ordering::SeqCst);
                        }
                    }

                    if aimd.flush_interval_ms() > 10 {
                        tokio::time::sleep(aimd.flush_interval()).await;
                    }
                }
                _ => {
                    // Transport broken or Gateway restarted mid-stream: drop stream without advancing WAL cursor!
                    live_stream = None;
                    reconnects.fetch_add(1, Ordering::SeqCst);
                    let backoff = aimd.on_disconnect(unix_now_ns());
                    warn!(
                        backoff_ms = backoff.as_millis() as u64,
                        "Gateway stream interrupted before ACK; replaying unacked frames strictly in order upon heal"
                    );
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                return;
                            }
                        }
                        _ = tokio::time::sleep(backoff) => {}
                    }
                }
            }
        }
    })
}

async fn open_live_gateway_stream(
    cfg: &EdgeAgentConfig,
    identity: &Arc<IdentityManager>,
) -> Result<LiveStream, AgentError> {
    let creds = identity.acquire_fresh_stream_credentials().await;
    let channel = connect_tls13_gateway_channel(
        &cfg.gateway_addr,
        cfg.gateway_tls_server_name.as_deref(),
        identity.tls_config(),
    )
    .await?;

    let mut client = TelemetryIngressServiceClient::new(channel);
    let (tx, rx) = mpsc::channel::<TelemetryBatch>(8);
    let outbound = ReceiverStream::new(rx);

    let mut req = tonic::Request::new(outbound);
    let geo_val = MetadataValue::try_from(creds.geo_token_header.as_str())
        .map_err(|e| AgentError::Identity(format!("invalid geo-token metadata header: {e}")))?;
    req.metadata_mut().insert(METADATA_KEY_GEO_TOKEN, geo_val);
    let (traceparent, _, _) = generate_w3c_traceparent();
    if let Ok(tp_val) = MetadataValue::try_from(traceparent.as_str()) {
        req.metadata_mut().insert("traceparent", tp_val);
    }
    creds.mark_geo_token_spent();

    let inbound = client.stream_telemetry(req).await?.into_inner();
    Ok(LiveStream {
        generation: creds.generation,
        tx,
        inbound,
    })
}

fn generate_w3c_traceparent() -> (String, String, String) {
    let mut tb = [0u8; 16];
    let mut sb = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut tb);
    rand::rngs::OsRng.fill_bytes(&mut sb);
    tb[0] |= 0x01;
    sb[0] |= 0x01;
    let trace_id = hex::encode(tb);
    let span_id = hex::encode(sb);
    let traceparent = format!("00-{trace_id}-{span_id}-01");
    (traceparent, trace_id, span_id)
}

fn unix_now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}
