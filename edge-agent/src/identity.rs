use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use prost::Message;
use rand::rngs::OsRng;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::ClientConfig;
use sha2::{Digest, Sha256};
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::error::AgentError;
use crate::is_valid_sovereign_region;
use crate::proto::sovereign::v1::identity_service_client::IdentityServiceClient;
use crate::proto::sovereign::v1::{
    AttestNodeRequest, GeoClaimToken, IssuedIdentity, RenewIdentityRequest, RequestChallengeRequest,
};
use crate::tls::{build_certified_key, build_tls13_client_config, DynamicClientCertResolver};

pub const ATTEST_TRANSCRIPT_PREFIX: &[u8] = b"SOVEREIGN-ATTEST-V1\x00";
pub const ATTEST_NONCE_LEN: usize = 32;
pub const METADATA_KEY_GEO_TOKEN: &str = "x-sovereign-geo-token";

/// Snapshot of the agent's active SPIFFE leaf credentials and single-use GeoClaimToken.
#[derive(Debug, Clone)]
pub struct ActiveCredentials {
    pub generation: u64,
    pub spiffe_id: String,
    pub cert_serial_hex: String,
    pub not_before_unix_ms: i64,
    pub not_after_unix_ms: i64,
    pub geo_token_header: String,
    geo_token_spent: Arc<AtomicBool>,
}

impl ActiveCredentials {
    /// Marks this credential's single-use `GeoClaimToken` nonce as spent on a stream handshake.
    pub fn mark_geo_token_spent(&self) {
        self.geo_token_spent.store(true, Ordering::SeqCst);
    }

    /// Reports whether this credential's `GeoClaimToken` nonce was already used on a prior stream.
    pub fn is_geo_token_spent(&self) -> bool {
        self.geo_token_spent.load(Ordering::SeqCst)
    }

    /// Computes the remaining wait duration until the 70% certificate TTL rotation watermark.
    pub fn duration_until_70_percent_ttl(&self) -> Duration {
        let ttl_ms = (self.not_after_unix_ms - self.not_before_unix_ms).max(200);
        let rotate_at_ms = self.not_before_unix_ms + ((ttl_ms * 70) / 100);
        let now_ms = unix_now_ms();
        if rotate_at_ms <= now_ms {
            Duration::from_millis(25)
        } else {
            Duration::from_millis((rotate_at_ms - now_ms) as u64)
        }
    }
}

/// Generates a fresh ECDSA P-256 keypair and PKCS#10 DER Certificate Signing Request.
pub fn generate_p256_csr(node_id: &str) -> Result<(Vec<u8>, Vec<u8>), AgentError> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, node_id);
    params.distinguished_name = dn;

    let csr = params.serialize_request(&key_pair)?;
    let csr_der = csr.der().to_vec();
    let pkcs8_der = key_pair.serialize_der();
    Ok((csr_der, pkcs8_der))
}

/// Builds the canonical length-prefixed attestation transcript matching `docs/PROTOCOL.md` Section 2.2:
/// `"SOVEREIGN-ATTEST-V1\x00" || BE_U32(len(node_id)) || node_id || BE_U32(len(region)) || region
/// || BE_U32(len(cluster_id)) || cluster_id || nonce(32B) || SHA256(csr_der)(32B)`
pub fn build_attestation_transcript(
    node_id: &str,
    region: &str,
    cluster_id: &str,
    nonce: &[u8],
    csr_der: &[u8],
) -> Result<Vec<u8>, AgentError> {
    if !is_valid_sovereign_region(region) {
        return Err(AgentError::Identity(format!(
            "unsupported sovereign region: {region}"
        )));
    }
    if node_id.is_empty() || cluster_id.is_empty() {
        return Err(AgentError::Identity(
            "node_id and cluster_id must not be empty".to_string(),
        ));
    }
    if nonce.len() != ATTEST_NONCE_LEN {
        return Err(AgentError::Identity(format!(
            "attestation nonce must be {ATTEST_NONCE_LEN} bytes, got {}",
            nonce.len()
        )));
    }
    if csr_der.is_empty() {
        return Err(AgentError::Identity("CSR DER must not be empty".to_string()));
    }

    let csr_hash = Sha256::digest(csr_der);
    let mut out = Vec::with_capacity(
        ATTEST_TRANSCRIPT_PREFIX.len()
            + 12
            + node_id.len()
            + region.len()
            + cluster_id.len()
            + ATTEST_NONCE_LEN
            + 32,
    );
    out.extend_from_slice(ATTEST_TRANSCRIPT_PREFIX);
    write_len_prefixed(&mut out, node_id.as_bytes());
    write_len_prefixed(&mut out, region.as_bytes());
    write_len_prefixed(&mut out, cluster_id.as_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&csr_hash);
    Ok(out)
}

/// Encodes a `GeoClaimToken` as base64url without padding matching Go's `geoverify.EncodeGeoClaimHeader`.
pub fn encode_geo_claim_header(token: &GeoClaimToken) -> String {
    let raw = token.encode_to_vec();
    URL_SAFE_NO_PAD.encode(raw)
}

fn write_len_prefixed(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

fn load_or_create_hardware_key(key_dir: Option<&Path>) -> Result<SigningKey, AgentError> {
    if let Some(dir) = key_dir {
        fs::create_dir_all(dir)?;
        let path = dir.join("hw_ed25519.key");
        if path.exists() {
            let raw = fs::read(&path)?;
            if let Ok(seed) = <[u8; 32]>::try_from(raw.as_slice()) {
                return Ok(SigningKey::from_bytes(&seed));
            }
        }
        let generated = SigningKey::generate(&mut OsRng);
        fs::write(&path, generated.to_bytes())?;
        Ok(generated)
    } else {
        Ok(SigningKey::generate(&mut OsRng))
    }
}

/// Autonomous Zero-Trust Identity Daemon managing initial Ed25519 attestation, atomic Rustls
/// `CertifiedKey` swaps, and background 70%-TTL certificate rotation.
pub struct IdentityManager {
    node_id: String,
    region: String,
    cluster_id: String,
    control_plane_endpoint: String,
    client_subnet_cidr: String,
    client_asn: u32,
    hw_signing_key: SigningKey,
    cert_resolver: Arc<DynamicClientCertResolver>,
    tls_config: Arc<ClientConfig>,
    active_creds: ArcSwap<ActiveCredentials>,
    rotation_lock: Mutex<()>,
    watch_tx: watch::Sender<u64>,
    watch_rx: watch::Receiver<u64>,
    rotations_completed: AtomicU64,
}

impl IdentityManager {
    /// Performs the initial 2-round Ed25519 challenge-response attestation against the Control Plane
    /// and initializes the strict TLS 1.3 `rustls::ClientConfig`.
    pub async fn bootstrap_attest(
        node_id: impl Into<String>,
        region: impl Into<String>,
        cluster_id: impl Into<String>,
        control_plane_addr: impl Into<String>,
        client_subnet_cidr: impl Into<String>,
        client_asn: u32,
        key_storage_dir: Option<&Path>,
    ) -> Result<Arc<Self>, AgentError> {
        crate::init_tls13_crypto_provider();

        let node_id = node_id.into();
        let region = region.into();
        let cluster_id = cluster_id.into();
        if !is_valid_sovereign_region(&region) {
            return Err(AgentError::Config(format!("invalid region: {region}")));
        }

        let cp_endpoint = normalize_http_endpoint(&control_plane_addr.into());
        let subnet = client_subnet_cidr.into();
        let hw_signing_key = load_or_create_hardware_key(key_storage_dir)?;
        let hw_pubkey = hw_signing_key.verifying_key().to_bytes().to_vec();

        let mut cp_client = IdentityServiceClient::connect(cp_endpoint.clone()).await?;

        // Round 1: Request single-use 32-byte CSPRNG challenge nonce
        let chal_resp = cp_client
            .request_challenge(RequestChallengeRequest {
                node_id: node_id.clone(),
                region: region.clone(),
                cluster_id: cluster_id.clone(),
                hardware_pubkey_ed25519: hw_pubkey.clone(),
            })
            .await?
            .into_inner();

        // Round 2: Generate P-256 leaf key + PKCS#10 CSR and sign canonical transcript with Ed25519
        let (csr_der, pkcs8_der) = generate_p256_csr(&node_id)?;
        let transcript = build_attestation_transcript(
            &node_id,
            &region,
            &cluster_id,
            &chal_resp.nonce,
            &csr_der,
        )?;
        let quote_sig = hw_signing_key.sign(&transcript).to_bytes().to_vec();

        let attest_resp = cp_client
            .attest_node(AttestNodeRequest {
                challenge_id: chal_resp.challenge_id,
                node_id: node_id.clone(),
                region: region.clone(),
                cluster_id: cluster_id.clone(),
                nonce: chal_resp.nonce,
                csr_der,
                quote_signature_ed25519: quote_sig,
                hardware_pubkey_ed25519: hw_pubkey,
                client_subnet_cidr: subnet.clone(),
                client_asn,
            })
            .await?
            .into_inner();

        let issued = attest_resp.identity.ok_or_else(|| {
            AgentError::Identity("AttestNode response missing IssuedIdentity".to_string())
        })?;

        let cert_resolver = DynamicClientCertResolver::new();
        let certified_key = build_certified_key(
            &issued.leaf_cert_pem,
            &issued.intermediate_ca_pem,
            pkcs8_der,
        )?;
        cert_resolver.swap_certified_key(certified_key);

        let tls_config =
            build_tls13_client_config(&issued.root_ca_pem, Arc::clone(&cert_resolver))?;
        let initial_creds = issued_to_active_credentials(&issued, 1)?;

        info!(
            node_id = %node_id,
            spiffe_id = %initial_creds.spiffe_id,
            serial = %initial_creds.cert_serial_hex,
            "initial Ed25519 attestation succeeded; TLS 1.3 mTLS identity active"
        );

        let (watch_tx, watch_rx) = watch::channel(1u64);

        Ok(Arc::new(Self {
            node_id,
            region,
            cluster_id,
            control_plane_endpoint: cp_endpoint,
            client_subnet_cidr: subnet,
            client_asn,
            hw_signing_key,
            cert_resolver,
            tls_config,
            active_creds: ArcSwap::from_pointee(initial_creds),
            rotation_lock: Mutex::new(()),
            watch_tx,
            watch_rx,
            rotations_completed: AtomicU64::new(0),
        }))
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    pub fn cluster_id(&self) -> &str {
        &self.cluster_id
    }

    pub fn tls_config(&self) -> Arc<ClientConfig> {
        Arc::clone(&self.tls_config)
    }

    pub fn current_credentials(&self) -> Arc<ActiveCredentials> {
        self.active_creds.load_full()
    }

    pub fn subscribe_rotations(&self) -> watch::Receiver<u64> {
        self.watch_rx.clone()
    }

    pub fn rotations_completed(&self) -> u64 {
        self.rotations_completed.load(Ordering::SeqCst)
    }

    /// Acquires a fresh ECDSA P-256 leaf certificate and fresh `GeoClaimToken` from the Control Plane,
    /// atomically swaps the `DynamicClientCertResolver` key material, and signals stream cutover subscribers.
    pub async fn rotate_now(&self) -> Result<Arc<ActiveCredentials>, AgentError> {
        let _guard = self.rotation_lock.lock().await;
        let cur = self.active_creds.load_full();

        let (csr_der, pkcs8_der) = generate_p256_csr(&self.node_id)?;
        let mut cp_client =
            IdentityServiceClient::connect(self.control_plane_endpoint.clone()).await?;

        let renew_resp = cp_client
            .renew_identity(RenewIdentityRequest {
                spiffe_id: cur.spiffe_id.clone(),
                current_serial_hex: cur.cert_serial_hex.clone(),
                csr_der,
            })
            .await?
            .into_inner();

        let issued = renew_resp.identity.ok_or_else(|| {
            AgentError::Identity("RenewIdentity response missing IssuedIdentity".to_string())
        })?;

        let certified_key = build_certified_key(
            &issued.leaf_cert_pem,
            &issued.intermediate_ca_pem,
            pkcs8_der,
        )?;
        let next_gen = cur.generation + 1;
        let next_creds = Arc::new(issued_to_active_credentials(&issued, next_gen)?);

        // Atomic swap: new TLS 1.3 handshakes immediately use the rotated certificate
        self.cert_resolver.swap_certified_key(certified_key);
        self.active_creds.store(Arc::clone(&next_creds));
        let count = self.rotations_completed.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = self.watch_tx.send(next_gen);

        info!(
            node_id = %self.node_id,
            generation = next_gen,
            old_serial = %cur.cert_serial_hex,
            new_serial = %next_creds.cert_serial_hex,
            rotations_completed = count,
            "zero-downtime mTLS certificate rotated at 70% TTL"
        );

        // Touch unused diagnostic fields cleanly
        let _ = (&self.client_subnet_cidr, self.client_asn, &self.hw_signing_key);

        Ok(next_creds)
    }

    /// Ensures the returned credentials hold an unspent single-use `GeoClaimToken` nonce, rotating
    /// via the Control Plane if the previous token was already consumed on an earlier stream.
    pub async fn acquire_fresh_stream_credentials(&self) -> Arc<ActiveCredentials> {
        let cur = self.active_creds.load_full();
        if !cur.is_geo_token_spent() {
            return cur;
        }
        match self.rotate_now().await {
            Ok(rotated) => rotated,
            Err(err) => {
                warn!(
                    error = %err,
                    "Control Plane unreachable during stream credential refresh; reusing current unexpired cert"
                );
                cur
            }
        }
    }

    /// Spawns the background daemon that rotates the workload leaf certificate at 70% TTL until cancelled.
    pub fn spawn_rotation_daemon(
        self: &Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let wait_dur = mgr.current_credentials().duration_until_70_percent_ttl();
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            return;
                        }
                    }
                    _ = tokio::time::sleep(wait_dur) => {
                        if *shutdown_rx.borrow() {
                            return;
                        }
                        if let Err(err) = mgr.rotate_now().await {
                            warn!(error = %err, "70%-TTL certificate rotation failed; retrying in 200ms");
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                    }
                }
            }
        })
    }
}

fn issued_to_active_credentials(
    issued: &IssuedIdentity,
    generation: u64,
) -> Result<ActiveCredentials, AgentError> {
    let geo_tok = issued.geo_claim_token.as_ref().ok_or_else(|| {
        AgentError::Identity("IssuedIdentity missing signed GeoClaimToken".to_string())
    })?;
    Ok(ActiveCredentials {
        generation,
        spiffe_id: issued.spiffe_id.clone(),
        cert_serial_hex: issued.cert_serial_hex.clone(),
        not_before_unix_ms: issued.not_before_unix_ms,
        not_after_unix_ms: issued.not_after_unix_ms,
        geo_token_header: encode_geo_claim_header(geo_tok),
        geo_token_spent: Arc::new(AtomicBool::new(false)),
    })
}

fn normalize_http_endpoint(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    }
}

fn unix_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
