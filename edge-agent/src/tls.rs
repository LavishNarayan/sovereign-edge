use std::io::BufReader;
use std::sync::Arc;

use arc_swap::ArcSwapOption;
use hyper_util::rt::TokioIo;
use rustls::client::ResolvesClientCert;
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, ProtocolVersion, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tonic::transport::{Channel, Endpoint, Uri};

use crate::error::AgentError;

/// Lock-free dynamic mTLS client certificate resolver backed by `ArcSwapOption`.
///
/// Enables zero-downtime background certificate rotation at 70% TTL without rebuilding
/// the `rustls::ClientConfig` or blocking concurrent handshakes.
#[derive(Debug, Default)]
pub struct DynamicClientCertResolver {
    active_key: ArcSwapOption<CertifiedKey>,
}

impl DynamicClientCertResolver {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            active_key: ArcSwapOption::empty(),
        })
    }

    /// Atomically installs or rotates the active leaf certificate chain and ECDSA P-256 private key.
    pub fn swap_certified_key(&self, key: Arc<CertifiedKey>) {
        self.active_key.store(Some(key));
    }
}

impl ResolvesClientCert for DynamicClientCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.active_key.load_full()
    }

    fn has_certs(&self) -> bool {
        self.active_key.load().is_some()
    }
}

/// Parses PEM leaf + intermediate certificates and a PKCS#8 DER ECDSA P-256 private key
/// into a `rustls::sign::CertifiedKey`.
#[allow(deprecated)]
pub fn build_certified_key(
    leaf_cert_pem: &[u8],
    intermediate_ca_pem: &[u8],
    pkcs8_private_key_der: Vec<u8>,
) -> Result<Arc<CertifiedKey>, AgentError> {
    let mut chain: Vec<CertificateDer<'static>> = Vec::with_capacity(2);

    for cert in rustls_pemfile::certs(&mut BufReader::new(leaf_cert_pem)) {
        chain.push(cert?);
    }
    for cert in rustls_pemfile::certs(&mut BufReader::new(intermediate_ca_pem)) {
        chain.push(cert?);
    }
    if chain.is_empty() {
        return Err(AgentError::Identity(
            "issued certificate PEM contained zero X.509 blocks".to_string(),
        ));
    }

    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_private_key_der));
    let provider = rustls::crypto::ring::default_provider();
    let signing_key = provider.key_provider.load_private_key(key_der)?;

    Ok(Arc::new(CertifiedKey::new(chain, signing_key)))
}

/// Builds a strict TLS 1.3-only `rustls::ClientConfig` (`ALPN = h2`) anchored to `root_ca_pem`
/// and wired to `DynamicClientCertResolver`.
#[allow(deprecated)]
pub fn build_tls13_client_config(
    root_ca_pem: &[u8],
    resolver: Arc<DynamicClientCertResolver>,
) -> Result<Arc<ClientConfig>, AgentError> {
    let mut roots = RootCertStore::empty();
    for cert_res in rustls_pemfile::certs(&mut BufReader::new(root_ca_pem)) {
        let cert = cert_res?;
        roots.add(cert)?;
    }
    if roots.is_empty() {
        return Err(AgentError::Identity(
            "Root CA PEM contained zero trusted root certificates".to_string(),
        ));
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"h2".to_vec()];

    Ok(Arc::new(cfg))
}

/// Establishes a gRPC HTTP/2 `Channel` over a custom `tokio-rustls` TLS 1.3 mTLS connector.
///
/// `gateway_addr` accepts `"host:port"` or `"https://host:port"`.
/// `tls_server_name` defaults to `"localhost"` when dialing loopback IPs so strict SAN verification passes.
pub async fn connect_tls13_gateway_channel(
    gateway_addr: &str,
    tls_server_name_override: Option<&str>,
    tls_config: Arc<ClientConfig>,
) -> Result<Channel, AgentError> {
    let stripped = gateway_addr
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');

    let host_part = stripped.split(':').next().unwrap_or("localhost");
    let sni_host = match tls_server_name_override {
        Some(name) if !name.is_empty() => name.to_string(),
        _ if host_part == "127.0.0.1" || host_part == "::1" || host_part == "[::1]" => {
            "localhost".to_string()
        }
        _ => host_part.to_string(),
    };

    // Note: pass `http://` as the logical HTTP/2 origin URI to Tonic's Endpoint because our custom
    // `connect_with_connector` below performs the full `tokio-rustls` TLS 1.3 mTLS handshake directly;
    // passing `https://` without Tonic's static `ClientTlsConfig` triggers `HttpsUriWithoutTlsSupport`.
    let endpoint_uri = format!("http://{sni_host}");
    let endpoint = Endpoint::from_shared(endpoint_uri)
        .map_err(|e| AgentError::Config(format!("invalid endpoint URI: {e}")))?
        .tcp_nodelay(true);

    let dial_target = stripped.to_string();
    let channel = endpoint
        .connect_with_connector(tower::service_fn(move |_: Uri| {
            let addr = dial_target.clone();
            let sni = sni_host.clone();
            let cfg = Arc::clone(&tls_config);

            async move {
                let tcp = TcpStream::connect(&addr).await?;
                let _ = tcp.set_nodelay(true);

                let server_name = ServerName::try_from(sni)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
                let connector = TlsConnector::from(cfg);
                let tls_stream = connector.connect(server_name, tcp).await?;

                let (_, session) = tls_stream.get_ref();
                if session.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "TLS downgrade detected: connection is not TLS 1.3",
                    ));
                }

                Ok::<_, std::io::Error>(TokioIo::new(tls_stream))
            }
        }))
        .await?;

    Ok(channel)
}
