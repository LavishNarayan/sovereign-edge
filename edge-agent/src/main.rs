#![forbid(unsafe_code)]

use sovereign_edge_agent::{init_tls13_crypto_provider, is_valid_sovereign_region};
use tracing::info;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    init_tls13_crypto_provider();

    let region = std::env::var("SOVEREIGN_REGION").unwrap_or_else(|_| "eu-central".to_string());
    assert!(
        is_valid_sovereign_region(&region),
        "invalid SOVEREIGN_REGION: {region}"
    );

    info!(
        region = %region,
        version = env!("CARGO_PKG_VERSION"),
        "Sovereign Edge Agent bootstrap initialized (TLS 1.3 strict mode)"
    );
}
