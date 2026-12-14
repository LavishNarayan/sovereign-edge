-- Sovereign Edge — ClickHouse Columnar Telemetry & Security Rollup Schema (001)
-- Enforces per-region partitioning, encrypted payload persistence, TTL retention,
-- and real-time materialized rollups for regional security & DLP throughput analytics.

CREATE TABLE IF NOT EXISTS sovereign_telemetry_envelopes
(
    envelope_id      String,
    region           LowCardinality(String),
    tenant_id        LowCardinality(String),
    dek_key_id       String,
    key_epoch        UInt64,
    classification   LowCardinality(String),
    first_seq_no     UInt64,
    last_seq_no      UInt64,
    event_count      UInt32,
    ciphertext_bytes UInt32,
    wrapped_dek_b64  String,
    ciphertext_b64   String,
    gateway_id       LowCardinality(String),
    trace_id         String,
    sealed_at        DateTime64(3, 'UTC'),
    ingested_at      DateTime DEFAULT now('UTC')
)
ENGINE = MergeTree()
PARTITION BY (region, toYYYYMMDD(ingested_at))
ORDER BY (region, tenant_id, classification, ingested_at)
TTL ingested_at + INTERVAL 90 DAY DELETE
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS regional_security_stats_rollup
(
    region                  LowCardinality(String),
    window_minute           DateTime,
    envelope_count          UInt64,
    total_events            UInt64,
    total_ciphertext_bytes  UInt64,
    sovereign_strict_events UInt64,
    restricted_pii_events   UInt64,
    public_events           UInt64
)
ENGINE = SummingMergeTree()
PARTITION BY (region, toYYYYMM(window_minute))
ORDER BY (region, window_minute);

CREATE MATERIALIZED VIEW IF NOT EXISTS mv_regional_security_stats
TO regional_security_stats_rollup
AS
SELECT
    region,
    toStartOfMinute(ingested_at) AS window_minute,
    count() AS envelope_count,
    sum(event_count) AS total_events,
    sum(ciphertext_bytes) AS total_ciphertext_bytes,
    sumIf(event_count, classification = 'SOVEREIGN_STRICT') AS sovereign_strict_events,
    sumIf(event_count, classification = 'RESTRICTED_PII') AS restricted_pii_events,
    sumIf(event_count, classification = 'PUBLIC') AS public_events
FROM sovereign_telemetry_envelopes
GROUP BY region, window_minute;

CREATE TABLE IF NOT EXISTS classification_throughput_rollup
(
    region           LowCardinality(String),
    classification   LowCardinality(String),
    tenant_id        LowCardinality(String),
    window_minute    DateTime,
    envelope_count   UInt64,
    event_count      UInt64,
    ciphertext_bytes UInt64
)
ENGINE = SummingMergeTree()
PARTITION BY (region, toYYYYMM(window_minute))
ORDER BY (region, classification, tenant_id, window_minute);

CREATE MATERIALIZED VIEW IF NOT EXISTS mv_classification_throughput
TO classification_throughput_rollup
AS
SELECT
    region,
    classification,
    tenant_id,
    toStartOfMinute(ingested_at) AS window_minute,
    count() AS envelope_count,
    sum(event_count) AS event_count,
    sum(ciphertext_bytes) AS ciphertext_bytes
FROM sovereign_telemetry_envelopes
GROUP BY region, classification, tenant_id, window_minute;
