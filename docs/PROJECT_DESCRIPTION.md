# Sovereign Edge — Project Description, Engineering Trade-Offs & Release Showcase Pack

**Repository:** `https://github.com/LavishNarayan/sovereign-edge`  
**License:** MIT  
**Verification Baseline:** All figures and invariants below are sourced verbatim from [`docs/BENCHMARKS.md`](BENCHMARKS.md), [`docs/ARCHITECTURE.md`](ARCHITECTURE.md), [`docs/THREAT_MODEL.md`](THREAT_MODEL.md), [`docs/PROTOCOL.md`](PROTOCOL.md), and [`tests/chaos/redteam_suite_test.go`](../tests/chaos/redteam_suite_test.go).

---

## 1. GitHub Repository "About" Metadata

### Short Description (`240 / 300` characters)
```text
Geo-fenced Zero-Trust control plane & tamper-evident telemetry spine in Go + Rust: 3-node Raft, regional SPIFFE TLS 1.3 mTLS, 47.56ns policy engine, Dual-AAD KMS crypto-shredding, crash-safe WAL, NATS/ClickHouse & RFC 6962 Merkle audit log.
```

### Recommended GitHub Topics (`20` topics)
```text
distributed-systems, zero-trust, golang, rust, spiffe, mtls, raft-consensus, data-sovereignty, cryptography, merkle-tree, rfc6962, nats-jetstream, clickhouse, grpc, policy-as-code, dlp, chaos-engineering, kubernetes, cybersecurity, telemetry
```

---

## 2. Full Executive Project Description

Modern distributed edge platforms operating across regulated jurisdictions must collect high-frequency operational and security telemetry without violating strict data-residency mandates. Conventional architectures rely on mutable HTTP headers, long-lived bearer JWTs, static IP firewall rules, and cooperative routing layers to keep regional data inside its legal boundary. Under real adversarial conditions—a compromised edge host attempting cross-region egress, an application developer mislabeling regulated PII or API secrets as `PUBLIC`, a VPN-tunneled geo-spoofing attempt, or an operator copying an encrypted database snapshot across regions—soft metadata routing fails because neither transport establishment nor storage decryption is cryptographically bound to jurisdiction.

**Sovereign Edge** solves this by binding workload identity, physical jurisdiction, policy evaluation, envelope cryptography, crash-safe edge buffering, and tamper-evident auditability into a five-plane polyglot infrastructure stack:
1. **Control & Consensus Plane (`control-plane/` — Go 1.23+):** A 3-node embedded Raft cluster (`hashicorp/raft` + BoltDB) orchestrating an offline ECDSA P-384 Root CA, region-constrained ECDSA P-256 Intermediate CAs (`eu-central`, `in-west`, `us-east`), replay-protected Ed25519 challenge-response node attestation, Ed25519-signed compiled policy bundles, per-region KMS metadata, and Kirsch-Mitzenmacher Bloom filter revocation streams.
2. **Sovereign Boundary Enforcement Plane (`gateway/` — Go 1.23+):** Region-pinned TLS 1.3-only mTLS ingress gateways enforcing strict `VerifyConnection` regional Intermediate CA pinning, signed `GeoClaimToken` CIDR/ASN/RTT/nonce verification, an automated Node Quarantine state machine, streaming bounded Zstd decompression-bomb defense, and per-node token-bucket rate limiting with AIMD backpressure directives.
3. **Autonomous Edge Data & Identity Plane (`edge-agent/` — Rust Stable, `#![forbid(unsafe_code)]`):** A zero-unsafe Tokio/Tonic/Rustls daemon performing zero-downtime mTLS certificate rotation at 70% TTL via atomic `ArcSwap` (`ResolvesClientCert`) and make-before-break stream cutover, inline `aho-corasick` + Mod-97/Verhoeff DLP pre-classification before wire egress, a crash-safe 32-byte-header (`"SOVW"`) CRC32C + Zstd segmented disk Write-Ahead Log (WAL), and AIMD batch pacing.
4. **Region-Isolated Telemetry Spine (`telemetry-spine/` — Go, NATS JetStream, ClickHouse):** Multi-account NATS JetStream (`EU_CENTRAL`, `IN_WEST`, `US_EAST`, `SYS`) configured with zero cross-account exports/imports, `Nats-Msg-Id` idempotent deduplication, `512 MiB`-capped ClickHouse `MergeTree` partitions and materialized security rollups, Prometheus `/metrics`, and W3C `traceparent` OpenTelemetry propagation.
5. **RFC 6962 Transparency Ledger & Live War-Room Console (`audit-ledger/` — Go; `web/` — React 19 + TypeScript + Vite + Tailwind v4):** An append-only SHA-256 Merkle tree (`0x00` leaf / `0x01` interior domain separation) producing Ed25519 Signed Tree Heads (`STH`), logarithmic Inclusion and Consistency proofs, a standalone `sovereign-audit` forensic CLI, and a real-time SSE operations console with ticking mTLS TTL bars, interactive Merkle proof inspection, and live red-team chaos triggers.

Regulatory and cryptographic isolation is enforced end-to-end across three compliance regimes: **`GDPR` (`eu-central`)** locks `RESTRICTED_PII` and `SOVEREIGN_STRICT` payloads inside `eu-central` under an explicit allowlist (`DENY_AND_QUARANTINE` on cross-border egress); **`INDIA_DPDP` (`in-west`)** enforces DPDP Act Section 16 negative-list cross-border checks layered with mandatory **RBI Payment System Data Localization (`SECTOR_PAYMENT_RBI`)** pinned strictly to `in-west`; and **`US_FEDRAMP` (`us-east`)** enforces strict `us-east` sovereign boundary isolation. Every accepted sovereign batch is sealed by a strictly isolated `RegionalKMS` holding only its own region's Master KEK in memory, deriving a fresh per-wrap subkey via `HKDF-SHA256` (16-byte CSPRNG salt) and binding canonical `EncryptionContext` (`region || tenant_id || classification || key_version`) as Additional Authenticated Data (AAD) at both the DEK-wrap and payload AES-256-GCM layers—with zero-re-encryption KEK rotation (`RewrapDEK`) and Raft-replicated `ShredTenantKeys` (`clear()` memory zeroization returning `ErrKeyShredded`).

Every architectural invariant is backed by reproducible workstation benchmarks and an automated **8-Scenario Red-Team & Chaos Suite** (`go test -race -v ./tests/chaos/...`):
- **`47.56 ns/op`** (`0 B/op`, `0 allocs/op`, **`21,026,072 evals/sec`**) compiled local policy evaluation (`0.0627 ms` p99 across `3.84M` concurrent evaluations under `-race`, >15x below the `< 1.00 ms` p99 SLO).
- **`14.87 ms` p99** (`12.86 ms` p50) global revocation convergence across a **100-node active TLS 1.3 stream storm** (`21.20 ms` p99 under full `-race` chaos suite, >11x below the `< 250 ms` p99 SLO).
- **`399,755 events/sec`** sustained end-to-end TLS 1.3 mTLS → Geo-Fence Policy → Regional KMS Dual-AAD → NATS JetStream ingestion throughput (~8x above the `50,000+ events/sec` target).
- **`519,348 events/sec` (`32.49 MiB/s`)** Rust `--release` inline DLP scanning and **`157,988 events/sec` (`18.38 MiB/s`)** `fsync`-durable segmented WAL appends (`66,649 events/sec` full CRC32C crash-recovery drain).
- **`8/8` Red-Team Scenarios Defended:** `0` unauthorized cross-border byte leaks, `0` duplicate replay certificates across Raft leader/followers, `0` dropped events across a simultaneous WAN blackout + hard `Process.Kill()` Rust crash (`41/41` events recovered strictly in order), exact zero-based leaf index (`#5`) pinpointing on a single-bit `bbolt` disk flip, and **`+0.10 MiB`–`+0.61 MiB`** post-GC heap delta against a `64 MiB` (`2,092 B` wire, `32,031x` ratio) Zstd decompression bomb (`0` OOMs).

---

## 3. Technical Deep-Dive: Principal Engineering Trade-Offs

### 3.1 Polyglot Plane Split: Go Consensus/Boundary Core vs. `#![forbid(unsafe_code)]` Rust Edge Plane
- **Trade-Off:** Running Go on resource-constrained edge hosts introduces GC pause jitter and higher baseline RSS during multi-hour WAN partitions when the WAL and inline DLP scanner are saturated; conversely, building distributed Raft consensus, X.509 PKI authorities, and embedded multi-account NATS orchestration in Rust adds unnecessary ecosystem friction.
- **Resolution:** Sovereign Edge uses **Go 1.23+** for the Control Plane, Boundary Gateways, Audit Ledger, and NATS/ClickHouse spine (`hashicorp/raft`, `crypto/tls`, `nats-server/v2`, `bbolt`), and **Rust Stable (`#![forbid(unsafe_code)]`)** for the Edge Agent (`64 MiB` container memory cap, deterministic RAII file-handle drops across Linux `ext4` and Windows `NTFS`, `519,348 events/sec` DLP scanning, and lock-free `ArcSwap` client-cert rotation). Wire compatibility is enforced via shared `proto/*.proto` contracts (`sovereign.v1`).

### 3.2 HKDF-SHA256 Per-Wrap Subkeys + Dual-Layer AAD KMS & Crypto-Shredding
- **Trade-Off:** Wrapping millions of rotating tenant DEKs directly under a static regional Master KEK with random 96-bit AES-GCM nonces approaches NIST SP 800-38D's $2^{32}$ invocation birthday bound, while single-layer payload encryption permits cross-tenant or cross-region ciphertext substitution by a storage administrator.
- **Resolution:** Every DEK wrap samples a fresh 16-byte CSPRNG salt and derives a single-use 256-bit wrapping key via `HKDF-SHA256(KEK_region, salt, info)` before sealing with a fresh 12-byte GCM nonce (`446.91 MB/s` seal / `235.26 MB/s` open on 4 KiB envelopes). Canonical `EncryptionContext` (`region`, `tenant_id`, `classification`, `key_version`) is bound as AAD at **both** the KEK→DEK wrap layer and the DEK→payload layer. `RewrapDEK` rotates KEK versions without touching stored payload ciphertexts, and `ShredTenantKeys` replicates a Raft tombstone while zeroizing key slices via `clear()`.

### 3.3 `1 MiB` Sender Zstd Sliding Window vs. `4 MiB` Streaming Gateway Bomb Guard
- **Trade-Off:** Standard Zstd encoders default to an `8 MiB`–`16 MiB` window descriptor on larger multi-event batches, which either forces gateways to permit large per-stream decoder allocations (opening an OOM vector for concurrent malicious streams) or causes legitimate high-throughput batches to trip strict bomb guards.
- **Resolution:** `CompressBatchEvents` pins the sender sliding window to `1 MiB` (`zstd.WithWindowSize(1 << 20)`), while `DecompressBoundedZstd` strictly forbids `DecodeAll`—enforcing `zstd.WithDecoderLowmem(true)`, `WithDecoderMaxWindow(4 MiB)`, `WithDecoderMaxMemory(4 MiB)`, a `32x` max expansion ratio above a `64 KiB` small-batch floor, and incremental `16 KiB` chunked reads through `io.LimitReader`. A `2,092 B` compressed `64 MiB` bomb (`32,031x`) is rejected immediately with `codes.ResourceExhausted` and `+0.10 MiB` post-GC heap delta while sustaining `399,755 events/sec` legitimate ingestion.

### 3.4 Four-Layer Defense-in-Depth Regional Isolation
- **Trade-Off:** Relying on a single policy check creates a single-point failure if misconfigured.
- **Resolution:** Cross-border isolation is enforced independently across four orthogonal layers:
  1. **L3/L4 Network Isolation:** Internal per-region Docker bridge networks (`net-eu`, `net-in`, `net-us` with `internal: true`) and production Kubernetes `pod-security.kubernetes.io/enforce: restricted` namespaces with default-deny regional `NetworkPolicy` manifests.
  2. **L4/L7 Cryptographic Transport:** TLS 1.3 `VerifyConnection` pins each regional gateway exclusively to its own Region-Scoped Intermediate CA (`spiffe://sovereign-edge/region/<region>/...`), rejecting valid certificates from sibling regions during the TLS handshake.
  3. **L7 Broker Account Isolation:** NATS JetStream separates `EU_CENTRAL`, `IN_WEST`, `US_EAST`, and `SYS` accounts with **zero cross-account exports/imports**, causing the broker itself to reject cross-region subscriptions or stream mirrors even on identical subject strings.
  4. **At-Rest Cryptographic Residency:** Payloads are sealed under non-exportable regional KEKs with region-bound AAD before reaching JetStream or ClickHouse.

### 3.5 Decoupled Stream Severance & RFC 6962 Transparency Proofs
- **Trade-Off:** Synchronously fsyncing `bbolt` audit leaves inside the revocation hot loop serializes disk I/O ahead of active stream cancellation, inflating tail severance latency during a 100-node compromise storm.
- **Resolution:** Gateways sever all matching active gRPC stream contexts (`context.CancelFunc`) in memory immediately upon receiving a Raft revocation delta + Kirsch-Mitzenmacher Bloom filter (`626.30 ns/op` lookup), then enqueue structured security audit leaves onto an asynchronous batch-draining gRPC sink with deterministic flush-on-close—achieving **`14.87 ms` p99** severance while committing every event into the RFC 6962 SHA-256 Merkle ledger (`3,655 ns/op` inclusion verification, `3,952 ns/op` non-power-of-2 consistency verification, and offline single-bit disk tamper detection via `sovereign-audit`).

---

## 4. GitHub `v1.0.0` Release Notes Draft

```markdown
# Sovereign Edge v1.0.0 — Geo-Fenced Zero-Trust Control Plane & Distributed Telemetry Spine

Initial production-architecture release of **Sovereign Edge**, a polyglot **Go 1.23+ & Rust (`#![forbid(unsafe_code)]`)** multi-region platform enforcing cryptographically provable jurisdictional data residency (`eu-central` GDPR, `in-west` India DPDP Sec. 16 + RBI localization, `us-east` FedRAMP-style isolation), Zero-Trust SPIFFE workload identity, crash-safe edge telemetry forwarding, and RFC 6962 Merkle audit transparency.

## Key Capabilities
- **3-Node Embedded Raft Control Plane (`control-plane/`):** `hashicorp/raft` + BoltDB consensus, offline ECDSA P-384 Root CA + region-constrained ECDSA P-256 Intermediate CAs, replay-protected Ed25519 node attestation, Ed25519-signed zero-alloc compiled geo-fence policy bundles, isolated Regional KMS (`HKDF-SHA256` + Dual-Layer AAD AES-256-GCM + `RewrapDEK` + `ShredTenantKeys` crypto-shredding), and Kirsch-Mitzenmacher Bloom filter revocation streams.
- **Sovereign Boundary Gateways (`gateway/`):** Strict TLS 1.3-only mTLS (`VerifyConnection` regional ICA pinning), signed `GeoClaimToken` CIDR/ASN/RTT/nonce verifier, automated Node Quarantine FSM, streaming bounded Zstd decompression-bomb defense, and per-node token-bucket rate limiting with AIMD backpressure.
- **Zero-Unsafe Rust Edge Agent (`edge-agent/`):** Autonomous 70%-TTL mTLS rotation (`ArcSwap` `ResolvesClientCert` + make-before-break stream cutover), inline `aho-corasick` + Mod-97 IBAN / Verhoeff Aadhaar / PAN / SSN / secret DLP pre-classifier, 32-byte CRC32C + Zstd segmented disk WAL, and AIMD pacing.
- **Isolated Telemetry Spine & RFC 6962 Merkle Ledger (`telemetry-spine/`, `audit-ledger/`):** Zero-export multi-account NATS JetStream (`EU_CENTRAL`, `IN_WEST`, `US_EAST`, `SYS`), `512 MiB`-capped ClickHouse `MergeTree` rollups, Prometheus + W3C `traceparent` OpenTelemetry, SHA-256 (`0x00`/`0x01`) Merkle ledger with Ed25519 Signed Tree Heads, Inclusion & Consistency proofs, and standalone `sovereign-audit` forensic CLI.
- **Live Operations & Red-Team War-Room Console (`web/`, `deploy/`):** Real-time SSE dark-mode React + TypeScript console, 4 live chaos triggers, Merkle proof inspector, non-root distroless Docker images, 4-network isolated Docker Compose topology (`2,304 MiB` total RAM ceiling), and Restricted PSS + default-deny `NetworkPolicy` Kustomize Kubernetes manifests.

## Verified SLO Benchmarks
- **Compiled Policy Evaluation:** `47.56 ns/op` (`0 B/op`, `0 allocs/op`, `21,026,072 evals/sec`) · `0.0627 ms` p99 under `-race` (`< 1.00 ms` SLO)
- **100-Node Revocation Storm Convergence:** `14.87 ms` p99 (`100/100` active TLS 1.3 streams severed; `< 250 ms` SLO)
- **Sustained End-to-End Telemetry Spine:** `399,755 events/sec` over TLS 1.3 -> Policy -> Dual-AAD KMS -> NATS JetStream (`50,000+` SLO)
- **Rust (`--release`) Edge Plane:** `519,348 events/sec` (`32.49 MiB/s`) inline DLP · `157,988 events/sec` (`18.38 MiB/s`) `fsync` WAL append
- **64 MiB Zstd Bomb Defense:** `2,092 B` wire bomb (`32,031x`) rejected with `ResourceExhausted` and `+0.10 MiB` post-GC heap delta (`0` OOMs)
- **8-Scenario Automated Red-Team Chaos Suite:** `8/8 DEFENDED` (`0` cross-border byte leaks, `0` dropped events across WAN blackout + hard `SIGKILL`, exact leaf `#5` single-bit disk tamper detection)

## 1-Second Verification Quickstart
```bash
go run ./cmd/sovereign-devstack --self-check
cargo run --manifest-path edge-agent/Cargo.toml -- --self-check --region eu-central --node-id eu-edge-01
```
````
