# Sovereign Edge — System Architecture Specification

**Status:** Approved (Principal Architecture Baseline)
**Scope:** Geo-Fenced Zero-Trust Control Plane, Regional Enforcement Gateways, Rust Edge Fleet, and Tamper-Evident Telemetry Spine
**Regions:** `eu-central` (GDPR), `in-west` (India DPDP), `us-east` (FedRAMP-style Sovereign Isolation)

---

## 1. Architectural Vision & Core Invariants

Sovereign Edge is a multi-region distributed infrastructure platform engineered to enforce **cryptographically provable jurisdictional data residency** and **Zero-Trust workload identity** across untrusted WAN links and intermittently disconnected edge fleets.

Unlike conventional perimeter firewalls or metadata-tag routing systems that rely on mutable headers or cooperative routers, Sovereign Edge binds **workload identity, geographic jurisdiction, policy authorization, transport cryptography, and storage encryption** into a single verifiable chain of trust.

### Non-Negotiable System Invariants

| Invariant ID | Formal Guarantee | Enforcement Mechanism |
| :--- | :--- | :--- |
| **INV-1 (Transport Residency)** | An edge node attested in region $R_a$ can never establish a TLS session with a gateway in region $R_b$ ($R_a \neq R_b$). | TLS 1.3 mTLS anchored strictly to region-scoped Intermediate CAs with X.509 URI constraints (`spiffe://sovereign-edge/region/<R>/...`) and explicit peer-chain region verification. |
| **INV-2 (Cryptographic Residency)** | Sovereign payloads (`RESTRICTED_PII`, `SOVEREIGN_STRICT`) ingested in region $R_a$ are cryptographically indecipherable outside $R_a$. | Per-region Master KEKs mint rotating AES-256-GCM DEKs bound to region AAD (`region_id \|\| tenant_id \|\| classification`). Keys never traverse cross-region links. |
| **INV-3 (Zero-Loss Edge Durability)** | Zero telemetry events are lost across arbitrary regional WAN blackouts or ungraceful `SIGKILL` restarts up to configured disk capacity. | Segmented disk Write-Ahead Log (WAL) with CRC32C frame checksums, monotonic sequence numbers, `fsync` batch durability, Zstd compression, and idempotent store-and-forward drain. |
| **INV-4 (Sub-250ms Revocation)** | Compromised workload identities are severed across all active regional gRPC streams within $< 250\text{ ms}$ (p99 under a 100-node storm). | Monotonic Raft revocation epochs pushed via compact delta streams and Bloom filter snapshots over dedicated Control-Plane-to-Gateway gRPC streams, triggering immediate stream abort. |
| **INV-5 (Tamper-Evident Auditability)** | Any historical mutation, deletion, or insertion of a security decision is detectable down to the exact leaf index. | RFC 6962 SHA-256 Merkle Transparency Log with domain-separated leaf/interior hashing, Ed25519 Signed Tree Heads (STH), Inclusion Proofs, and Consistency Proofs. |

---

## 2. Multi-Plane Topology & Trust Boundaries

The platform is partitioned into five strictly isolated planes using a polyglot systems stack tailored to each plane's failure domain and latency profile:

1. **Control & Consensus Plane (`control-plane/` — Go):** 3-node Raft cluster managing global PKI hierarchy metadata, regional policy compilation & signing, revocation epochs, node trust state, regional KMS orchestration, and SSE operator telemetry.
2. **Sovereign Boundary Enforcement Plane (`gateway/` — Go):** Region-pinned ingress gateways terminating TLS 1.3 mTLS, verifying signed cryptographic geo-claims, enforcing deterministic sub-millisecond geo-fence policies, applying per-node token-bucket rate limits, and sealing telemetry with regional AES-256-GCM envelope encryption.
3. **Edge Data & Identity Plane (`edge-agent/` — Rust):** Autonomous zero-unsafe edge forwarder performing Ed25519 hardware-rooted attestation, zero-downtime certificate rotation at 70% TTL, inline zero-allocation DLP classification, crash-safe segmented WAL buffering, and AIMD backpressure pacing.
4. **Telemetry & Transparency Spine (`telemetry-spine/` & `audit-ledger/` — Go, NATS JetStream, ClickHouse):** Region-isolated JetStream accounts preventing sovereign cross-border subject mirroring, memory-bounded ClickHouse analytical rollups, and an RFC 6962 Merkle transparency ledger with standalone `sovereign-audit` verification CLI.
5. **Operations & Red-Team War-Room (`web/` — React, TypeScript, Vite, Tailwind):** Real-time topology visualizer, mTLS TTL monitor, latency/throughput telemetry inspector, Merkle proof explorer, and live chaos injection console.

```mermaid
flowchart TB
    subgraph TrustZone_Untrusted["Untrusted Edge & WAN Zone"]
        EA_EU["Rust Edge Agent (eu-central)\nInline DLP + Segmented WAL + AIMD"]
        EA_IN["Rust Edge Agent (in-west)\nInline DLP + Segmented WAL + AIMD"]
        EA_US["Rust Edge Agent (us-east)\nInline DLP + Segmented WAL + AIMD"]
    end

    subgraph TrustZone_EU["Sovereign Boundary: eu-central (GDPR)"]
        GW_EU["Boundary Gateway (eu-central)\nTLS 1.3 mTLS + Geo Verifier + Envelope KMS"]
        NATS_EU["NATS JetStream (EU Account)\nCross-Region Mirror Guard"]
        CH_EU["ClickHouse Partition (eu-central)\nEncrypted Sovereign Rollups"]
        GW_EU --> NATS_EU --> CH_EU
    end

    subgraph TrustZone_IN["Sovereign Boundary: in-west (DPDP)"]
        GW_IN["Boundary Gateway (in-west)\nTLS 1.3 mTLS + Geo Verifier + Envelope KMS"]
        NATS_IN["NATS JetStream (IN Account)\nCross-Region Mirror Guard"]
        CH_IN["ClickHouse Partition (in-west)\nEncrypted Sovereign Rollups"]
        GW_IN --> NATS_IN --> CH_IN
    end

    subgraph TrustZone_US["Sovereign Boundary: us-east (FedRAMP-Style)"]
        GW_US["Boundary Gateway (us-east)\nTLS 1.3 mTLS + Geo Verifier + Envelope KMS"]
        NATS_US["NATS JetStream (US Account)\nCross-Region Mirror Guard"]
        CH_US["ClickHouse Partition (us-east)\nEncrypted Sovereign Rollups"]
        GW_US --> NATS_US --> CH_US
    end

    subgraph TrustZone_Control["Consensus & Transparency Core (net-ctrl)"]
        CP1["Control Plane Node 1 (Raft Leader)\nPKI + Policy Compiler + Revocation"]
        CP2["Control Plane Node 2 (Raft Follower)"]
        CP3["Control Plane Node 3 (Raft Follower)"]
        LEDGER["RFC 6962 Merkle Audit Ledger\nSHA-256 Tree + Ed25519 STH"]
        WEB["War-Room Console (React/TS)\nLive SSE + Chaos Triggers"]
        CP1 <--> CP2
        CP2 <--> CP3
        CP1 <--> CP3
        CP1 --> LEDGER
        WEB <--> CP1
    end

    EA_EU == "TLS 1.3 mTLS (EU ICA Only)" ==> GW_EU
    EA_IN == "TLS 1.3 mTLS (IN ICA Only)" ==> GW_IN
    EA_US == "TLS 1.3 mTLS (US ICA Only)" ==> GW_US

    CP1 -. "Signed Policy Bundles + Revocation Deltas" .-> GW_EU
    CP1 -. "Signed Policy Bundles + Revocation Deltas" .-> GW_IN
    CP1 -. "Signed Policy Bundles + Revocation Deltas" .-> GW_US

    GW_EU -. "Signed Security Audit Events" .-> LEDGER
    GW_IN -. "Signed Security Audit Events" .-> LEDGER
    GW_US -. "Signed Security Audit Events" .-> LEDGER
```

---

## 3. Control Plane & Raft Consensus State Machine

The Control Plane eliminates split-brain policy or revocation state through a 3-node embedded Raft cluster (`hashicorp/raft` backed by BoltDB stable/log stores and periodic snapshot compaction).

### 3.1 Replicated FSM Buckets
All mutating operations pass through strongly typed deterministic Raft log commands applied identically across replicas:
- `nodes/<node_id>`: Node registration record, hardware Ed25519 public key fingerprint, assigned region, cluster ID, trust state (`PENDING`, `ACTIVE`, `QUARANTINED`, `REVOKED`), last attested epoch.
- `nonces/<nonce_hex>`: Bounded TTL sliding window of consumed attestation challenge nonces preventing replay attacks across leader failovers.
- `pki/intermediates/<region>`: Region-scoped Intermediate CA metadata, serial watermarks, X.509 URI constraints, and CRL/epoch pointers.
- `revocations/<epoch>`: Monotonic `uint64` revocation epoch mapping to revoked certificate serials, SPIFFE IDs, revocation reason codes, and timestamp.
- `policies/<version>`: Immutable compiled policy bundles, jurisdiction rule ASTs, SHA-256 content digest, and Control Plane Ed25519 signature.
- `kms/metadata/<region>/<tenant_id>`: Key rotation epochs, active DEK key IDs, and crypto-shredding tombstones (raw regional KEK material remains isolated inside the regional KMS boundary).

### 3.2 Follower Read / Write Routing
- Write RPCs (`AttestNode`, `RevokeNode`, `PublishPolicyBundle`, `QuarantineNode`, `ShredTenantKeys`) arriving at a Raft follower are transparently proxied over internal mTLS/gRPC to the current Raft leader address reported by Raft leadership observation.
- Read RPCs support configurable consistency: `LINEARIZABLE` (`raft.VerifyLeader()`) for attestation/revocation verification and `BOUNDED_STALE` for high-frequency War-Room UI metrics.

---

## 4. Hierarchical Zero-Trust PKI & Workload Lifecycle

```mermaid
flowchart TD
    ROOT["Offline Root CA\nECDSA P-384 | Self-Signed | 10y TTL"]
    ICA_EU["Intermediate CA: eu-central\nECDSA P-384 | URI Constraint: spiffe://sovereign-edge/region/eu-central/"]
    ICA_IN["Intermediate CA: in-west\nECDSA P-384 | URI Constraint: spiffe://sovereign-edge/region/in-west/"]
    ICA_US["Intermediate CA: us-east\nECDSA P-384 | URI Constraint: spiffe://sovereign-edge/region/us-east/"]

    LEAF_EU["Ephemeral Edge Leaf Cert\nECDSA P-256 | TTL: 5m (Rotates @ 70%)\nspiffe://sovereign-edge/region/eu-central/cluster/c1/node/eu-01"]
    LEAF_IN["Ephemeral Edge Leaf Cert\nECDSA P-256 | TTL: 5m (Rotates @ 70%)\nspiffe://sovereign-edge/region/in-west/cluster/c1/node/in-01"]
    LEAF_US["Ephemeral Edge Leaf Cert\nECDSA P-256 | TTL: 5m (Rotates @ 70%)\nspiffe://sovereign-edge/region/us-east/cluster/c1/node/us-01"]

    ROOT --> ICA_EU --> LEAF_EU
    ROOT --> ICA_IN --> LEAF_IN
    ROOT --> ICA_US --> LEAF_US
```

### 4.1 Zero-Downtime Attestation, Ingestion & Revocation Sequence

```mermaid
sequenceDiagram
    autonumber
    participant EA as Rust Edge Agent (eu-central)
    participant CP as Control Plane (Raft Leader)
    participant GW as Boundary Gateway (eu-central)
    participant AL as RFC 6962 Merkle Ledger

    EA->>CP: RequestAttestationChallenge(node_id, region="eu-central", pubkey_ed25519)
    CP-->>EA: Challenge(nonce_32b, expires_at, leader_epoch)
    EA->>CP: SubmitAttestation(nonce_32b, quote_hash, sig_ed25519, csr_p256)
    Note over CP: Raft Apply: consume nonce, verify Ed25519 quote, mint P-256 Leaf via EU ICA
    CP->>AL: AppendAuditLeaf(NODE_ATTESTED, spiffe_id, cert_serial)
    CP-->>EA: IssuedCertificate(leaf_pem, eu_ica_pem, root_pem, ttl=300s, geo_token_signed)

    EA->>GW: TLS 1.3 mTLS Handshake (ClientCert=EU Leaf) + Signed Geo-Claim Header
    Note over GW: Verify TLS 1.3, Chain->EU ICA, SPIFFE Region=="eu-central", Geo-Claim Sig & RTT
    GW<<->>EA: Bidirectional StreamTelemetry (Zstd Batches <-> Ack + Backpressure Signal)

    Note over EA: 70% TTL Reached (210s) -> Background Renewal Task
    EA->>CP: RenewCertificate(mTLS Auth, new_csr_p256)
    CP-->>EA: NewIssuedCertificate(new_serial)
    Note over EA: Atomic ArcSwap of Rustls ClientCertResolver (Zero Dropped Packets)

    Note over CP,GW: Compromise Detected -> Operator / Automated Quarantine Triggers Revocation
    CP->>GW: PushRevocationDelta(epoch=N+1, serial, spiffe_id, bloom_filter)
    GW->>EA: gRPC Stream Abort (PERMISSION_DENIED: Certificate Revoked @ Epoch N+1)
    GW->>AL: AppendAuditLeaf(STREAM_SEVERED_REVOKED, spiffe_id, latency_ms)
```

---

## 5. Deterministic Sub-Millisecond Geo-Fence Policy Engine

To guarantee **$< 1\text{ ms}$ p99** policy evaluation latency under $50,000+\text{ events/sec}$ load without garbage-collection spikes or interpreter lock contention:

1. **Compiled Immutable Rule AST:** Policies authored in declarative Sovereign Policy YAML/JSON specs are compiled by the Control Plane into flat, cache-line-friendly lookup tables indexed by `(source_region, classification, target_region)` with pre-compiled CIDR/ASN radix tries and compliance-regime bitmasks (`REGIME_GDPR`, `REGIME_DPDP`, `REGIME_FEDRAMP`).
2. **Cryptographic Bundle Verification:** Every compiled policy bundle carries `version`, `compiled_at_unix_ns`, `sha256_digest`, and an Ed25519 signature produced by the Control Plane Policy Signing Key. Gateways verify the Ed25519 signature prior to atomic `atomic.Pointer[CompiledBundle]` swap.
3. **Default-Deny Semantics:** Any missing rule, unknown data classification, expired bundle signature, or cross-border mismatch for `RESTRICTED_PII` / `SOVEREIGN_STRICT` deterministically returns `DENY` + `ACTION_QUARANTINE` if exfiltration markers are present.

---

## 6. Regional KMS & Crypto-Shredding Architecture

- **Strict Regional Key Isolation:** Each region (`eu-central`, `in-west`, `us-east`) operates an isolated `RegionalKeyManager` holding a region-pinned 256-bit Master Key Encryption Key ($\text{KEK}_R$). $\text{KEK}_R$ is never serialized into global Raft snapshots or transmitted across regional boundaries.
- **Envelope Encryption:** For every `(region, tenant_id, key_epoch)` tuple, $\text{KEK}_R$ wraps a unique 256-bit Data Encryption Key ($\text{DEK}_{R,T,E}$) using AES-256-GCM. Telemetry batches are encrypted under $\text{DEK}_{R,T,E}$ with Additional Authenticated Data:
  $$\text{AAD} = \text{region\_id} \parallel \text{tenant\_id} \parallel \text{classification} \parallel \text{sequence\_no}$$
  Attempting to decrypt an `eu-central` ciphertext inside `us-east` fails both because $\text{KEK}_{\text{us-east}}$ cannot unwrap the DEK and because AAD binding rejects altered region identifiers.
- **Cryptographic Shredding (`ShredTenantKeys`):** Executing a right-to-erasure or emergency tenant purge zeroes and deletes all $\text{DEK}_{R,T,*}$ key material from memory and persistent key slots, writes an immutable `TENANT_CRYPTO_SHREDDED` tombstone through Raft and the RFC 6962 Merkle Audit Ledger, and renders all historical ciphertexts in JetStream and ClickHouse permanently unrecoverable ($2^{256}$ brute-force bound).

---

## 7. Rust Edge Agent Internals: WAL, Inline DLP & AIMD Backpressure

### 7.1 Crash-Safe Segmented Disk WAL
- Fixed-size segment files (`segment_00000000000000000001.wal`, configurable max 16 MiB per segment, bounded total ring capacity) with an atomic `wal.cursor` checkpoint file recording the highest gateway-acknowledged sequence number.
- Each frame encodes: `Magic (4B: 0x534F5657 "SOVW") | Header/Payload CRC32C (4B) | Monotonic SeqNo (8B) | TimestampNs (8B) | Flags (1B: Zstd/Classification) | PayloadLen (4B) | Zstd-Compressed Batch Bytes`.
- On startup after `SIGKILL` or power loss, the recovery scanner validates every frame's CRC32C checksum, truncates any torn tail write cleanly at the last valid frame boundary, and resumes draining strictly from `acked_seq_no + 1`.
- Cross-platform file hygiene: explicit file handle drop and sync semantics ensure deterministic segment rotation and cleanup on both Linux (`ext4`/`xfs`) and Windows (`NTFS`).

### 7.2 Zero-Allocation Inline DLP Pre-Classifier
- Single-pass `aho-corasick` automaton + deterministic validation passes (e.g., Luhn / Mod-97 IBAN verification, Verhoeff / structural Aadhaar & PAN pattern checks, US SSN structure, high-entropy bearer/API secret prefixes) classify payloads into `PUBLIC`, `RESTRICTED_PII`, or `SOVEREIGN_STRICT` **before** WAL persistence or wire transmission, upgrading residency tags automatically even if an application developer mislabeled a payload as `PUBLIC`.

### 7.3 AIMD Flow Control
- **Additive Increase:** When gateway batch ACKs arrive below target RTT threshold ($< 25\text{ ms}$) with `BackpressureSignal == NORMAL`, batch window size increments linearly ($W \leftarrow \min(W_{\max}, W + \Delta_{\text{inc}})$).
- **Multiplicative Decrease:** Upon `CONGESTED` signal, elevated ACK latency, or `RESOURCE_EXHAUSTED`, window size halves immediately ($W \leftarrow \max(W_{\min}, W / 2)$) and inter-flush pacing backs off smoothly while new events spill seamlessly into the local segmented WAL.

---

## 8. Observability, Deployment & Chaos Verification

- **Telemetry & Tracing:** W3C `traceparent` headers propagate across Rust Tonic metadata -> Go Gateway gRPC interceptors -> Control Plane & Audit Ledger, exporting metrics to Prometheus (`/metrics`) and pre-provisioned Grafana dashboards.
- **Workstation-Friendly Multi-Region Isolation:** Docker Compose assigns dedicated bridge networks (`net-eu`, `net-in`, `net-us`, `net-ctrl`) and explicit container memory caps (ClickHouse capped to `< 1.5 GiB`, NATS JetStream capped to `256 MiB` per region) so the entire 3-region + 3-node Raft topology runs comfortably within 16 GB system RAM.
- **Production Kubernetes Posture:** Per-region namespaces, default-deny L3/L4 `NetworkPolicy` manifests, `PodSecurity` `restricted` labels, non-root distroless/minimal runtime images, `/healthz` and `/readyz` probes, and HorizontalPodAutoscalers.
