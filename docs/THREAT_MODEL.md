# Sovereign Edge — Threat Model, STRIDE Analysis & Attack Trees

**Classification:** Security Architecture Baseline
**Methodology:** Microsoft STRIDE + Adversary Capability Matrix + Formal Attack Trees
**Verification Mapping:** Automated Phase 1–7 Unit, Fuzz, Race, and 8-Scenario Chaos Red-Team Suite

---

## 1. Adversary Profiles & Trust Assumptions

### 1.1 In-Scope Adversaries
1. **Compromised Edge Host (`ADV-EDGE`):** Full root/memory access on a single edge node in `eu-central`. Possesses that node's current short-lived leaf keypair and hardware signing key until revoked, can forge arbitrary application payloads, spoof client metadata headers, replay previously captured attestation handshakes, and attempt direct TCP/TLS connections to `us-east` or `in-west` gateways.
2. **Active WAN Man-in-the-Middle (`ADV-WAN`):** Controls BGP routing and packet transit between edge fleets and regional gateways. Can drop, reorder, delay, replay, inject, or attempt TLS protocol/cipher downgrade attacks, as well as simulate regional WAN blackouts.
3. **Malicious / Compromised Insider or Rogue Operator (`ADV-INSIDER`):** Attempts to push unsigned or tampered policy bundles, exfiltrate encrypted regional telemetry snapshots from `eu-central` storage into `us-east`, or silently alter/delete historical audit log entries in disk storage to cover tracks.
4. **Volumetric Denial-of-Service & Resource Exhaustion (`ADV-DOS`):** Floods gateways with high-rate telemetry streams, oversized protobuf frames, or high-ratio Zstd decompression bombs aiming to trigger OOM kills on edge agents or boundary gateways.

### 1.2 Trusted Computing Base (TCB) Assumptions
- Standard cryptographic hardness assumptions hold for **ECDSA P-384 / P-256**, **Ed25519 (RFC 8032)**, **AES-256-GCM (NIST SP 800-38D)**, and **SHA-256 (FIPS 180-4)**.
- At least a quorum ($\lfloor N/2 \rfloor + 1 = 2$ of $3$) of Control Plane Raft nodes remain uncompromised.
- The offline Root CA private key (ECDSA P-384) is air-gapped post-bootstrap; each Region-Scoped Intermediate CA private key is confined to PKI signing routines enforcing strict X.509 URI constraints.

---

## 2. Trust Boundary Inventory

| Boundary ID | Transition | Untrusted Side | Enforcing Control Point |
| :--- | :--- | :--- | :--- |
| **TB-1** | Unattested Edge $\rightarrow$ Control Plane Attestation Endpoint | Raw edge process requesting initial SPIFFE identity | Ed25519 challenge-response quote verifier + Raft-replicated single-use 32-byte nonce store |
| **TB-2** | Attested Edge $\rightarrow$ Regional Boundary Gateway | Edge workload over untrusted public WAN | Strict TLS 1.3 mTLS, Region-Scoped Intermediate CA chain check, SPIFFE URI SAN parser, Signed Geo-Claim + RTT envelope check |
| **TB-3** | Control Plane $\rightarrow$ Regional Boundary Gateway | Policy & revocation distribution channel | Ed25519-signed immutable policy bundles + monotonic revocation epoch verification |
| **TB-4** | Regional Gateway $\rightarrow$ Regional Telemetry Spine (NATS / ClickHouse) | Normalized telemetry entering persistence | Regional KMS AES-256-GCM envelope encryption (region-bound AAD) + NATS cross-region account mirror block |
| **TB-5** | Audit Producers $\rightarrow$ Persistent Audit Storage | Disk / DB storage administrator access | RFC 6962 SHA-256 Merkle Tree + Ed25519 Signed Tree Heads + external `sovereign-audit` consistency/inclusion verification |

---

## 3. Comprehensive STRIDE Threat Matrix

| Category | Threat Vector | Target Boundary | Concrete Mitigation in Sovereign Edge | Automated Verification Proof |
| :--- | :--- | :--- | :--- | :--- |
| **S — Spoofing** | Edge node in `eu-central` connects to `us-east` gateway claiming US identity or presenting EU mTLS cert | **TB-2** | `us-east` gateway TLS config & peer verifier anchor exclusively to `us-east` Intermediate CA + X.509 URI constraint `spiffe://sovereign-edge/region/us-east/`. Handshake rejected before application frame processing. | Phase 3 mTLS tests & Chaos Scenario #1, #3 |
| **S — Spoofing** | Attacker replays captured Ed25519 attestation response to mint duplicate leaf certificate | **TB-1** | Challenge nonces are 256-bit CSPRNG values committed to Raft state upon consumption (`nonces/<hex>`) with strict 60s expiry window. Second use deterministically fails across all Raft leaders/followers. | Phase 1 Raft replay tests & Chaos Scenario #2 |
| **S — Spoofing** | Edge node tunnels traffic over VPN to spoof physical jurisdiction while holding valid cert | **TB-2** | Cryptographic Geo-Claim Verifier checks signed geo-attestation token (ASN/CIDR subnet binding, monotonic anti-replay nonce, and measured handshake RTT against regional physical speed-of-light envelope). Violation triggers immediate **Node Quarantine**. | Phase 3 Geo-Claim unit tests & Chaos Scenario #1 |
| **T — Tampering** | Active MITM downgrades TLS 1.3 to TLS 1.2 RSA/CBC cipher or alters in-flight frames | **TB-2** | `MinVersion: tls.VersionTLS13` enforced in Go `crypto/tls` and Rust `rustls` (TLS $\le 1.2$ disabled at compile/config level). | Phase 3 TLS downgrade test & Chaos Scenario #5 |
| **T — Tampering** | Compromised disk admin flips 1 bit in historical security audit record or truncates tail entries | **TB-5** | RFC 6962 Merkle Tree hashes leaves (`SHA256(0x00 \|\| leaf)`) and interior nodes (`SHA256(0x01 \|\| L \|\| R)`). `sovereign-audit` verifies Ed25519 STH, inclusion proofs, and consistency proofs across checkpoints, pinpointing exact tampered leaf index. | Phase 5 tamper tests & Chaos Scenario #6 |
| **T — Tampering** | Forged or modified policy bundle injected into Gateway hot-reload path | **TB-3** | Gateways reject any policy bundle whose SHA-256 digest and Ed25519 signature do not validate against the pinned Control Plane Policy Public Key or whose version regresses ($\le \text{current\_version}$). | Phase 2 bundle signature & fuzz tests |
| **R — Repudiation** | Quarantined workload or tenant denies attempted cross-border exfiltration or key shredding event | **TB-2 / TB-5** | Every attestation, policy denial, quarantine transition, revocation, and crypto-shredding operation emits a canonically serialized audit event signed and committed to the append-only Merkle ledger. | Phase 5 STH & Inclusion Proof verification |
| **I — Information Disclosure** | Developer mislabels EU IBAN / India Aadhaar / US SSN payload as `PUBLIC`, bypassing residency rules | **Edge / TB-2** | Rust Edge Agent executes zero-allocation inline DLP pre-classifier (`aho-corasick` + structural validators) upgrading classification to `SOVEREIGN_STRICT` / `RESTRICTED_PII` prior to WAL write and egress. | Phase 4 DLP classifier tests |
| **I — Information Disclosure** | Database snapshot from `eu-central` copied to `us-east` environment or tenant exercises GDPR erasure | **TB-4** | Payloads stored as AES-256-GCM ciphertexts sealed with regional DEKs wrapped by non-exportable `eu-central` KEK and region-bound AAD. Crypto-Shredding API destroys tenant DEKs on demand. | Phase 2 cross-region decrypt & crypto-shred tests |
| **D — Denial of Service** | Malicious node sends 100x Zstd decompression bomb or floods gateway with 500k msg/sec | **TB-2** | Per-node token-bucket rate limiter, strict gRPC `MaxRecvMsgSize`, streaming bounded Zstd decoder (`io.LimitReader` / max decompressed frame cap), and AIMD backpressure signaling prevent OOM. | Phase 3/4 stress tests & Chaos Scenario #8 |
| **D — Denial of Service** | Regional WAN blackout combined with ungraceful `SIGKILL` crash on edge node | **Edge** | Segmented disk WAL with CRC32C frame headers recovers torn tail writes and drains strictly in monotonic sequence order with idempotency deduplication upon WAN heal. | Phase 4 WAL crash tests & Chaos Scenario #7 |
| **E — Elevation of Privilege** | Compromised edge node continues streaming for minutes after detection due to cert TTL remaining | **TB-2 / TB-3** | Real-Time Revocation Engine broadcasts monotonic epoch delta + Bloom filter over gRPC push streams to all gateways, severing active streams mid-flight in $< 250\text{ ms}$ p99. | Phase 1/3 revocation tests & Chaos Scenario #4 |

---

## 4. Formal Attack Trees

### 4.1 Attack Tree A: Cross-Border Sovereign Data Exfiltration (`eu-central` $\rightarrow$ `us-east`)

```mermaid
flowchart TD
    GOAL_A["Goal: Exfiltrate EU Sovereign PII to us-east"]

    PATH_A1["Vector 1: Direct Transport Egress\nConnect EU Edge Agent to us-east Gateway"]
    PATH_A2["Vector 2: Classification Downgrade\nTag EU IBAN/PII Payload as PUBLIC"]
    PATH_A3["Vector 3: Storage / Backbone Leak\nMirror NATS Stream or Copy ClickHouse Disk to US"]
    PATH_A4["Vector 4: Geo-Spoofing\nObtain US Cert from EU Host via VPN"]

    MIT_A1["BLOCKED: TLS 1.3 mTLS Rejects EU ICA\nX.509 URI SAN != region/us-east"]
    MIT_A2["BLOCKED: Rust Inline DLP Classifier\nUpgrades Payload to SOVEREIGN_STRICT at Edge"]
    MIT_A3["BLOCKED: NATS Cross-Account Guard +\nAES-256-GCM Wrapped by Non-Exportable EU KEK"]
    MIT_A4["BLOCKED: Hardware Key Region Pinning in Raft +\nSigned Geo-Claim Subnet/RTT Envelope Quarantine"]

    GOAL_A --> PATH_A1 --> MIT_A1
    GOAL_A --> PATH_A2 --> MIT_A2
    GOAL_A --> PATH_A3 --> MIT_A3
    GOAL_A --> PATH_A4 --> MIT_A4
```

### 4.2 Attack Tree B: Undetected Audit Suppression or Historical Forgery

```mermaid
flowchart TD
    GOAL_B["Goal: Erase Evidence of Exfiltration Attempt"]

    PATH_B1["Vector 1: Mutate Leaf Bytes on Disk\nFlip Denied Decision to Allowed"]
    PATH_B2["Vector 2: Delete Tail or Middle Audit Record\nRecompute Local Checksums"]
    PATH_B3["Vector 3: Fork Audit Tree History\nPresent Alternate Tree to Auditor"]

    MIT_B1["DETECTED: Leaf Hash Mismatch\nSHA256(0x00 || leaf) Invalidates Root -> Exact Index Reported"]
    MIT_B2["DETECTED: RFC 6962 Consistency Proof Fails\nAgainst Previously Observed Tree Size"]
    MIT_B3["DETECTED: Ed25519 Signed Tree Head (STH)\nCannot Be Forged Without Control Plane Audit Key"]

    GOAL_B --> PATH_B1 --> MIT_B1
    GOAL_B --> PATH_B2 --> MIT_B2
    GOAL_B --> PATH_B3 --> MIT_B3
```

---

## 5. Residual Risks & Operational Hardening

1. **Physical Side-Channel / Cold-Boot on Edge Hardware:** While leaf private keys are ephemeral (5-minute TTL, memory-resident during rotation) and hardware identity keys use Ed25519 attestation, full physical compromise of an edge host allows malicious telemetry injection for that single node's permitted region until anomaly/geo checks quarantine it. *Mitigation:* Per-node rate limits, quarantine state machine, and $< 250\text{ ms}$ global stream severance.
2. **Clock Skew Across Disconnected Fleets:** Severe NTP drift on isolated edge hardware could cause premature mTLS expiration during extended multi-hour WAN blackouts. *Mitigation:* WAL buffers telemetry locally without requiring active TLS during the outage; upon WAN restoration, bootstrap attestation re-establishes fresh time-synchronized credentials before WAL drain.
3. **Parser Memory Safety Bugs on Untrusted Inputs:** Malformed ASN.1 X.509 extensions, crafted Protobuf payloads, or corrupted WAL headers can trigger panics if unchecked. *Mitigation:* Zero-`unsafe` core Rust logic, strict frame size caps prior to allocation, Go `-race` tests, and continuous fuzz testing on attestation, policy, and WAL parsers.
