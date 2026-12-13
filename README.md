# Sovereign Edge — Geo-Fenced Zero-Trust Control Plane & Distributed Telemetry Spine

Sovereign Edge is a multi-region distributed infrastructure platform enforcing **cryptographically provable jurisdictional data residency** and **Zero-Trust workload identity** across `eu-central` (GDPR), `in-west` (India DPDP), and `us-east` (FedRAMP-style sovereign isolation).

## Monorepo Layout

| Directory | Stack | Responsibility |
| :--- | :--- | :--- |
| `proto/` | Protobuf v3 | Canonical wire contracts (`identity`, `policy`, `telemetry`, `audit`, `control`) + generated Go bindings |
| `control-plane/` | Go 1.23+ | 3-node Embedded Raft Consensus, Hierarchical SPIFFE PKI, Revocation Engine, Policy Compiler, Regional KMS |
| `gateway/` | Go 1.23+ | Strict TLS 1.3 mTLS Boundary Gateway, Signed Geo-Claim Verifier, Quarantine FSM, Envelope Encryption |
| `edge-agent/` | Rust (Stable) | Zero-Unsafe Tokio/Tonic/Rustls Agent, 70%-TTL Cert Rotator, CRC32C+Zstd Disk WAL, Inline DLP, AIMD Pacing |
| `audit-ledger/` | Go 1.23+ | RFC 6962 SHA-256 Merkle Transparency Log, Signed Tree Heads, Inclusion/Consistency Proofs & `sovereign-audit` CLI |
| `telemetry-spine/` | Go + NATS + ClickHouse | Region-Isolated JetStream Backbone & Columnar Analytical Ingestion |
| `web/` | React + TS + Vite + Tailwind | Real-Time Operations & Red-Team War-Room Console |
| `deploy/` | Docker Compose + K8s | Multi-Region Network-Isolated Compose Stack, Strict `NetworkPolicy` K8s Manifests & Grafana Dashboards |
| `tests/chaos/` | Go 1.23+ | 8-Scenario Adversarial Red-Team & Fault-Injection Verification Suite |
| `docs/` | Markdown + Mermaid | [Architecture](docs/ARCHITECTURE.md), [Threat Model](docs/THREAT_MODEL.md), [Protocol Spec](docs/PROTOCOL.md), [ADRs](docs/adr/) |

## Verification Runners

- **Windows PowerShell:** `.\scripts\verify.ps1 -Phase phase0`
- **Linux / WSL2 / macOS (or GNU Make):** `make verify-phase0`
