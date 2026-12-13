# ADR 0003: Hierarchical Region-Scoped SPIFFE PKI & Ephemeral mTLS Identities

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** Principal Distributed Systems & Security Architecture

## Context
Conventional distributed systems often deploy a single flat Cluster CA where every workload certificate chains to the same Intermediate CA and jurisdiction is merely asserted via an application header (`X-Region: eu-central`) or static IP allowlist. If a single regional CA or edge node is compromised in a flat PKI, nothing at the TLS handshake layer prevents that node from authenticating to a gateway in another legal jurisdiction.

## Decision
We enforce **cryptographic jurisdictional isolation directly inside the X.509 certificate hierarchy**:
1. **Offline-Style Root CA (ECDSA P-384):** Self-signed root trust anchor signing *only* Region-Scoped Intermediate CAs (`pathLenConstraint = 1`).
2. **Region-Scoped Intermediate CAs (ECDSA P-384):** Dedicated Intermediate CAs per sovereign jurisdiction (`eu-central`, `in-west`, `us-east`) configured with `pathLenConstraint = 0` and strict X.509 URI namespace constraints (`PermittedURIDomains` / custom verifier invariant) confining all issued SANs to `spiffe://sovereign-edge/region/<region>/`.
3. **Short-Lived Leaf Certificates (ECDSA P-256):** Ephemeral workload identities (5-minute TTL in active demo/chaos mode, auto-rotated transparently at 70% TTL) issued only after Ed25519 challenge-response hardware quote attestation.
4. **Dual-Layer Revocation:** While short TTLs bound maximum exposure windows, active compromises cannot wait 5 minutes; therefore, we pair short-lived certificates with real-time monotonic epoch + Bloom filter gRPC push streams achieving $< 250\text{ ms}$ p99 stream termination.

## Consequences
- **Positive:** Cross-region mTLS connections (`eu-central` leaf -> `us-east` gateway) fail deterministically during the TLS 1.3 cryptographic handshake before a single application byte is parsed; background 70%-TTL atomic certificate hot-swapping eliminates certificate-expiry outages.
- **Negative / Mitigated:** Higher signing frequency on the Control Plane due to short leaf TTLs, mitigated by fast ECDSA P-256 scalar multiplication ($\sim 30\ \mu\text{s}$ per signature on modern x86_64).

## Alternatives Considered
- **Static API Keys / JWT Bearer Tokens Without mTLS:** Vulnerable to bearer token theft/replay if leaked and lack transport-layer cryptographic channel binding.
- **Single Global Intermediate CA + Application-Layer Region Claims:** Rejected because an application bug in header middleware could allow cross-region data ingress, whereas pinning each regional gateway's `RootCAs`/`ClientCAs` pool to its own Regional Intermediate CA makes cross-border handshakes cryptographically impossible.
