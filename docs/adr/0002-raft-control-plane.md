# ADR 0002: Embedded Raft Consensus for Replicated Control Plane State

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** Principal Distributed Systems & Security Architecture

## Context
The Sovereign Control Plane governs security-critical global invariants: consumed attestation nonces, hardware key-to-region bindings, monotonic certificate revocation epochs, node quarantine states, and signed geo-fence policy versions. Any split-brain condition or stale replica read during leader failover could permit an attacker to replay an attestation challenge nonce on a newly elected leader or bypass an active revocation epoch.

## Decision
We embed **Raft consensus (`hashicorp/raft` + BoltDB/bbolt log and stable stores)** directly inside a 3-node Control Plane cluster rather than relying on an external database (`etcd`, PostgreSQL, or Redis):
1. All state mutations (`REGISTER_CHALLENGE`, `CONSUME_NONCE_ISSUE_CERT`, `REVOKE_IDENTITY`, `QUARANTINE_NODE`, `PUBLISH_POLICY_BUNDLE`, `SHRED_TENANT_DEK`) serialize as deterministic command frames committed through the Raft replicated log before taking external effect.
2. Followers transparently forward mutating gRPC calls to the active Raft leader while supporting `VerifyLeader()` linearizable barrier reads for security decisions.
3. Periodic Raft snapshots compact historical BoltDB log segments to bound disk growth.
4. **Regional Key Exclusion Rule:** Raw regional Master Keys ($\text{KEK}_R$) are *explicitly excluded* from global Raft state so consensus replication itself never becomes a cross-border key leakage vector.

## Consequences
- **Positive:** Zero external database operational dependency; single self-contained binary deployment; mathematically linearizable nonce consumption and monotonic revocation epoch assignment across leader failovers ($f = 1$ fault tolerance in a 3-node quorum).
- **Negative / Mitigated:** Raft quorum loss ($2$ of $3$ nodes down) pauses new certificate issuance and policy writes, while existing Regional Gateways continue enforcing the last signed policy bundle and cached revocation state autonomously (static stability).

## Alternatives Considered
- **External `etcd` / CockroachDB Cluster:** Adds heavy multi-container memory overhead and extra mTLS bootstrap circularity (who issues certificates to the database storing the PKI state?).
- **Gossip / Eventual Consistency (CRDTs):** Unacceptable for single-use attestation nonces and strict revocation ordering where temporary divergence creates an exploitable replay window.
