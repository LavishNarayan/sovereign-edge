# ADR 0005: RFC 6962 Merkle Transparency Ledger for Tamper-Evident Security Auditing

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** Principal Distributed Systems & Security Architecture

## Context
In regulated sovereign environments (GDPR, India DPDP, FedRAMP), recording security events (attestations, blocked cross-border exfiltration attempts, node quarantines, certificate revocations, crypto-shredding operations) in a mutable relational table or standard log file is insufficient: a privileged insider or compromised host administrator can modify or delete incriminating lines on disk after an incident.

## Decision
We implement an **RFC 6962 Certificate-Transparency-style SHA-256 Merkle Audit Ledger** (`audit-ledger/`) coupled with an independent offline verification CLI (`cmd/sovereign-audit`):
1. Every security decision appends an immutable canonical entry $d_i$ hashed with domain-separated leaf prefix `0x00` ($\text{SHA-256}(\texttt{0x00} \parallel d_i)$), while interior Merkle nodes use prefix `0x01` ($\text{SHA-256}(\texttt{0x01} \parallel L \parallel R)$) to prevent second-preimage tree-height attacks.
2. Periodically and on every security state transition, the ledger emits an **Ed25519 Signed Tree Head (STH)** committing `(tree_size, timestamp_unix_ms, root_hash)`.
3. The API serves logarithmic $O(\log N)$ **Merkle Inclusion Proofs** (proving a specific decision exists in an STH) and **Consistency Proofs** (proving append-only non-forking history between $\text{STH}_{m}$ and $\text{STH}_{n}$, $m \le n$).
4. `cmd/sovereign-audit` independently recomputes leaf and interior hashes over persisted log files, verifies STH signatures, and isolates any bit-level corruption down to the exact zero-based leaf index.

## Consequences
- **Positive:** Cryptographic non-repudiation and bit-exact tamper localization without blockchain consensus energy/latency overhead; $O(\log N)$ proof verification suitable for live visualization in the War-Room Console.
- **Negative / Mitigated:** Linear hash-chain storage overhead ($32\text{ bytes}$ per node), easily bounded via compact array-backed binary tree representation and periodic signed checkpoints.

## Alternatives Considered
- **Simple Linear Hash Chain:** Requires $O(N)$ full scan to prove inclusion of a single historical event to an external auditor, whereas RFC 6962 Merkle proofs verify in $O(\log N)$ hashes ($\le 20$ hashes for $10^6$ events).
- **External Blockchain / Smart Contract:** Orders-of-magnitude higher latency and operational complexity with zero security advantage over Ed25519-signed RFC 6962 STHs + consistency proofs.
