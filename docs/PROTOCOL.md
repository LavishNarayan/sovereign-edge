# Sovereign Edge — Wire & Cryptographic Protocol Specification

**Version:** `v1` (`sovereign.v1`)
**Transport:** gRPC over HTTP/2 with Mandatory TLS 1.3 Mutual Authentication
**Encoding:** Protocol Buffers v3 (`proto3`), Canonical Binary Framing for WAL & RFC 6962 Merkle Hashing

---

## 1. Transport Layer Security (TLS 1.3 mTLS) Profile

Every network connection between Edge Agents, Regional Gateways, and Control Plane internal services MUST adhere to the Sovereign Edge TLS Profile:

- **Protocol Version:** Strictly **TLS 1.3** (RFC 8446). `MinVersion = 0x0304`, `MaxVersion = 0x0304`. Any ClientHello proposing maximum TLS $\le 1.2$ MUST fail with `protocol_version` alert.
- **Permitted Cipher Suites:**
  - `TLS_AES_256_GCM_SHA384` (`0x1302`)
  - `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`)
  - `TLS_AES_128_GCM_SHA256` (`0x1301`)
- **X.509 Certificate Profile:**
  - **Root CA:** ECDSA P-384 (`secp384r1`), SHA-384 signature, `BasicConstraints: CA=TRUE, pathLen=1`, `KeyUsage: CertSign, CRLSign`.
  - **Regional Intermediate CA:** ECDSA P-384, `BasicConstraints: CA=TRUE, pathLen=0`, `PermittedURIDomains` / custom X.509 URI namespace enforcement restricting issuance strictly to `spiffe://sovereign-edge/region/<region_id>/`.
  - **Workload Leaf Certificate:** ECDSA P-256 (`prime256v1`), SHA-256 signature, `BasicConstraints: CA=FALSE`, `KeyUsage: DigitalSignature`, `ExtKeyUsage: ClientAuth, ServerAuth`, default TTL `300s` (rotation triggered at $0.70 \times \text{TTL} = 210\text{s}$).
  - **Mandatory SPIFFE URI SAN:** Exactly one URI SAN matching:
    ```text
    spiffe://sovereign-edge/region/<region>/cluster/<cluster>/node/<node_id>
    ```
    where `<region> ∈ {eu-central, in-west, us-east}`. Certificates with zero URI SANs, multiple conflicting SPIFFE SANs, or mismatched region intermediates are rejected during the TLS `VerifyPeerCertificate` callback.

---

## 2. Cryptographic Node Attestation Protocol

Before obtaining its initial X.509 leaf certificate, an Edge Agent executes a 2-round replay-protected Ed25519 challenge-response handshake against the Control Plane:

### 2.1 Challenge Issuance (`RequestChallenge`)
1. Client sends `(node_id, region, cluster_id, hardware_pubkey_ed25519)`.
2. Control Plane generates `nonce` $\leftarrow \text{CSPRNG}(32\text{ bytes})$ and `expires_at_unix_ms = now + 60_000`.
3. Control Plane commits or caches challenge metadata bound to `(node_id, region)` and returns `(challenge_id, nonce, expires_at_unix_ms)`.

### 2.2 Canonical Quote Signing (`AttestNode`)
The Edge Agent computes the canonical attestation transcript bytes using length-prefixed domain separation:

```text
TRANSCRIPT = "SOVEREIGN-ATTEST-V1\x00"
          || BE_U32(len(node_id))    || UTF8(node_id)
          || BE_U32(len(region))     || UTF8(region)
          || BE_U32(len(cluster_id)) || UTF8(cluster_id)
          || nonce (32 bytes)
          || SHA256(csr_der_bytes) (32 bytes)
```

- Client signs `TRANSCRIPT` with its hardware-bound Ed25519 private key: $\sigma = \text{Ed25519.Sign}(sk_{\text{hw}}, \text{TRANSCRIPT})$.
- Control Plane Leader applies a Raft `ConsumeChallengeAndIssueCommand`:
  1. Rejects if `nonce` was already consumed in Raft state (`ERR_NONCE_REPLAYED`) or `now > expires_at_unix_ms` (`ERR_CHALLENGE_EXPIRED`).
  2. Rejects if `node_id` is in `QUARANTINED` or `REVOKED` trust state, or if `node_id` was previously pinned to a different hardware public key or different region.
  3. Verifies $\text{Ed25519.Verify}(pk_{\text{hw}}, \text{TRANSCRIPT}, \sigma)$ and validates the PKCS#10 P-256 CSR signature.
  4. Signs the leaf X.509 certificate using the `<region>` Intermediate CA and mints a signed **Geo-Attestation Token**.

---

## 3. Signed Geo-Claim Token Format & Verification

Attached via gRPC metadata header `x-sovereign-geo-token` (base64url without padding) on initial stream establishment:

```text
GEO_PAYLOAD = "SOVEREIGN-GEO-V1\x00"
           || BE_U32(len(spiffe_id))   || UTF8(spiffe_id)
           || BE_U32(len(region))      || UTF8(region)
           || BE_U32(len(allowed_cidr))|| UTF8(allowed_cidr)
           || BE_U32(asn)
           || BE_U64(max_rtt_us)
           || BE_U64(issued_at_unix_ms)
           || BE_U64(expires_at_unix_ms)
           || token_nonce (16 bytes)
```

- **Signature:** Signed with the Control Plane Ed25519 Geo-Authority Key (`64 bytes` appended to serialized Protobuf `GeoClaimToken`).
- **Gateway Enforcement Steps:**
  1. Verify Ed25519 signature over `GEO_PAYLOAD`.
  2. Confirm `spiffe_id` equals the TLS peer leaf certificate's SPIFFE URI SAN.
  3. Confirm `region` equals the Gateway's own configured sovereign region.
  4. Confirm peer TCP source IP falls within `allowed_cidr` and observed stream handshake RTT $\le \text{max\_rtt\_us}$.
  5. Confirm `(spiffe_id, token_nonce)` has not been replayed across concurrent suspicious sessions.
  6. **Failure Action:** Immediately abort gRPC stream with `PERMISSION_DENIED`, append `GEO_CLAIM_VIOLATION` leaf to the Merkle Audit Ledger, and invoke `ControlPlane.QuarantineNode` so all regional gateways block the identity.

---

## 4. Real-Time Revocation Stream & Bloom Filter Encoding

Gateways subscribe to `ControlPlane.StreamRevocations(from_epoch)`:

- **Monotonic Epoch:** Every revocation increments Raft `revocation_epoch` by $+1$.
- **Delta Frame:** Contains `(epoch, cert_serial_hex, spiffe_id, region, reason, revoked_at_unix_ms)` plus an optional compact double-hashing Bloom filter (`m` bits, `k = 7` hash functions derived via Kirsch-Mitzenmacher `h_i(x) = h_1(x) + i * h_2(x) mod m` over SHA-256) summarizing all currently active revoked serials.
- **Fast-Path Stream Severance:** Gateway maintains both an $O(1)$ lock-free Bloom filter pre-check (zero false negatives) and an exact concurrent map `serial -> RevocationEntry` + active stream registry `spiffe_id -> []cancelFunc`. Upon receiving a delta, active streams matching `cert_serial` or `spiffe_id` are cancelled immediately in-process without waiting for packet keepalive timeouts.

---

## 5. Edge Segmented WAL Binary Frame Format

Each record written to `segment_<20-digit-seq>.wal` uses little-endian fixed-width binary framing:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Magic = 0x534F5657 ("SOVW")               |  Bytes 0..3
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   CRC32C Checksum (Castagnoli)                |  Bytes 4..7
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                   Monotonic Sequence Number (u64)             +  Bytes 8..15
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                     Ingest Timestamp (ns, u64)                +  Bytes 16..23
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   Flags (u8)  |              Reserved = 0x000000              |  Bytes 24..27
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Payload Length (u32)                     |  Bytes 28..31
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
~              Payload Bytes (Zstd-Compressed Batch)            ~  Bytes 32..32+N
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **Header Size:** `32 bytes` exact.
- **CRC32C Scope:** Computed over bytes `8..32+N` (`seq_no || timestamp_ns || flags || reserved || payload_len || payload_bytes`) using hardware-accelerated SSE4.2 / ARMv8 CRC32C instructions where available.
- **Flags Byte (`u8`):**
  - Bit `0` (`0x01`): `COMPRESSED_ZSTD`
  - Bits `1..2`: Max batch classification (`00 = PUBLIC`, `01 = RESTRICTED_PII`, `10 = SOVEREIGN_STRICT`)
- **Maximum Frame Payload (`Payload Length`):** Hard-capped at `4,194,304 bytes` (`4 MiB`) to guarantee bounded recovery allocation even against corrupted length fields.

---

## 6. Regional Envelope Encryption Wire Format

Gateways encrypt ingested sovereign batches prior to NATS JetStream publication:

- **DEK Wrapping:** $\text{WrappedDEK} = \text{Nonce}_{12\text{B}} \parallel \text{AES256GCM\_Seal}(\text{KEK}_R, \text{Nonce}_{12\text{B}}, \text{DEK}_{32\text{B}}, \text{AAD}=\text{"DEK:"} \parallel R \parallel T \parallel \text{KeyID})$.
- **Payload Sealing:** $\text{Ciphertext} = \text{Nonce}_{12\text{B}} \parallel \text{AES256GCM\_Seal}(\text{DEK}, \text{Nonce}_{12\text{B}}, \text{Plaintext}, \text{AAD}=\text{"DATA:"} \parallel R \parallel T \parallel C \parallel \text{BE\_U64}(\text{SeqNo}))$.
- Every `Nonce` is generated via `crypto/rand` (`96 bits`) and never reused across invocations.

---

## 7. RFC 6962 Merkle Transparency Audit Hashing

To prevent second-preimage attacks (leaf/interior node confusion), hashing strictly enforces RFC 6962 Section 2.1 domain separation:

1. **Leaf Hash:**
   $$\text{MTH}(\{d_0\}) = \text{SHA-256}(\texttt{0x00} \parallel d_0)$$
   where $d_0$ is the deterministic canonical serialization of `AuditEntry`.
2. **Interior Node Hash:** For $n > 1$ leaves, let $k$ be the largest power of two strictly less than $n$ ($k < n \le 2k$):
   $$\text{MTH}(D_n) = \text{SHA-256}(\texttt{0x01} \parallel \text{MTH}(D_{0:k}) \parallel \text{MTH}(D_{k:n}))$$
3. **Empty Tree Hash:**
   $$\text{MTH}(\emptyset) = \text{SHA-256}(\texttt{""})$$
4. **Signed Tree Head (STH):** Ed25519 signature over:
   ```text
   STH_TRANSCRIPT = "SOVEREIGN-STH-V1\x00"
                 || BE_U64(tree_size)
                 || BE_U64(timestamp_unix_ms)
                 || root_hash (32 bytes)
   ```
