# ADR 0004: Crash-Safe Segmented Disk WAL & AIMD Flow Control at the Edge

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** Principal Distributed Systems & Security Architecture

## Context
Edge fleets connect to regional gateways over unpredictable WAN links subject to multi-minute regional blackouts, packet loss, gateway restarts, and sudden edge process crashes (`SIGKILL` / power failure). In-memory ring buffers either drop telemetry once RAM fills or trigger OOM kills under sustained `50,000+ events/sec` load. Conversely, naive unpaced reconnection drains overwhelm recovering gateways in a thundering-herd burst.

## Decision
We engineer a two-tier reliability pipeline inside `edge-agent/` (Rust):
1. **Bounded Segmented Write-Ahead Log (WAL):**
   - Append-only segment files (`16 MiB` default segment roll, configurable total disk quota) storing Zstd-compressed event batches framed with a 32-byte header containing a `0x534F5657` magic word, **CRC32C** checksum, 64-bit monotonic sequence number, and nanosecond timestamp.
   - An atomic cursor checkpoint advances *only* after explicit gRPC `TelemetryAck` confirmation from the regional gateway; fully acknowledged segments are unlinked cleanly (with Windows/NTFS-safe handle release).
   - Startup recovery scans active segments, validates CRC32C checksums, truncates torn tail writes from `SIGKILL`, and resumes in strict sequence order with idempotency keys (`node_id + seq_no`).
2. **AIMD (Additive Increase / Multiplicative Decrease) Pacing:**
   - Dynamically adapts batch size and flush interval using gateway `BackpressureSignal` (`NORMAL`, `ELEVATED`, `CONGESTED`) and measured ACK RTT.

## Consequences
- **Positive:** Provable **0 dropped telemetry events** across WAN blackouts and mid-outage `SIGKILL` crashes while keeping Edge Agent resident heap memory flat ($O(1)$ relative to outage duration).
- **Negative / Mitigated:** Disk I/O overhead per batch, amortized via micro-batched Zstd compression (3x–6x typical telemetry compression ratio) and hardware-accelerated CRC32C.

## Alternatives Considered
- **Embedded SQLite / RocksDB at Edge:** Introduces C/C++ FFI build fragility across Windows/Linux toolchains and unnecessary B-tree/LSM compaction write amplification for strictly FIFO sequential telemetry queues.
- **Pure In-Memory Tokio Channels:** Violates the zero-event-loss requirement on `SIGKILL` and fails bounded-memory guarantees during prolonged network partitions.
