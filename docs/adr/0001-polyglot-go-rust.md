# ADR 0001: Polyglot Systems Architecture — Go Control/Boundary Planes & Rust Edge Plane

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** Principal Distributed Systems & Security Architecture

## Context
Sovereign Edge operates across two fundamentally different execution environments:
1. **Clustered Cloud Control & Regional Ingress Gateways:** Require mature Raft consensus libraries (`hashicorp/raft`), rich X.509/PKI standard library primitives (`crypto/x509`, `crypto/tls`), high-concurrency HTTP/2 + gRPC server orchestration, NATS/ClickHouse clients, and rapid operational observability integration.
2. **Resource-Constrained Edge Fleets:** Must execute inline multi-pattern DLP scanning, Zstd compression, crash-safe memory/disk WAL ring-buffering, and high-throughput telemetry forwarding (`50,000+ events/sec`) under strict RAM ceilings with zero garbage-collection pause spikes.

## Decision
We adopt a strict polyglot split connected solely via strongly typed `proto3` gRPC contracts over TLS 1.3 mTLS:
- **Go (1.23+ unified root module `github.com/sovereign-edge/sovereign-edge`)** for `control-plane/`, `gateway/`, `audit-ledger/`, `telemetry-spine/`, and `tests/chaos/`. Using a unified root `go.mod` allows atomic `go test -race ./...` verification across all Go planes and eliminates local `replace` drift in multi-stage Docker builds.
- **Rust (stable, `#![forbid(unsafe_code)]` in core crates)** with `tokio`, `tonic`, and `rustls` for `edge-agent/`, guaranteeing deterministic memory bounds, zero GC pauses during WAL compaction/DLP scanning, and compile-time thread safety.
- **TypeScript + React + Vite + Tailwind** for `web/`, decoupling operator visualization and chaos triggers over REST + Server-Sent Events (SSE).

## Consequences
- **Positive:** Predictable p99 tail latency at the edge; battle-tested Raft and X.509 ergonomics in the control/gateway planes; true cross-language TLS 1.3 mTLS and Protobuf interoperability proved continuously in CI (`rustls` <-> Go `crypto/tls`).
- **Negative / Mitigated:** Dual compiler toolchains (`go` + `cargo`) and dual Protobuf codegen targets (`protoc-gen-go` + `tonic-build`), mitigated via automated `scripts/proto-gen.ps1`, `Makefile`, and committed deterministic bindings.

## Alternatives Considered
- **All-Go:** Rejected for the Edge Agent because GC heap pacing under heavy WAL backpressure + inline regex/automaton DLP scanning risks p99 latency spikes and memory overshoot on constrained edge nodes.
- **All-Rust:** Rejected for the Control Plane because `hashicorp/raft` + Go's native `crypto/x509` URI constraint & TLS inspection APIs provide significantly higher velocity and battle-hardened production maturity for PKI control planes.
