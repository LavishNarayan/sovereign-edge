.PHONY: all proto test-go test-rust build-web \
        verify-phase0 verify-phase1 verify-phase2 verify-phase3 verify-phase4 \
        verify-phase5 verify-phase6 verify-phase7 verify-phase8 bench-all clean

CGO_ENABLED ?= 1

all: verify-phase0

proto:
	@sh ./scripts/proto-gen.sh

test-go:
	CGO_ENABLED=$(CGO_ENABLED) go vet ./...
	CGO_ENABLED=$(CGO_ENABLED) go build ./...
	CGO_ENABLED=$(CGO_ENABLED) go test -race -count=1 ./...

test-rust:
	cd edge-agent && cargo clippy --all-targets -- -D warnings
	cd edge-agent && cargo test

build-web:
	cd web && npm run build

verify-phase0: proto test-go test-rust build-web
	@echo "[PASS] verify-phase0 completed cleanly."

verify-phase1:
	CGO_ENABLED=$(CGO_ENABLED) go vet ./...
	CGO_ENABLED=$(CGO_ENABLED) go build ./...
	CGO_ENABLED=$(CGO_ENABLED) go run ./control-plane/cmd/control-plane -check-config
	CGO_ENABLED=$(CGO_ENABLED) go test -race -v -count=1 ./...
	CGO_ENABLED=$(CGO_ENABLED) go test -fuzz=^FuzzParseSPIFFEAndAttestation$$ -fuzztime=10s ./control-plane/pkg/attest
	CGO_ENABLED=$(CGO_ENABLED) go test -run=^$$ -bench=BenchmarkBloomAndExactRevocationCheck -benchmem ./control-plane/pkg/revocation
	@echo "[PASS] verify-phase1 completed cleanly."

verify-phase2:
	CGO_ENABLED=$(CGO_ENABLED) go vet ./...
	CGO_ENABLED=$(CGO_ENABLED) go build ./...
	CGO_ENABLED=$(CGO_ENABLED) go test -race -v -count=1 ./...
	CGO_ENABLED=$(CGO_ENABLED) go test -v -count=1 -run=^TestConcurrentPolicyLatencyPercentiles120k$$ -bench=^BenchmarkPolicyEvaluateConcurrent$$ -benchmem ./control-plane/pkg/policy
	CGO_ENABLED=$(CGO_ENABLED) go test -fuzz=^FuzzPolicyBundleAndEvaluate$$ -fuzztime=10s ./control-plane/pkg/policy
	@echo "[PASS] verify-phase2 completed cleanly."

verify-phase3:
	CGO_ENABLED=$(CGO_ENABLED) go vet ./...
	CGO_ENABLED=$(CGO_ENABLED) go build ./...
	CGO_ENABLED=$(CGO_ENABLED) go run ./gateway/cmd/gateway -check-config
	CGO_ENABLED=$(CGO_ENABLED) go test -race -count=1 ./...
	CGO_ENABLED=$(CGO_ENABLED) go test -race -v -count=1 ./gateway/...
	CGO_ENABLED=$(CGO_ENABLED) go test -fuzz=^FuzzGatewayGeoClaimAndZstdFrame$$ -fuzztime=10s ./gateway/pkg/ingest
	@echo "[PASS] verify-phase3 completed cleanly."

verify-phase4:
	CGO_ENABLED=$(CGO_ENABLED) go vet ./...
	CGO_ENABLED=$(CGO_ENABLED) go build ./cmd/sovereign-devstack
	cd edge-agent && cargo clippy --all-targets -- -D warnings
	cd edge-agent && cargo run --quiet -- --self-check --region eu-central --node-id eu-edge-01
	cd edge-agent && cargo test -- --nocapture
	rm -f sovereign-devstack sovereign-devstack.exe
	@echo "[PASS] verify-phase4 completed cleanly."

verify-phase5:
	CGO_ENABLED=$(CGO_ENABLED) go vet ./...
	CGO_ENABLED=$(CGO_ENABLED) go build ./...
	CGO_ENABLED=$(CGO_ENABLED) go run ./audit-ledger/cmd/sovereign-audit
	cd edge-agent && cargo clippy --all-targets -- -D warnings
	CGO_ENABLED=$(CGO_ENABLED) go test -race -p 4 -count=1 ./...
	CGO_ENABLED=$(CGO_ENABLED) go test -race -v -count=1 ./audit-ledger/... ./telemetry-spine/...
	CGO_ENABLED=$(CGO_ENABLED) go test -fuzz=^FuzzMerkleProofsAndAuditLog$$ -fuzztime=10s ./audit-ledger/pkg/service
	@echo "[PASS] verify-phase5 completed cleanly."

verify-phase6:
	cd web && npm run build
	CGO_ENABLED=$(CGO_ENABLED) go vet ./...
	CGO_ENABLED=$(CGO_ENABLED) go build ./...
	CGO_ENABLED=$(CGO_ENABLED) go test -race -p 4 -count=1 ./...
	CGO_ENABLED=$(CGO_ENABLED) go test -race -v -count=1 ./control-plane/pkg/opsapi
	@echo "[PASS] verify-phase6 completed cleanly."

verify-phase7:
	@if command -v docker >/dev/null 2>&1; then docker compose -f deploy/docker-compose.yml config -q && echo "  [OK] docker compose config validated"; fi
	cd edge-agent && cargo clippy --all-targets -- -D warnings && cargo build --bin sovereign-edge-agent
	CGO_ENABLED=$(CGO_ENABLED) go vet ./...
	CGO_ENABLED=$(CGO_ENABLED) go build ./...
	CGO_ENABLED=$(CGO_ENABLED) go test -race -v -count=1 ./tests/chaos/...
	CGO_ENABLED=$(CGO_ENABLED) go test -race -p 4 -count=1 ./...
	@echo "[PASS] verify-phase7 completed cleanly."

verify-phase8:
	CGO_ENABLED=$(CGO_ENABLED) go vet ./...
	CGO_ENABLED=$(CGO_ENABLED) go build ./...
	CGO_ENABLED=$(CGO_ENABLED) go run ./cmd/sovereign-devstack --self-check
	cd edge-agent && cargo clippy --all-targets -- -D warnings
	cd edge-agent && cargo run --quiet -- --self-check --region eu-central --node-id eu-edge-01
	cd web && npm run build
	CGO_ENABLED=$(CGO_ENABLED) go test -race -p 4 -count=1 ./...
	cd edge-agent && cargo test
	@echo "[PASS] verify-phase8 completed cleanly."

bench-all:
	CGO_ENABLED=$(CGO_ENABLED) go run ./cmd/sovereign-bench --write-doc docs/BENCHMARKS.md

clean:
	cd edge-agent && cargo clean
	rm -rf web/dist bin
