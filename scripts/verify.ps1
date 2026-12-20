[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Phase = "verify-phase0"
)

$ErrorActionPreference = "Stop"
$sw = [System.Diagnostics.Stopwatch]::StartNew()

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot

function Invoke-Step {
    param(
        [string]$Title,
        [scriptblock]$Action
    )
    Write-Host "`n>>> $Title" -ForegroundColor Cyan
    & $Action
    if ($LASTEXITCODE -ne 0) {
        throw "Step failed ($Title) with exit code $LASTEXITCODE"
    }
}

try {
    # Ensure user-space toolchains are discoverable on Windows PowerShell
    $tcRoot = "$env:USERPROFILE\.local\toolchains"
    $extraPaths = @(
        "$tcRoot\go\bin",
        "$env:USERPROFILE\go\bin",
        "$env:USERPROFILE\.cargo\bin",
        "$tcRoot\protoc\bin",
        "$tcRoot\w64devkit\bin"
    ) | Where-Object { Test-Path $_ }
    if ($extraPaths.Count -gt 0) {
        $env:PATH = ($extraPaths -join ";") + ";" + $env:PATH
    }
    $env:CGO_ENABLED = "1"

    $normalized = $Phase.ToLowerInvariant().Trim()
    switch -Regex ($normalized) {
        "^(0|phase0|verify-phase0)$" { $targetPhase = "phase0" }
        "^(1|phase1|verify-phase1)$" { $targetPhase = "phase1" }
        "^(2|phase2|verify-phase2)$" { $targetPhase = "phase2" }
        "^(3|phase3|verify-phase3)$" { $targetPhase = "phase3" }
        "^(4|phase4|verify-phase4)$" { $targetPhase = "phase4" }
        "^(5|phase5|verify-phase5)$" { $targetPhase = "phase5" }
        "^(6|phase6|verify-phase6)$" { $targetPhase = "phase6" }
        "^(7|phase7|verify-phase7)$" { $targetPhase = "phase7" }
        "^(8|phase8|verify-phase8)$" { $targetPhase = "phase8" }
        "^(bench|bench-all)$" { $targetPhase = "bench" }
        default { throw "Unknown verification target '$Phase'. Expected verify-phase0 .. verify-phase8 or bench." }
    }

    Write-Host "=================================================================" -ForegroundColor Green
    Write-Host " SOVEREIGN EDGE - VERIFICATION RUNNER ($targetPhase)" -ForegroundColor Green
    Write-Host "=================================================================" -ForegroundColor Green

    switch ($targetPhase) {
        "phase0" {
            Invoke-Step "Auditing Toolchains" {
                go version; if ($LASTEXITCODE -ne 0) { throw "go missing" }
                rustc --version; if ($LASTEXITCODE -ne 0) { throw "rustc missing" }
                cargo --version; if ($LASTEXITCODE -ne 0) { throw "cargo missing" }
                node --version; if ($LASTEXITCODE -ne 0) { throw "node missing" }
                npm --version; if ($LASTEXITCODE -ne 0) { throw "npm missing" }
                protoc --version; if ($LASTEXITCODE -ne 0) { throw "protoc missing" }
                $global:LASTEXITCODE = 0
            }

            Invoke-Step "Validating Monorepo Layout, Architecture Specs, ADRs & Protobuf Contracts" {
                $requiredFiles = @(
                    "docs/ARCHITECTURE.md",
                    "docs/THREAT_MODEL.md",
                    "docs/PROTOCOL.md",
                    "docs/adr/0001-polyglot-go-rust.md",
                    "docs/adr/0002-raft-control-plane.md",
                    "docs/adr/0003-spiffe-regional-pki.md",
                    "docs/adr/0004-wal-backpressure.md",
                    "docs/adr/0005-merkle-transparency-log.md",
                    "proto/identity.proto",
                    "proto/policy.proto",
                    "proto/telemetry.proto",
                    "proto/audit.proto",
                    "proto/control.proto",
                    "Makefile",
                    "scripts/verify.ps1"
                )
                foreach ($f in $requiredFiles) {
                    if (-not (Test-Path $f)) { throw "Missing required deliverable: $f" }
                    $len = (Get-Item $f).Length
                    if ($len -lt 200) { throw "Deliverable appears empty or stubbed ($len bytes): $f" }
                    Write-Host ("  [OK] {0,-45} ({1,6} bytes)" -f $f, $len)
                }
                $global:LASTEXITCODE = 0
            }

            Invoke-Step "Regenerating & Verifying Protobuf Bindings" {
                & "$PSScriptRoot\proto-gen.ps1"
            }

            Invoke-Step "Go Plane Verification (go vet, go build, go test -race ./...)" {
                go vet ./...; if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
                go build ./...; if ($LASTEXITCODE -ne 0) { throw "go build failed" }
                go test -race -count=1 ./...; if ($LASTEXITCODE -ne 0) { throw "go test -race failed" }
            }

            Invoke-Step "Rust Edge Agent Verification (cargo clippy -D warnings & cargo test)" {
                Push-Location "edge-agent"
                try {
                    cargo clippy --all-targets -- -D warnings; if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed" }
                    cargo test; if ($LASTEXITCODE -ne 0) { throw "cargo test failed" }
                } finally {
                    Pop-Location
                }
            }

            Invoke-Step "Web Operations Console Verification (tsc --noEmit & vite build)" {
                Push-Location "web"
                try {
                    npm run build; if ($LASTEXITCODE -ne 0) { throw "web npm run build failed" }
                } finally {
                    Pop-Location
                }
            }
        }

        "phase1" {
            Invoke-Step "Go Vet, Build & Control-Plane Config Verification" {
                go vet ./...; if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
                go build ./...; if ($LASTEXITCODE -ne 0) { throw "go build failed" }
                go run ./control-plane/cmd/control-plane -check-config; if ($LASTEXITCODE -ne 0) { throw "control-plane check-config failed" }
            }

            Invoke-Step "Phase 1 Race-Detector Suite (3-Node Raft Failover, SPIFFE PKI, Nonce Replay, 100-Node Revocation Storm)" {
                go test -race -v -count=1 ./...
                if ($LASTEXITCODE -ne 0) { throw "go test -race failed" }
            }

            Invoke-Step "Phase 1 Fuzz Testing (FuzzParseSPIFFEAndAttestation - 10s)" {
                go test -fuzz=^FuzzParseSPIFFEAndAttestation$ -fuzztime=10s ./control-plane/pkg/attest
                if ($LASTEXITCODE -ne 0) { throw "go fuzz test failed" }
            }

            Invoke-Step "Phase 1 Revocation Bloom & Exact Lookup Micro-Benchmark" {
                go test -run=^$ -bench=BenchmarkBloomAndExactRevocationCheck -benchmem ./control-plane/pkg/revocation
                if ($LASTEXITCODE -ne 0) { throw "revocation benchmark failed" }
            }
        }

        "phase2" {
            Invoke-Step "Go Vet & Build Verification" {
                go vet ./...; if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
                go build ./...; if ($LASTEXITCODE -ne 0) { throw "go build failed" }
            }

            Invoke-Step "Phase 2 Race-Detector Suite (Signed Policy Bundles, GDPR/DPDP/RBI/FedRAMP Matrix, Regional KMS, RewrapDEK, Crypto-Shredding)" {
                go test -race -count=1 ./...
                if ($LASTEXITCODE -ne 0) { throw "go test -race failed" }
                go test -race -v -count=1 ./control-plane/pkg/policy ./control-plane/pkg/kms
                if ($LASTEXITCODE -ne 0) { throw "phase2 verbose check failed" }
            }

            Invoke-Step "Phase 2 Concurrent Policy Latency Benchmark (120,000+ Evaluations p50/p95/p99 & Zero-Alloc Check)" {
                go test -v -count=1 -run=^TestConcurrentPolicyLatencyPercentiles120k$ -bench=^BenchmarkPolicyEvaluateConcurrent$ -benchmem ./control-plane/pkg/policy
                if ($LASTEXITCODE -ne 0) { throw "policy latency benchmark failed" }
            }

            Invoke-Step "Phase 2 Fuzz Testing (FuzzPolicyBundleAndEvaluate - 10s)" {
                go test -fuzz=^FuzzPolicyBundleAndEvaluate$ -fuzztime=10s ./control-plane/pkg/policy
                if ($LASTEXITCODE -ne 0) { throw "policy fuzz test failed" }
            }
        }

        "phase3" {
            Invoke-Step "Go Vet, Build & Gateway Config Verification" {
                go vet ./...; if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
                go build ./...; if ($LASTEXITCODE -ne 0) { throw "go build failed" }
                go run ./gateway/cmd/gateway -check-config; if ($LASTEXITCODE -ne 0) { throw "gateway check-config failed" }
            }

            Invoke-Step "Phase 3 Full Monorepo Race-Detector Verification (go test -race ./...)" {
                go test -race -count=1 ./...
                if ($LASTEXITCODE -ne 0) { throw "go test -race failed" }
            }

            Invoke-Step "Phase 3 Verbose Gateway Enforcement Suite (TLS 1.3 mTLS, Cross-Region Block, Geo-Claim Quarantine, Mid-Stream Revocation, 64MB Zstd Bomb, AIMD Rate Limit)" {
                go test -race -v -count=1 ./gateway/...
                if ($LASTEXITCODE -ne 0) { throw "gateway verbose race suite failed" }
            }

            Invoke-Step "Phase 3 Fuzz Testing (FuzzGatewayGeoClaimAndZstdFrame - 10s)" {
                go test -fuzz=^FuzzGatewayGeoClaimAndZstdFrame$ -fuzztime=10s ./gateway/pkg/ingest
                if ($LASTEXITCODE -ne 0) { throw "gateway fuzz test failed" }
            }
        }

        "phase4" {
            $devstackBin = Join-Path $env:TEMP "sovereign-devstack-phase4.exe"
            Invoke-Step "Building Go Control Plane + TLS 1.3 Boundary Gateway Polyglot Harness" {
                go vet ./...; if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
                go build -o $devstackBin ./cmd/sovereign-devstack
                if ($LASTEXITCODE -ne 0) { throw "go build sovereign-devstack failed" }
                $env:SOVEREIGN_DEVSTACK_BIN = $devstackBin
            }

            Invoke-Step "Rust Edge Agent Lint Gate (cargo clippy --all-targets -- -D warnings)" {
                Push-Location "edge-agent"
                try {
                    cargo clippy --all-targets -- -D warnings
                    if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed" }
                } finally {
                    Pop-Location
                }
            }

            Invoke-Step "Rust Edge Agent CLI Self-Check (--self-check)" {
                Push-Location "edge-agent"
                try {
                    cargo run --quiet -- --self-check --region eu-central --node-id eu-edge-01
                    if ($LASTEXITCODE -ne 0) { throw "edge-agent --self-check failed" }
                } finally {
                    Pop-Location
                }
            }

            Invoke-Step "Phase 4 Rust Unit, WAL Crash-Recovery, DLP Throughput, AIMD & Live Polyglot Go<->Rust E2E Suite" {
                Push-Location "edge-agent"
                try {
                    cargo test -- --nocapture
                    if ($LASTEXITCODE -ne 0) { throw "cargo test failed" }
                } finally {
                    Pop-Location
                    Remove-Item -Force $devstackBin -ErrorAction SilentlyContinue
                }
            }
        }

        "phase5" {
            $auditBin = Join-Path $env:TEMP "sovereign-audit-phase5.exe"
            try {
                Invoke-Step "Go Vet, Build, sovereign-audit CLI Build & Rust traceparent Lint" {
                    go vet ./...; if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
                    go build ./...; if ($LASTEXITCODE -ne 0) { throw "go build failed" }
                    go build -o $auditBin ./audit-ledger/cmd/sovereign-audit
                    if ($LASTEXITCODE -ne 0) { throw "build sovereign-audit failed" }
                    & $auditBin; if ($LASTEXITCODE -ne 0) { throw "sovereign-audit check failed" }
                    $env:SOVEREIGN_AUDIT_BIN = $auditBin
                    Push-Location "edge-agent"
                    try {
                        cargo clippy --all-targets -- -D warnings
                        if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed" }
                    } finally {
                        Pop-Location
                    }
                }

                Invoke-Step "Phase 5 Full Monorepo Race-Detector Suite (go test -race ./...)" {
                    go test -race -p 4 -count=1 ./...
                    if ($LASTEXITCODE -ne 0) { throw "go test -race failed" }
                }

                Invoke-Step "Phase 5 Verbose Audit Ledger & Telemetry Spine Suite (RFC 6962 Merkle 1..64, Single-Bit CLI Tamper, NATS Multi-Account Isolation, ClickHouse Rollup, /metrics & W3C OTel)" {
                    go test -race -v -count=1 ./audit-ledger/... ./telemetry-spine/...
                    if ($LASTEXITCODE -ne 0) { throw "phase5 verbose suite failed" }
                }

                Invoke-Step "Phase 5 Fuzz Testing (FuzzMerkleProofsAndAuditLog - 10s)" {
                    go test -fuzz=^FuzzMerkleProofsAndAuditLog$ -fuzztime=10s ./audit-ledger/pkg/service
                    if ($LASTEXITCODE -ne 0) { throw "merkle fuzz test failed" }
                }
            } finally {
                Remove-Item -Force $auditBin -ErrorAction SilentlyContinue
            }
        }

        "phase6" {
            $auditBin = Join-Path $env:TEMP "sovereign-audit-phase6.exe"
            try {
                Invoke-Step "Building Production React + TypeScript War-Room Console (tsc --noEmit && vite build)" {
                    Push-Location "web"
                    try {
                        npm run build
                        if ($LASTEXITCODE -ne 0) { throw "web npm run build failed" }
                    } finally {
                        Pop-Location
                    }
                }

                Invoke-Step "Go Vet & Full Monorepo Binary Build (including sovereign-devstack --demo-console)" {
                    go vet ./...; if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
                    go build ./...; if ($LASTEXITCODE -ne 0) { throw "go build failed" }
                    go build -o $auditBin ./audit-ledger/cmd/sovereign-audit
                    if ($LASTEXITCODE -ne 0) { throw "build sovereign-audit failed" }
                    $env:SOVEREIGN_AUDIT_BIN = $auditBin
                }

                Invoke-Step "Phase 6 Full Monorepo Race-Detector Suite (go test -race ./...)" {
                    go test -race -p 4 -count=1 ./...
                    if ($LASTEXITCODE -ne 0) { throw "go test -race failed" }
                }

                Invoke-Step "Phase 6 Verbose Ops REST, Concurrent SSE, 4 Live Red-Team Chaos Triggers & Static SPA Serving Suite" {
                    go test -race -v -count=1 ./control-plane/pkg/opsapi
                    if ($LASTEXITCODE -ne 0) { throw "opsapi verbose race test failed" }
                }
            } finally {
                Remove-Item -Force $auditBin -ErrorAction SilentlyContinue
            }
        }

        "phase7" {
            $auditBin = Join-Path $env:TEMP "sovereign-audit-phase7.exe"
            try {
                Invoke-Step "Validating Multi-Region Docker Compose, Dockerfiles & Grafana Dashboard JSON" {
                    $requiredDeploy = @(
                        "deploy/docker/Dockerfile.control-plane",
                        "deploy/docker/Dockerfile.gateway",
                        "deploy/docker/Dockerfile.edge-agent",
                        "deploy/docker/Dockerfile.console",
                        "deploy/docker-compose.yml",
                        "deploy/prometheus/prometheus.yml",
                        "deploy/grafana/provisioning/datasources/prometheus.yml",
                        "deploy/grafana/provisioning/dashboards/sovereign-edge.yml",
                        "deploy/grafana/dashboards/sovereign-edge-overview.json",
                        "deploy/k8s/base/kustomization.yaml",
                        "deploy/k8s/overlays/prod/kustomization.yaml"
                    )
                    foreach ($f in $requiredDeploy) {
                        if (-not (Test-Path $f)) { throw "Missing Phase 7 deployment artifact: $f" }
                        Write-Host ("  [OK] {0}" -f $f)
                    }
                    $null = Get-Content -Raw "deploy/grafana/dashboards/sovereign-edge-overview.json" | ConvertFrom-Json
                    if (Get-Command docker -ErrorAction SilentlyContinue) {
                        docker compose -f deploy/docker-compose.yml config -q
                        if ($LASTEXITCODE -ne 0) { throw "docker compose config validation failed" }
                        Write-Host "  [OK] docker compose -f deploy/docker-compose.yml config -q passed" -ForegroundColor Green
                    }
                    $global:LASTEXITCODE = 0
                }

                Invoke-Step "Building Rust sovereign-edge-agent & Go sovereign-audit Binaries" {
                    Push-Location "edge-agent"
                    try {
                        cargo clippy --all-targets -- -D warnings
                        if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed" }
                        cargo build --bin sovereign-edge-agent
                        if ($LASTEXITCODE -ne 0) { throw "cargo build sovereign-edge-agent failed" }
                    } finally {
                        Pop-Location
                    }
                    $edgeExe = Join-Path (Get-Location) "edge-agent\target\debug\sovereign-edge-agent.exe"
                    if (-not (Test-Path $edgeExe)) { throw "Missing compiled Rust binary at $edgeExe" }
                    $env:SOVEREIGN_EDGE_AGENT_BIN = $edgeExe

                    go vet ./...; if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
                    go build ./...; if ($LASTEXITCODE -ne 0) { throw "go build failed" }
                    go build -o $auditBin ./audit-ledger/cmd/sovereign-audit
                    if ($LASTEXITCODE -ne 0) { throw "build sovereign-audit failed" }
                    $env:SOVEREIGN_AUDIT_BIN = $auditBin
                }

                Invoke-Step "Phase 7 Automated 8-Scenario Red-Team Chaos Suite & K8s Restricted PSS / NetworkPolicy Validation" {
                    go test -race -v -count=1 ./tests/chaos/...
                    if ($LASTEXITCODE -ne 0) { throw "8-scenario red-team chaos suite failed" }
                }

                Invoke-Step "Phase 7 Full Monorepo Race-Detector Suite (go test -race ./...)" {
                    go test -race -p 4 -count=1 ./...
                    if ($LASTEXITCODE -ne 0) { throw "go test -race failed" }
                }
            } finally {
                Remove-Item -Force $auditBin -ErrorAction SilentlyContinue
            }
        }

        "bench" {
            Invoke-Step "Running Unified Reproducible Polyglot Benchmark Suite (cmd/sovereign-bench -> docs/BENCHMARKS.md)" {
                go run ./cmd/sovereign-bench --write-doc docs/BENCHMARKS.md
                if ($LASTEXITCODE -ne 0) { throw "sovereign-bench failed" }
            }
        }

        "phase8" {
            $auditBin = Join-Path $env:TEMP "sovereign-audit-phase8.exe"
            $devstackBin = Join-Path $env:TEMP "sovereign-devstack-phase8.exe"
            try {
                Invoke-Step "Validating Documentation, Benchmarks, CI Workflow, LICENSE & Docker Compose" {
                    $requiredFinal = @(
                        "LICENSE",
                        "README.md",
                        ".github/workflows/ci.yml",
                        "docs/ARCHITECTURE.md",
                        "docs/THREAT_MODEL.md",
                        "docs/PROTOCOL.md",
                        "docs/BENCHMARKS.md"
                    )
                    foreach ($f in $requiredFinal) {
                        if (-not (Test-Path $f)) { throw "Missing Phase 8 deliverable: $f" }
                        $sz = (Get-Item $f).Length
                        if ($sz -lt 500) { throw "Deliverable $f appears incomplete ($sz bytes)" }
                        Write-Host ("  [OK] {0,-35} ({1,6} bytes)" -f $f, $sz)
                    }
                    if (Get-Command docker -ErrorAction SilentlyContinue) {
                        docker compose -f deploy/docker-compose.yml config -q
                        if ($LASTEXITCODE -ne 0) { throw "docker compose config failed" }
                        Write-Host "  [OK] docker compose -f deploy/docker-compose.yml config -q passed" -ForegroundColor Green
                    }
                    $global:LASTEXITCODE = 0
                }

                Invoke-Step "Building Go & Rust Binaries + Running Unified --self-check Demos" {
                    go vet ./...; if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
                    go build ./...; if ($LASTEXITCODE -ne 0) { throw "go build failed" }
                    go build -o $auditBin ./audit-ledger/cmd/sovereign-audit
                    if ($LASTEXITCODE -ne 0) { throw "build sovereign-audit failed" }
                    go build -o $devstackBin ./cmd/sovereign-devstack
                    if ($LASTEXITCODE -ne 0) { throw "build sovereign-devstack failed" }
                    $env:SOVEREIGN_AUDIT_BIN = $auditBin
                    $env:SOVEREIGN_DEVSTACK_BIN = $devstackBin

                    & $devstackBin --self-check
                    if ($LASTEXITCODE -ne 0) { throw "sovereign-devstack --self-check failed" }

                    Push-Location "edge-agent"
                    try {
                        cargo clippy --all-targets -- -D warnings
                        if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed" }
                        cargo build --bin sovereign-edge-agent
                        if ($LASTEXITCODE -ne 0) { throw "cargo build sovereign-edge-agent failed" }
                        cargo run --quiet -- --self-check --region eu-central --node-id eu-edge-01
                        if ($LASTEXITCODE -ne 0) { throw "sovereign-edge-agent --self-check failed" }
                    } finally {
                        Pop-Location
                    }
                    $edgeExe = Join-Path (Get-Location) "edge-agent\target\debug\sovereign-edge-agent.exe"
                    $env:SOVEREIGN_EDGE_AGENT_BIN = $edgeExe
                }

                Invoke-Step "Building Production React + TypeScript War-Room Console (tsc --noEmit && vite build)" {
                    Push-Location "web"
                    try {
                        npm run build
                        if ($LASTEXITCODE -ne 0) { throw "web npm run build failed" }
                    } finally {
                        Pop-Location
                    }
                }

                Invoke-Step "Full Monorepo Go Race-Detector Suite (Phases 1-8 + 8-Scenario Red-Team Chaos + CI Schema)" {
                    go test -race -p 4 -count=1 ./...
                    if ($LASTEXITCODE -ne 0) { throw "go test -race failed" }
                }

                Invoke-Step "Full Rust Edge Agent Unit, WAL Crash-Recovery & Live Polyglot TLS 1.3 mTLS E2E Suite" {
                    Push-Location "edge-agent"
                    try {
                        cargo test
                        if ($LASTEXITCODE -ne 0) { throw "cargo test failed" }
                    } finally {
                        Pop-Location
                    }
                }
            } finally {
                Remove-Item -Force $auditBin -ErrorAction SilentlyContinue
                Remove-Item -Force $devstackBin -ErrorAction SilentlyContinue
            }
        }

        default {
            Invoke-Step "Running Standard Polyglot Verification ($targetPhase)" {
                go vet ./...; if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
                go build ./...; if ($LASTEXITCODE -ne 0) { throw "go build failed" }
                go test -race -count=1 ./...; if ($LASTEXITCODE -ne 0) { throw "go test -race failed" }
            }
        }
    }

    $sw.Stop()
    Write-Host "`n=================================================================" -ForegroundColor Green
    Write-Host (" [PASS] verify-{0} completed cleanly in {1:N2}s" -f $targetPhase, $sw.Elapsed.TotalSeconds) -ForegroundColor Green
    Write-Host "=================================================================" -ForegroundColor Green
} finally {
    Pop-Location
}
