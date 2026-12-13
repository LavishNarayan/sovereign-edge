$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    $tcRoot = "$env:USERPROFILE\.local\toolchains"
    if (Test-Path "$tcRoot\protoc\bin") {
        $env:PATH = "$tcRoot\go\bin;$env:USERPROFILE\go\bin;$tcRoot\protoc\bin;$env:PATH"
    }

    New-Item -ItemType Directory -Force -Path "proto/gen/go/sovereign/v1" | Out-Null

    $protos = @(
        "proto/identity.proto",
        "proto/policy.proto",
        "proto/telemetry.proto",
        "proto/audit.proto",
        "proto/control.proto"
    )

    if (Get-Command protoc -ErrorAction SilentlyContinue) {
        Write-Host "[proto-gen] Using local protoc: $((protoc --version) -join ' ')"
        protoc `
            --proto_path=proto `
            --go_out=proto/gen/go/sovereign/v1 `
            --go_opt=paths=source_relative `
            --go-grpc_out=proto/gen/go/sovereign/v1 `
            --go-grpc_opt=paths=source_relative `
            @protos
        if ($LASTEXITCODE -ne 0) { throw "protoc failed with exit code $LASTEXITCODE" }
    } elseif (Get-Command docker -ErrorAction SilentlyContinue) {
        Write-Host "[proto-gen] Local protoc not found; falling back to containerized protoc..."
        docker run --rm -v "${repoRoot}:/workspace" -w /workspace namely/protoc-all:1.51_2 `
            -d proto -o proto/gen/go/sovereign/v1 -l go --go-source-relative
        if ($LASTEXITCODE -ne 0) { throw "containerized protoc failed with exit code $LASTEXITCODE" }
    } else {
        throw "Neither local protoc nor docker is available to regenerate protobuf bindings."
    }

    Write-Host "[proto-gen] Go Protobuf & gRPC bindings generated in proto/gen/go/sovereign/v1"
} finally {
    Pop-Location
}
