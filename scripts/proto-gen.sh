#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

mkdir -p proto/gen/go/sovereign/v1

PROTOS=(
  proto/identity.proto
  proto/policy.proto
  proto/telemetry.proto
  proto/audit.proto
  proto/control.proto
)

if command -v protoc >/dev/null 2>&1; then
  echo "[proto-gen] Using local protoc: $(protoc --version)"
  protoc \
    --proto_path=proto \
    --go_out=proto/gen/go/sovereign/v1 \
    --go_opt=paths=source_relative \
    --go-grpc_out=proto/gen/go/sovereign/v1 \
    --go-grpc_opt=paths=source_relative \
    "${PROTOS[@]}"
elif command -v docker >/dev/null 2>&1; then
  echo "[proto-gen] Local protoc not found; using containerized protoc..."
  docker run --rm -v "${REPO_ROOT}:/workspace" -w /workspace namely/protoc-all:1.51_2 \
    -d proto -o proto/gen/go/sovereign/v1 -l go --go-source-relative
else
  echo "ERROR: Neither protoc nor docker found." >&2
  exit 1
fi

echo "[proto-gen] Go Protobuf & gRPC bindings generated in proto/gen/go/sovereign/v1"
