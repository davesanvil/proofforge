#!/usr/bin/env bash
# Generate Python gRPC stubs for NVIDIA OpenShell (0.1.12 / 0.1.13) supervisor_middleware.proto.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-python3}"
mkdir -p "$ROOT/gen"
"$PYTHON" -m grpc_tools.protoc \
  -I "$ROOT/proto" \
  --python_out="$ROOT/gen" \
  --grpc_python_out="$ROOT/gen" \
  "$ROOT/proto/extension.proto" \
  "$ROOT/proto/supervisor_middleware.proto"
touch "$ROOT/gen/__init__.py"
echo "Generated OpenShell middleware gRPC stubs in $ROOT/gen"
