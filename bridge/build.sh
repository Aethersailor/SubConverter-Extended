#!/usr/bin/env bash
# Build the Mihomo parser bridge as a static c-archive.

set -euo pipefail

cd "$(dirname "$0")"

echo "==> Downloading Go dependencies..."
go mod download

echo "==> Generating proxy validation metadata and parser headers..."
bash ../scripts/ci/generate-bridge.sh

echo "==> Building static library..."
CGO_ENABLED=1 go build \
    -trimpath \
    -buildmode=c-archive \
    -ldflags="-s -w" \
    -o libmihomo.a \
    .

echo "==> Build completed."
echo "Generated files:"
ls -lh libmihomo.a libmihomo.h mihomo_capabilities.json

echo ""
echo "==> Library info:"
if command -v file >/dev/null 2>&1; then
    file libmihomo.a
fi
size libmihomo.a 2>/dev/null || stat -c%s libmihomo.a
