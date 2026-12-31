#!/usr/bin/env bash
# Regenerate only the two source-controlled Mihomo capability artifacts.
set -euo pipefail
cd "$(dirname "$0")"
export GOWORK=off GOFLAGS=-mod=readonly
go mod download github.com/metacubex/mihomo
go run ../scripts/generate_proxy_validation.go \
    -o proxy_validation_generated.go -manifest mihomo_capabilities.json

# Cargo builds the target-specific Go library and checks its generated ABI.
cargo build --locked --manifest-path ../Cargo.toml -p sce-native
