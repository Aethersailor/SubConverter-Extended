#!/usr/bin/env bash
set -euo pipefail

output="${1:?builder output directory is required}"
install -m755 "$output/src/sce" "$output/src/sce-update" "$output/src/sce-launch" .
cp -a "$output/runtime-root" ./runtime-root

if [[ ${EXTRACT_GENERATED:-false} == true ]]; then
  cp -a "$output"/src/bridge/{go.mod,go.sum,proxy_validation_generated.go,mihomo_capabilities.json} bridge/
fi
