#!/usr/bin/env bash
set -euo pipefail

manifest=mihomo_capabilities.json
validation=proxy_validation_generated.go
schemes=mihomo_schemes.h
compat=param_compat.h

if [ "${1:-}" = "--outputs" ]; then
  printf '%s\n' "bridge/$manifest" "bridge/$validation" "src/parser/$schemes" "src/parser/$compat"
  exit 0
fi

cd "$(dirname "$0")/../../bridge"
# Docker stages the headers beside the Go library before copying them into the source tree.
parser_dir="${1:-../src/parser}"
go run ../scripts/generate_proxy_validation.go -o "$validation" -manifest "$manifest"
go run ../scripts/generate_schemes.go -manifest "$manifest" -o "$parser_dir/$schemes"
go run ../scripts/generate_param_compat.go -manifest "$manifest" -o "$parser_dir/$compat"
