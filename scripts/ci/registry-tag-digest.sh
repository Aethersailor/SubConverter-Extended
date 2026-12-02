#!/usr/bin/env bash
set -euo pipefail

image="${1:?image required}"
tag="${2:?tag required}"
case "$image" in
  aethersailor/subconverter-extended)
    registry=registry-1.docker.io
    repository="$image"
    token_url="https://auth.docker.io/token?service=registry.docker.io&scope=repository:$repository:pull" ;;
  ghcr.io/aethersailor/subconverter-extended)
    registry=ghcr.io
    repository="${image#ghcr.io/}"
    token_url="https://ghcr.io/token?service=ghcr.io&scope=repository:$repository:pull" ;;
  *) echo "Unknown publication registry: $image" >&2; exit 1 ;;
esac

token="$(curl -fsS "$token_url" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
headers="$(mktemp)"
trap 'rm -f "$headers"' EXIT
status="$(curl -sS --head -D "$headers" -o /dev/null -w '%{http_code}' \
  -H "Authorization: Bearer $token" \
  -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
  "https://$registry/v2/$repository/manifests/$tag")"
case "$status" in
  404) echo absent ;;
  200)
    digest="$(awk 'tolower($1) == "docker-content-digest:" {gsub(/\r/, "", $2); print $2}' "$headers")"
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "Invalid digest for $image:$tag" >&2; exit 1; }
    echo "$digest" ;;
  *) echo "Cannot inspect $image:$tag (HTTP $status)" >&2; exit 1 ;;
esac
