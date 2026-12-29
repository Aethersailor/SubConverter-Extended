#!/usr/bin/env bash
set -euo pipefail

export VERSION="${1:?version is required}"
arch="${2:?toolchain architecture is required}"
arches="${3:?OpenWrt package architectures are required}"
runtime=build/bridge-output/openwrt-runtime

build_args="$(bash scripts/ci/docker-build-args.sh)"
args=()
while IFS= read -r arg; do
  [ -n "$arg" ] && args+=(--build-arg "$arg")
done <<< "$build_args"
rm -rf "$runtime"
docker buildx build --file docker/Dockerfile.openwrt-rust --platform linux/amd64 \
  --target openwrt-export --output "type=local,dest=$runtime" \
  --build-arg "OPENWRT_ARCH=$arch" "${args[@]}" .

python3 scripts/ci/stage_base.py "$runtime/base"
identity_args=()
if [ "$VERSION" = dev ]; then identity_args+=(--allow-dev); fi
python3 scripts/ci/write_build_info.py write --path "$runtime/BUILD-INFO.json" \
  --version "$VERSION" --revision "$SHA" --build-date "$BUILD_DATE" "${identity_args[@]}"
SOURCE_DIR="$runtime" bash scripts/package-openwrt-apk.sh "$VERSION" "$arch" "$arches"
