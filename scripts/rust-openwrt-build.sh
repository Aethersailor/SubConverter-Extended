#!/usr/bin/env bash
set -euo pipefail

# Build binaries linked to sce-native. Use a toolchain extracted as in
# scripts/ci/openwrt-sources.sh, then pass any further options to cargo build.
# Usage: bash scripts/rust-openwrt-build.sh <abi> <sdk> [--release -p ...]
abi=${1:?missing OpenWrt ABI}
export STAGING_DIR
STAGING_DIR=$(realpath -e "${2:?missing OpenWrt toolchain root}")
shift 2
case "$abi" in
  amd64) target=x86_64-unknown-linux-musl; profile=x86_64 ;;
  arm64) target=aarch64-unknown-linux-musl; profile=aarch64_generic ;;
  armv7)
    target=armv7-unknown-linux-musleabihf
    profile=arm_cortex-a9+vfpv3-d16
    # The common hard-float package must also run on devices without NEON.
    export CGO_CFLAGS="-march=armv7-a -mtune=generic-armv7-a -mfpu=vfpv3-d16 -mfloat-abi=hard"
    export CFLAGS="$CGO_CFLAGS"
    ;;
  armv6) target=arm-unknown-linux-musleabihf; profile=arm_arm1176jzf-s+vfp ;;
  armel) target=armv5te-unknown-linux-musleabi; profile=arm_arm926ej-s ;;
  *) echo "Unsupported OpenWrt ABI: $abi" >&2; exit 1 ;;
esac

# The three ARM toolchains use the same executable names but different ABIs.
toolchains=("$STAGING_DIR"/toolchain-"${profile}"_gcc-*_musl*)
if [[ ${#toolchains[@]} != 1 || ! -d ${toolchains[0]} ]]; then
  echo "Expected one $profile toolchain in $STAGING_DIR" >&2
  exit 1
fi
export PATH="${toolchains[0]}/bin:$PATH"
cpu=${target%%-*}
host="${toolchains[0]}/bin/${cpu/armv*/arm}-openwrt-linux"
export CC="$host-gcc" AR="$host-ar" OBJCOPY="$host-objcopy"
key=${target^^}
export "CARGO_TARGET_${key//-/_}_LINKER=$CC"
export RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=-crt-static -C link-arg=-Wl,--wrap=main,-z,stack-size=2097152"
exec cargo build --target "$target" "$@"
