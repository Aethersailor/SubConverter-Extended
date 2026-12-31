#!/usr/bin/env bash
set -euo pipefail

case "$OPENWRT_ARCH" in
  amd64) target=x86_64-unknown-linux-musl ;;
  arm64) target=aarch64-unknown-linux-musl ;;
  armv7) target=armv7-unknown-linux-musleabihf ;;
  armv6) target=arm-unknown-linux-musleabihf ;;
  armel) target=armv5te-unknown-linux-musleabi ;;
  *) echo "Unsupported OpenWrt ABI: $OPENWRT_ARCH" >&2; exit 1 ;;
esac

if [[ $1 == install ]]; then
  rustup target add "$target"
  exit 0
fi

export SCE_CURL_DIR=/build/sysroot/lib PCRE2_SYS_STATIC=1 GOMAXPROCS="$THREADS"
export SCE_BUILD_ID="${SHA:0:7}" SCE_VERSION="$VERSION" SCE_BUILD_DATE="$BUILD_DATE"
# Only the service needs --wrap=main for Go's musl initializer.
for package in sce-app sce-preferences; do
  bash scripts/rust-openwrt-build.sh "$OPENWRT_ARCH" /build/sdk \
    --locked --release --jobs "$THREADS" -p "$package"
done
strip=(/build/sdk/toolchain-*/bin/*-openwrt-linux-strip)
for exe in subconverter subconverter-preferences; do
  "${strip[0]}" --strip-unneeded \
    -o "/openwrt-runtime/$exe" "target/$target/release/$exe"
done
