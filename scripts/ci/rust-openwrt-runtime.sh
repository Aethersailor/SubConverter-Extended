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
export RUSTFLAGS="-C link-arg=-B/build/ld -C link-arg=-fuse-ld=lld -C link-arg=-Wl,--pack-dyn-relocs=relr,--icf=safe,--threads=2"
# Only the service needs --wrap=main for Go's musl initializer.
for package in sce-app sce-preferences; do
  profile=(--config openwrt/cargo.toml)
  if [[ $package == sce-preferences ]]; then
    profile+=(--config 'profile.release.opt-level="z"')
  fi
  bash scripts/rust-openwrt-build.sh "$OPENWRT_ARCH" /build/sdk \
    --locked --release --jobs "$THREADS" -p "$package" --features openwrt "${profile[@]}"
done
strip=(/build/sdk/toolchain-*/bin/*-openwrt-linux-strip)
for exe in sce sce-preferences; do
  "${strip[0]}" --strip-unneeded \
    -o "/openwrt-runtime/$exe" "target/$target/release/$exe"
done

# The APK updater needs the private curl stack even while sce is stopped.
export STAGING_DIR=/build/sdk
cc=(/build/sdk/toolchain-*/bin/*-openwrt-linux-gcc)
machine=()
if [[ "$OPENWRT_ARCH" == armv7 ]]; then
  machine=(-march=armv7-a -mtune=generic-armv7-a -mfpu=vfpv3-d16 -mfloat-abi=hard)
fi
"${cc[0]}" "${machine[@]}" -std=gnu11 -Wall -Wextra -Werror -Oz -fPIE -pie \
  -fstack-protector-strong -ffunction-sections -fdata-sections -s -I/build/sysroot/include \
  -B/build/ld -fuse-ld=lld -Wl,--gc-sections,-z,relro,-z,now,--pack-dyn-relocs=relr \
  -Wl,-rpath,'$ORIGIN/lib' openwrt/sce-fetch.c -L"$SCE_CURL_DIR" -l:libsce-curl.so.4 \
  -o /openwrt-runtime/sce-fetch
