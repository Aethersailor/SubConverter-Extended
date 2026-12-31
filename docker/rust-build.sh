#!/usr/bin/env bash
set -euo pipefail

if [[ $1 == refresh ]]; then
  # Only the dev refresh runs in the Go stage with a writable module lock.
  go_get() {
    local delay
    for delay in 5 10; do
      go get "$@" && return
      sleep "$delay"
    done
    go get "$@"
  }
  go_get "github.com/metacubex/mihomo@${MIHOMO_REF:?missing Mihomo revision}"
  # Keep the bridge and the Mieru protobuf API compatible when updating
  # indirect dependencies. Reapply their selected versions together.
  modules=(github.com/metacubex/mihomo github.com/enfein/mieru/v3 google.golang.org/protobuf)
  pins=()
  for module in "${modules[@]}"; do
    version=$(go list -m -f '{{.Version}}' "$module")
    pins+=("$module@${version:?missing module version}")
  done
  go_get -u all
  go_get "${pins[@]}"
  go mod tidy
  for i in "${!modules[@]}"; do
    [[ $(go list -m -f '{{.Path}}@{{.Version}}' "${modules[i]}") == "${pins[i]}" ]]
  done
  exit 0
fi

case "$TARGETPLATFORM" in
  linux/amd64) deb=amd64; triplet=x86_64-linux-gnu; target=x86_64-unknown-linux-gnu ;;
  linux/arm64|linux/arm64/v8) deb=arm64; triplet=aarch64-linux-gnu; target=aarch64-unknown-linux-gnu ;;
  linux/arm/v7) deb=armhf; triplet=arm-linux-gnueabihf; target=armv7-unknown-linux-gnueabihf ;;
  *) echo "Unsupported platform: $TARGETPLATFORM" >&2; exit 1 ;;
esac

if [[ $1 == install ]]; then
  packages=(ca-certificates tzdata python3 pkg-config "libcurl4-openssl-dev:$deb")
  if [[ $(dpkg --print-architecture) != "$deb" ]]; then
    dpkg --add-architecture "$deb"
    packages+=("gcc-$triplet" "libc6-dev-$deb-cross")
    rustup target add "$target"
  fi
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${packages[@]}"
  rm -rf /var/lib/apt/lists/*
  exit 0
fi

export CC="$triplet-gcc" AR="$triplet-ar"
key=${target^^}
export "CARGO_TARGET_${key//-/_}_LINKER=$CC"
export PKG_CONFIG_ALLOW_CROSS=1 PKG_CONFIG_LIBDIR="/usr/lib/$triplet/pkgconfig"
export PCRE2_SYS_STATIC=1 GOMAXPROCS="$THREADS"
export SCE_BUILD_ID="${SHA:0:7}" SCE_VERSION="${VERSION:-dev}" SCE_BUILD_DATE="$BUILD_DATE"
SCE_BRIDGE_OUTPUT=/out/bridge bash scripts/build-rust-linux.sh /out --target "$target" --jobs "$THREADS"

if [[ -f /out/libmihomo.so ]]; then
  install -Dm755 /out/libmihomo.so /usr/lib/libmihomo.so
fi
ELF_LIBRARY_PATH="/usr/lib/$triplet:/lib/$triplet:/usr/$triplet/lib:/usr/lib" \
  bash scripts/ci/copy-elf-runtime-deps.sh /runtime /out/subconverter /out/subconverter-update \
    libnss_dns.so.2 libnss_files.so.2 libresolv.so.2
install -Dm644 /etc/ssl/certs/ca-certificates.crt /runtime/etc/ssl/certs/ca-certificates.crt
install -Dm644 /etc/nsswitch.conf /runtime/etc/nsswitch.conf
install -d /runtime/usr/share
# Portable updaters reject archive links, including timezone aliases.
cp -aL /usr/share/zoneinfo /runtime/usr/share/
install -m644 /usr/share/zoneinfo/Asia/Shanghai /runtime/etc/localtime
echo Asia/Shanghai >/runtime/etc/timezone
