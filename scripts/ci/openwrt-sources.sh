#!/usr/bin/env bash
set -euo pipefail

# Build against the oldest supported OpenWrt musl ABI. Each toolchain runs
# on x86-64 Linux. ARMv6 VFP has a hard-float ABI but cannot run ARMv7 code.
case "$OPENWRT_ARCH" in
  amd64)
    target=x86/64
    digest=1f5a5bf8f2a47f04b6ea13f1d650d099bc8387b94a15fbbd284d136d21116294 ;;
  arm64)
    target=armsr/armv8
    digest=4ac9dd59c6ea4a23c8542c917c1cdfa9368bf7c1e83a33b39bc8f369eb6f636c ;;
  armv7)
    target=mvebu/cortexa9
    digest=6696d84dbd27bc192c737ae162cb3a574c56c30777415ae93015324508669a48 ;;
  armv6)
    target=bcm27xx/bcm2708
    digest=af864d6ed68aacabc6526521420f3fcfd2dc7cdc73f6c57e313759515244f471 ;;
  armel)
    target=at91/sam9x
    digest=6f1cc10d2d60cc4dd333c9c2063d88dcb51767787de11c5147b281303af2fe3e ;;
  *) echo "Unsupported OpenWrt ABI: $OPENWRT_ARCH" >&2; exit 1 ;;
esac

sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources
apt-get update
extra_packages=()
if [[ "$OPENWRT_ARCH" == armv* || "$OPENWRT_ARCH" == armel ]]; then
  extra_packages=(clang libclang-dev)
fi
apt-get install -y --no-install-recommends build-essential cmake ninja-build \
  pkg-config python3 git ca-certificates curl zstd publicsuffix "${extra_packages[@]}"

fetch_archive() {
  local url="$1" sha="$2" dir="$3"
  shift 3
  local archive="$dir.archive"
  local options=(-fsSL --proto '=https' --connect-timeout 20 --max-time 180 --retry 2 --retry-all-errors)
  if ! curl "${options[@]}" "$url" -o "$archive"; then
    [[ "$url" = https://ftp.gnu.org/gnu/* ]] || return 1
    curl "${options[@]}" "https://ftpmirror.gnu.org/${url#https://ftp.gnu.org/gnu/}" -o "$archive"
  fi
  echo "$sha  $archive" | sha256sum -c -
  mkdir -p "$dir"
  tar -xf "$archive" --strip-components=1 -C "$dir" "$@"
  rm "$archive"
}

abi=musl
if [[ "$OPENWRT_ARCH" = armv* || "$OPENWRT_ARCH" = armel ]]; then abi=musl_eabi; fi
toolchain="openwrt-toolchain-24.10.8-${target/\//-}_gcc-13.3.0_${abi}.Linux-x86_64.tar.zst"
fetch_archive "https://downloads.openwrt.org/releases/24.10.8/targets/$target/$toolchain" "$digest" sdk &
pids=("$!")

mkdir sources
cd sources
# Use the patched Debian sources for the network stack. GNU release tarballs
# include configure and do not need gnulib or a bootstrap checkout.
apt-get source --only-source curl mbedtls nghttp2 zlib &
pids+=("$!")
fetch_archive https://ftp.gnu.org/gnu/libunistring/libunistring-1.3.tar.xz \
  f245786c831d25150f3dfb4317cda1acc5e3f79a5da4ad073ddca58886569527 unistring &
pids+=("$!")
fetch_archive https://ftp.gnu.org/gnu/libidn/libidn2-2.3.8.tar.gz \
  f557911bf6171621e1f72ff35f5b1825bb35b52ed45325dcdee931e5d3c0787a idn &
pids+=("$!")
fetch_archive https://github.com/rockdaboot/libpsl/releases/download/0.21.5/libpsl-0.21.5.tar.gz \
  1dcc9ceae8b128f3c0b3f654decd0e1e891afc6ff81098f227ef260449dae208 psl &
pids+=("$!")

if [[ "$OPENWRT_ARCH" == armel ]]; then
  # Match the OpenWrt SDK's GCC. Extract only libatomic and its build support.
  fetch_archive https://ftp.gnu.org/gnu/gcc/gcc-13.3.0/gcc-13.3.0.tar.xz \
    0845e9621c9543a13f484e94584a49ffc0129970e9914624235fc1d061a0c083 gcc \
    gcc-13.3.0/{libatomic,COPYING,COPYING3,COPYING.RUNTIME,config.guess,config.sub,config-ml.in,install-sh,ltmain.sh} \
    gcc-13.3.0/{config,gcc/BASE-VER,include,move-if-change,depcomp,missing,mkinstalldirs} \
    gcc-13.3.0/{libtool.m4,ltoptions.m4,ltsugar.m4,ltversion.m4,lt~obsolete.m4} &
  pids+=("$!")
fi

for pid in "${pids[@]}"; do
  wait "$pid"
done
