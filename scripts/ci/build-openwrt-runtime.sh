#!/usr/bin/env bash
set -euo pipefail

build=$PWD
src="$build/sources"
prefix="$build/sysroot"
out=/openwrt-runtime
threads="${THREADS:-4}"
case "$OPENWRT_ARCH" in
  amd64) cpu=x86_64; export GOARCH=amd64 ;;
  arm64) cpu=aarch64; export GOARCH=arm64 ;;
  armv7) cpu=arm; export GOARCH=arm GOARM=7 ;;
  armv6) cpu=arm; export GOARCH=arm GOARM=6 ;;
  armel) cpu=arm; export GOARCH=arm GOARM=5 ;;
  *) echo "Unsupported OpenWrt ABI: $OPENWRT_ARCH" >&2; exit 1 ;;
esac

export STAGING_DIR="$build/sdk"
toolchains=("$STAGING_DIR"/toolchain-*)
export PATH="${toolchains[0]}/bin:$PATH"
host="$cpu-openwrt-linux"
export CC="$host-gcc" CXX="$host-g++" AR="$host-ar" RANLIB="$host-ranlib" STRIP="$host-strip"
export CFLAGS="-Oz -ffunction-sections -fdata-sections -fPIC"
if [ "$OPENWRT_ARCH" = armv7 ]; then
  # The common hard-float build must also run on ARMv7 CPUs without NEON.
  export CGO_CFLAGS="-march=armv7-a -mtune=generic-armv7-a -mfpu=vfpv3-d16 -mfloat-abi=hard"
  CFLAGS+=" $CGO_CFLAGS"
fi
export CXXFLAGS="$CFLAGS" CPPFLAGS="-I$prefix/include" LDFLAGS="-L$prefix/lib -Wl,--gc-sections"
export PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig"
mkdir -p "$prefix/include" "$prefix/lib" "$out/lib" "$out/licenses"
cat >toolchain.cmake <<EOF
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR $cpu)
set(CMAKE_C_COMPILER $CC)
set(CMAKE_CXX_COMPILER $CXX)
set(CMAKE_FIND_ROOT_PATH "$prefix" "${toolchains[0]}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
EOF

configure() {
  local name="$1" source="$2"
  shift 2
  cmake -GNinja -S "$source" -B "$name" -DCMAKE_TOOLCHAIN_FILE="$build/toolchain.cmake" \
    -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_BUILD_TYPE=MinSizeRel -DCMAKE_POSITION_INDEPENDENT_CODE=ON "$@"
}

# Build the Go archive while the native libraries are being configured and built.
(
  cd /src
  cp bridge/mihomo_schemes.h bridge/param_compat.h src/parser/
  python3 scripts/ci/patch_quickjspp_allocator.py include/quickjspp.hpp
  sed -i "s/#define BUILD_ID \"\"/#define BUILD_ID \"${SHA:0:7}\"/; \
    s/#define VERSION \"dev\"/#define VERSION \"$VERSION\"/; \
    s/#define BUILD_DATE \"\"/#define BUILD_DATE \"$BUILD_DATE\"/" src/version.h
  cd bridge
  rm -f libmihomo.so
  CGO_ENABLED=1 GOOS=linux go build -mod=readonly -trimpath -ldflags='-s -w' -buildmode=c-archive -o libmihomo.a .
  # Hand the Go initializer to openwrt/go_start.cpp instead of the musl loader.
  "$host-objcopy" --rename-section .init_array=sce_go_init libmihomo.a
) &
bridge_pid=$!

# Link against the same PCRE2 SONAME supplied by OpenWrt's libpcre2 package.
configure pcre "$src"/pcre2-* -DBUILD_SHARED_LIBS=ON -DPCRE2_BUILD_PCRE2GREP=OFF -DPCRE2_BUILD_TESTS=OFF
ninja -C pcre -j "$threads" pcre2-8-shared
cp -a pcre/libpcre2-8.so* "$prefix/lib/"
cp pcre/pcre2.h "$prefix/include/"

# OpenWrt system curl builds vary in threaded DNS, IDN and cookie support.
# Share one private HTTP library between the service and preference editor.
configure tls "$src"/mbedtls-* -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF
ninja -C tls -j "$threads" install
configure h2 "$src"/nghttp2-* -DENABLE_LIB_ONLY=ON -DBUILD_STATIC_LIBS=ON -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF
ninja -C h2 -j "$threads" install
(
  cd "$src"/zlib-*
  ./configure --static --prefix="$prefix"
  make -j "$threads" libz.a
  make install
)
build_static() (
  local name="$1"
  shift
  mkdir "$name"
  cd "$name"
  "$src/$name/configure" --build=x86_64-pc-linux-gnu --host="$host" \
    --prefix="$prefix" --enable-static --disable-shared --with-pic "$@"
  if [ "$name" = unistring ]; then
    make -C lib -j "$threads" install
  else
    make -j "$threads"
    make install
  fi
)
# These two archives have no dependencies on the HTTP stack. Build them
# during its serial configure checks, without installing into the sysroot.
(
  bash /src/scripts/ci/patch-quickjs-opcode.sh "$src/quickjspp"
  configure quick "$src/quickjspp" -DBUILD_TESTING=OFF
  ninja -C quick -j "$threads" quickjs
  configure cron "$src/libcron/libcron"
  ninja -C cron -j "$threads" libcron
) &
native_pid=$!

build_static unistring
build_static idn --disable-doc --disable-nls --with-libunistring-prefix="$prefix"
build_static psl --enable-runtime=libidn2 --disable-nls --with-psl-file=/usr/share/publicsuffix/public_suffix_list.dat
curl_src=("$src"/curl-*)
configure http "${curl_src[0]}" \
  -DBUILD_CURL_EXE=OFF -DBUILD_TESTING=OFF -DBUILD_LIBCURL_DOCS=OFF -DBUILD_MISC_DOCS=OFF \
  -DCMAKE_C_STANDARD_LIBRARIES="$prefix/lib/libidn2.a $prefix/lib/libunistring.a" \
  -DCMAKE_SHARED_LINKER_FLAGS="-Wl,--gc-sections,--exclude-libs,ALL,--no-undefined" \
  -DBUILD_SHARED_LIBS=ON -DLIBCURL_OUTPUT_NAME=libsce-curl -DCURL_USE_PKGCONFIG=OFF \
  -DHTTP_ONLY=ON -DCURL_USE_LIBSSH2=OFF -DCURL_USE_OPENSSL=OFF \
  -DCURL_USE_MBEDTLS=ON -DCURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
  -DENABLE_THREADED_RESOLVER=ON -DUSE_NGHTTP2=ON -DUSE_LIBIDN2=ON \
  -DCURL_USE_LIBPSL=ON -DCURL_ZLIB=ON -DCURL_BROTLI=OFF -DCURL_ZSTD=OFF
ninja -C http -j "$threads" libcurl_shared
"$STRIP" --strip-unneeded -o "$out/lib/libsce-curl.so.4" http/lib/libsce-curl.so.4

wait "$native_pid"
ln -s /usr/include/boost /usr/include/rapidjson "$prefix/include/"
wait "$bridge_pid"
# The ARMv5 SDK's static atomic locks require text relocations that musl
# cannot apply when launching a PIE through its ELF interpreter.
atomic_flags="-Wl,-Bstatic -latomic -Wl,-Bdynamic"
if [ "$OPENWRT_ARCH" = armel ]; then atomic_flags="-latomic"; fi
configure app /src -DSCE_OPENWRT_MUSL=ON \
  -DCMAKE_CXX_FLAGS_MINSIZEREL="-Oz -DNDEBUG -fstack-protector-strong -fPIE" \
  -DCMAKE_EXE_LINKER_FLAGS_MINSIZEREL="-pie -Wl,-z,stack-size=2097152 -Wl,--gc-sections" \
  -DCMAKE_CXX_STANDARD_LIBRARIES="$atomic_flags" \
  -DCMAKE_BUILD_WITH_INSTALL_RPATH=ON '-DCMAKE_INSTALL_RPATH=$ORIGIN/lib' \
  -DQUICKJS_INCLUDE_DIRS="$src/quickjspp" -DQUICKJS_LIBRARY="$build/quick/quickjs/libquickjs.a" \
  -DLIBCRON_INCLUDE_DIR=/src/include -DDATE_INCLUDE_DIR=/src/include \
  -DLIBCRON_LIBRARY="$src/libcron/libcron/out/MinSizeRel/liblibcron.a" \
  -DTOML11_INCLUDE_DIR=/src/include -DRAPIDJSON_INCLUDE_DIRS="$prefix/include" \
  -DCURL_INCLUDE_DIR="${curl_src[0]}/include" -DCURL_LIBRARY="$build/http/lib/libsce-curl.so" \
  -DPCRE2_LIBRARY="$prefix/lib/libpcre2-8.so" -DPCRE2_INCLUDE_DIR="$prefix/include"
ninja -C app -j "$threads" subconverter subconverter-preferences
for exe in subconverter subconverter-preferences; do
  "$STRIP" --strip-unneeded -o "$out/$exe" "app/$exe"
done

cp "$src"/curl-*/COPYING "$out/licenses/curl"
cp "$src"/mbedtls-*/LICENSE "$out/licenses/mbedtls"
cp "$src"/nghttp2-*/COPYING "$out/licenses/nghttp2"
cp "$src"/zlib-*/LICENSE "$out/licenses/zlib"
cp "$src/psl/LICENSE" "$out/licenses/libpsl"
cp "$src/idn/COPYING.unicode" "$out/licenses/Unicode"
cp /usr/share/common-licenses/{GPL-3,LGPL-3,Apache-2.0} "$out/licenses/"
