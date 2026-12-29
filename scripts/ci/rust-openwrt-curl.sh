#!/usr/bin/env bash
set -euo pipefail

build=$PWD
src="$build/sources"
prefix="$build/sysroot"
out=/openwrt-runtime
threads="${THREADS:-4}"
case "$OPENWRT_ARCH" in
  amd64) cpu=x86_64 ;;
  arm64) cpu=aarch64 ;;
  armv7|armv6|armel) cpu=arm ;;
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
  CFLAGS+=" -march=armv7-a -mtune=generic-armv7-a -mfpu=vfpv3-d16 -mfloat-abi=hard"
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

# OpenWrt system curl builds vary in threaded DNS, IDN and cookie support.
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

# curl-sys probes libcurl through pkg-config. Only expose the private SONAME
# and keep the linker symlinks, headers and metadata out of the package.
ln -s "$out/lib/libsce-curl.so.4" "$prefix/lib/libsce-curl.so.4"
ln -s libsce-curl.so.4 "$prefix/lib/libsce-curl.so"
ln -s "${curl_src[0]}/include/curl" "$prefix/include/curl"
sed -e '/^Requires/d' -e '/^Libs\.private/d' -e "s|^Libs:.*|Libs: -L$prefix/lib -lsce-curl|" \
  http/libcurl.pc >"$PKG_CONFIG_LIBDIR/libcurl.pc"

cp "$src"/curl-*/COPYING "$out/licenses/curl"
cp "$src"/mbedtls-*/LICENSE "$out/licenses/mbedtls"
cp "$src"/nghttp2-*/COPYING "$out/licenses/nghttp2"
cp "$src"/zlib-*/LICENSE "$out/licenses/zlib"
cp "$src/psl/LICENSE" "$out/licenses/libpsl"
cp "$src/idn/COPYING.unicode" "$out/licenses/Unicode"
cp /usr/share/common-licenses/{GPL-3,LGPL-3,Apache-2.0} "$out/licenses/"
cp /usr/share/doc/publicsuffix/copyright "$out/licenses/publicsuffix"
