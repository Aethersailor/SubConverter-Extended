#!/usr/bin/env bash
set -euo pipefail

build=$PWD
src="$build/sources"
prefix="$build/sysroot"
out=/openwrt-runtime
threads="${THREADS:-4}"
mkdir -p "$prefix/include" "$prefix/lib" "$out/lib" "$out/licenses" "$build/ld"
ln -s "$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld" "$build/ld/ld.lld"
case "$OPENWRT_ARCH" in
  amd64) cpu=x86_64 ;;
  arm64) cpu=aarch64 ;;
  armv7|armv6) cpu=arm ;;
  armel) cpu=arm; bash "$build/openwrt-atomic.sh" ;;
  *) echo "Unsupported OpenWrt ABI: $OPENWRT_ARCH" >&2; exit 1 ;;
esac

export STAGING_DIR="$build/sdk"
toolchains=("$STAGING_DIR"/toolchain-*)
export PATH="${toolchains[0]}/bin:$PATH"
host="$cpu-openwrt-linux"
export CC="$host-gcc" CXX="$host-g++" AR="$host-gcc-ar" RANLIB="$host-gcc-ranlib" STRIP="$host-strip"
export CFLAGS="-Oz -ffunction-sections -fdata-sections -fPIC"
machine=()
ldflags=("-Wl,--pack-dyn-relocs=relr,--icf=safe,--threads=2")
if [ "$OPENWRT_ARCH" = armv7 ]; then
  # The common hard-float build must also run on ARMv7 CPUs without NEON.
  machine=(-march=armv7-a -mtune=generic-armv7-a -mfpu=vfpv3-d16 -mfloat-abi=hard)
  CFLAGS+=" ${machine[*]}"
  ldflags+=("-Wl,--fix-cortex-a8")
fi
# Only the CMake libraries use Thumb. ARMv6 VFP requires ARM instructions.
lto="-flto=2 -ffat-lto-objects"
cmake_lto="$lto"
if [[ "$OPENWRT_ARCH" == armv7 || "$OPENWRT_ARCH" == armel ]]; then
  cmake_lto="-flto=2 -fno-fat-lto-objects -mthumb"
  machine+=(-mthumb)
fi
export CXXFLAGS="$CFLAGS" CPPFLAGS="-I$prefix/include" LDFLAGS="-L$prefix/lib -Wl,--gc-sections"
export PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig"
cat >toolchain.cmake <<EOF
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR $cpu)
set(CMAKE_C_COMPILER $CC)
set(CMAKE_CXX_COMPILER $CXX)
set(CMAKE_AR "$(command -v "$AR")")
set(CMAKE_RANLIB "$(command -v "$RANLIB")")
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
    -DCMAKE_BUILD_TYPE=MinSizeRel -DCMAKE_C_FLAGS_MINSIZEREL="$cmake_lto -Oz -DNDEBUG" \
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON "$@"
}

# OpenWrt system curl builds vary in threaded DNS, IDN and cookie support.
configure tls "$src"/mbedtls-* -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF
ninja -C tls -j "$threads" install
configure h2 "$src"/nghttp2-* -DENABLE_LIB_ONLY=ON -DBUILD_STATIC_LIBS=ON -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF
ninja -C h2 -j "$threads" install
(
  cd "$src"/zlib-*
  CFLAGS="$CFLAGS $lto" ./configure --static --prefix="$prefix"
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
    make CFLAGS="$CFLAGS $lto" -C lib -j "$threads" install
  else
    make CFLAGS="$CFLAGS $lto" -j "$threads"
    make CFLAGS="$CFLAGS $lto" install
  fi
)

build_static unistring
build_static idn --disable-doc --disable-nls --with-libunistring-prefix="$prefix"
build_static psl --enable-runtime=libidn2 --disable-nls --with-psl-file=/usr/share/publicsuffix/public_suffix_list.dat

# Private ABI used by sce and sce-fetch. Keep the map in both link steps so
# GCC can eliminate unused functions across curl and its static dependencies.
cat >curl.map <<'EOF'
{
  global:
    curl_easy_cleanup;
    curl_easy_getinfo;
    curl_easy_init;
    curl_easy_perform;
    curl_easy_setopt;
    curl_easy_strerror;
    curl_formfree;
    curl_global_init;
    curl_multi_add_handle;
    curl_multi_cleanup;
    curl_multi_info_read;
    curl_multi_init;
    curl_multi_perform;
    curl_multi_remove_handle;
    curl_multi_wait;
    curl_slist_append;
    curl_slist_free_all;
    curl_version_info;
  local: *;
};
EOF
shared="-Wl,--gc-sections,--exclude-libs,ALL,--no-undefined,--version-script=$build/curl.map"
curl_src=("$src"/curl-*)
configure http "${curl_src[0]}" \
  -DBUILD_CURL_EXE=OFF -DBUILD_TESTING=OFF -DBUILD_LIBCURL_DOCS=OFF -DBUILD_MISC_DOCS=OFF \
  -DCMAKE_C_STANDARD_LIBRARIES="$prefix/lib/libidn2.a $prefix/lib/libunistring.a" \
  -DCMAKE_SHARED_LINKER_FLAGS="$shared -flto-partition=one -save-temps=obj" \
  -DBUILD_SHARED_LIBS=ON -DLIBCURL_OUTPUT_NAME=libsce-curl -DCURL_USE_PKGCONFIG=OFF \
  -DHTTP_ONLY=ON -DCURL_USE_LIBSSH2=OFF -DCURL_USE_OPENSSL=OFF \
  -DCURL_USE_MBEDTLS=ON -DCURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
  -DENABLE_THREADED_RESOLVER=ON -DUSE_NGHTTP2=ON -DUSE_LIBIDN2=ON \
  -DCURL_USE_LIBPSL=ON -DCURL_ZLIB=ON -DCURL_BROTLI=OFF -DCURL_ZSTD=OFF
ninja -C http -j "$threads" libcurl_shared

# LLD cannot read GCC LTO objects. Assemble GCC's single native partition
# with the target compiler, then use Rust's LLD for ICF and packed relocations.
"$CC" -fPIC "${machine[@]}" -fno-lto -shared http/lib/libsce-curl.so*.ltrans*.ltrans.s \
  -B"$build/ld" -fuse-ld=lld "${ldflags[@]}" "$shared" -Wl,-soname,libsce-curl.so.4 -o curl.so
"$STRIP" --strip-unneeded -o "$out/lib/libsce-curl.so.4" curl.so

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
