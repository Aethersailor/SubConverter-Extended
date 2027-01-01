#!/usr/bin/env bash
set -euo pipefail

# ARMv5 uses libatomic for 64-bit operations. Its SDK lock.o has absolute
# references to the mutex table, which cannot be linked into a PIE with -z text.
build=$PWD
src="$build/sources/gcc"
export STAGING_DIR="$build/sdk"
sdk="$STAGING_DIR/toolchain-arm_arm926ej-s_gcc-13.3.0_musl_eabi"
export PATH="$sdk/bin:$PATH"
target=arm-openwrt-linux-muslgnueabi
export CC="$target-gcc" AR="$target-ar" NM="$target-nm" RANLIB="$target-ranlib"
export CFLAGS="-g -Os -mcpu=arm926ej-s -mfloat-abi=soft -marm -fno-caller-saves -fno-plt -fhonour-copts -fstack-protector"
export LDFLAGS="-Wl,-z,relro,-z,now"

mkdir atomic
cd atomic
"$src/libatomic/configure" --build=x86_64-pc-linux-gnu --host="$target" --target="$target" \
  --disable-multilib --disable-shared --enable-static --enable-threads=posix
make CFLAGS="$CFLAGS -fPIC -ffunction-sections -fdata-sections" lock.lo

# Keep the original SDK untouched and replace only the affected member.
archive="$build/sysroot/lib/libatomic.a"
cp "$sdk/lib/libatomic.a" "$archive"
"$AR" rcs "$archive" lock.o
cp "$src/COPYING.RUNTIME" /openwrt-runtime/licenses/
