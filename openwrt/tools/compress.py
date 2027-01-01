"""Use libdeflate on the build host, keeping the standard APK and IPK formats."""

import ctypes as ct
from pathlib import Path
import sys
import tempfile
import zlib


def compress(data: bytes, *, gzip: bool) -> bytes:
    lib = ct.CDLL("libdeflate.so.0")
    ptr, size = ct.c_void_p, ct.c_size_t
    lib.libdeflate_alloc_compressor.argtypes = [ct.c_int]
    lib.libdeflate_alloc_compressor.restype = ptr
    lib.libdeflate_free_compressor.argtypes = [ptr]
    lib.libdeflate_free_compressor.restype = None
    prefix = "libdeflate_gzip" if gzip else "libdeflate_deflate"
    bound = getattr(lib, prefix + "_compress_bound")
    bound.argtypes, bound.restype = [ptr, size], size
    encode = getattr(lib, prefix + "_compress")
    encode.argtypes, encode.restype = [ptr, ptr, size, ptr, size], size
    compressor = lib.libdeflate_alloc_compressor(12)
    if not compressor:
        raise MemoryError("libdeflate compressor allocation failed")
    try:
        capacity = bound(compressor, len(data))
        out = ct.create_string_buffer(capacity)
        written = encode(compressor, data, len(data), out, capacity)
        if not written:
            raise ValueError("libdeflate compression failed")
        result = out[:written]
    finally:
        lib.libdeflate_free_compressor(compressor)
    if zlib.decompress(result, 31 if gzip else -15) != data:
        raise ValueError("OpenWrt package compression did not round-trip")
    return result


def repack_apk(path: Path) -> None:
    # apk mkpkg emits an unsigned ADB package in a raw DEFLATE stream.
    # Preserve the entire ADB payload including its metadata and checksums.
    package = path.read_bytes()
    if not package.startswith(b"ADBd"):
        raise ValueError(f"Unexpected APK compression header in {path}")
    stream = zlib.decompressobj(-15)
    data = stream.decompress(package[4:]) + stream.flush()
    if not stream.eof or stream.unused_data:
        raise ValueError(f"Incomplete APK or trailing data in {path}")
    compact = b"ADBd" + compress(data, gzip=False)
    if len(compact) < len(package):
        # mkpkg may run as root inside Docker while the host packager does not.
        with tempfile.TemporaryDirectory(dir=path.parent) as directory:
            output = Path(directory) / path.name
            output.write_bytes(compact)
            output.replace(path)


if __name__ == "__main__":
    if sys.argv[1:] == ["gzip"]:
        sys.stdout.buffer.write(compress(sys.stdin.buffer.read(), gzip=True))
    elif len(sys.argv) == 3 and sys.argv[1] == "apk":
        repack_apk(Path(sys.argv[2]))
    else:
        raise SystemExit("usage: compress.py gzip | apk FILE")
