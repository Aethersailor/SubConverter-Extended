fn main() {
    if std::env::var("TARGET").as_deref() == Ok("armv5te-unknown-linux-musleabi") {
        // QuickJS performs 64-bit atomic operations on the ARMv5 EABI.
        // Append after the QuickJS archive so --as-needed sees its references.
        println!("cargo::rustc-link-arg=-Wl,-Bdynamic,-latomic");
    }
    if std::env::var("TARGET").as_deref() == Ok("arm-unknown-linux-musleabihf") {
        println!("cargo::rustc-link-arg=-Wl,-Bstatic,-latomic,-Bdynamic");
    }
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("musl") {
        println!("cargo::rustc-link-arg=-Wl,-rpath,$ORIGIN/lib");
    }
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
        && std::env::var("DEP_MIHOMO_LIBDIR").is_ok()
    {
        println!("cargo::rustc-link-arg=-Wl,-rpath,$ORIGIN:$ORIGIN/usr/lib:$ORIGIN/../lib");
    }
    for name in ["SCE_VERSION", "SCE_BUILD_ID", "SCE_BUILD_DATE"] {
        println!("cargo::rerun-if-env-changed={name}");
    }
}
