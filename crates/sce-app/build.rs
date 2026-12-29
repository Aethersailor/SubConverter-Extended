fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
        && std::env::var("DEP_MIHOMO_LIBDIR").is_ok()
    {
        println!("cargo::rustc-link-arg=-Wl,-rpath,$ORIGIN:$ORIGIN/../lib");
    }
    for name in ["SCE_VERSION", "SCE_BUILD_ID", "SCE_BUILD_DATE"] {
        println!("cargo::rerun-if-env-changed={name}");
    }
}
