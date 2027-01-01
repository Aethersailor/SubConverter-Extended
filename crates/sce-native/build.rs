use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn run(command: &mut Command) {
    let status = command
        .status()
        .unwrap_or_else(|e| panic!("{command:?}: {e}"));
    assert!(status.success(), "{command:?} failed with {status}");
}

fn go(dir: &Path) -> Command {
    let mut cmd = Command::new("go");
    // Generators execute on the host, even for a cross-compiled bridge.
    cmd.current_dir(dir)
        .env("GOWORK", "off")
        .env("GOFLAGS", "-mod=readonly")
        .env("CGO_ENABLED", "0")
        .env_remove("GOOS")
        .env_remove("GOARCH")
        .env_remove("GOARM");
    cmd
}

fn prepare_bridge(root: &Path, out: &Path, openwrt: bool) -> PathBuf {
    // Keep generated sources and any Go module writes out of the checkout.
    let src = root.join("bridge");
    let dir = out.join("bridge");
    fs::create_dir_all(&dir).unwrap();
    for entry in fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension() == Some(OsStr::new("go")) {
            fs::remove_file(path).unwrap();
        }
    }
    for entry in fs::read_dir(&src).unwrap() {
        let file = entry.unwrap();
        let name = file.file_name();
        if name == "go.mod"
            || name == "go.sum"
            || (file.path().extension() == Some(OsStr::new("go"))
                && name != "proxy_validation_generated.go")
        {
            fs::copy(file.path(), dir.join(name)).unwrap();
        }
    }

    // The AST generators require the actual module source even on a cold build.
    run(go(&dir).args(["mod", "download", "github.com/metacubex/mihomo"]));
    let scripts = root.join("scripts");
    run(go(&dir)
        .arg("run")
        .arg(scripts.join("generate_proxy_validation.go"))
        .args([
            "-o",
            "proxy_validation_generated.go",
            "-manifest",
            "mihomo_capabilities.json",
        ]));
    let mut params = go(&dir);
    params
        .arg("run")
        .arg(scripts.join("generate_param_compat.go"))
        .args(["-manifest", "mihomo_capabilities.json", "-rust"])
        .arg(out.join("capabilities.rs"));
    if openwrt {
        params.arg("-openwrt");
    }
    run(&mut params);
    dir
}

fn main() {
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../..");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    println!("cargo::rerun-if-changed=../../bridge");
    println!("cargo::rerun-if-changed=../../scripts/generate_proxy_validation.go");
    println!("cargo::rerun-if-changed=../../scripts/generate_param_compat.go");
    println!("cargo::rerun-if-changed=abi.c");
    for key in [
        "CGO_CFLAGS",
        "CGO_CPPFLAGS",
        "CGO_LDFLAGS",
        "GOTOOLCHAIN",
        "GOROOT",
        "OBJCOPY",
    ] {
        println!("cargo::rerun-if-env-changed={key}");
    }

    let target = env::var("TARGET").unwrap();
    let (os, arch, arm, shared) = match target.as_str() {
        "x86_64-unknown-linux-gnu" => ("linux", "amd64", None, true),
        "aarch64-unknown-linux-gnu" => ("linux", "arm64", None, true),
        "x86_64-pc-windows-gnu" => ("windows", "amd64", None, false),
        "x86_64-unknown-linux-musl" => ("linux", "amd64", None, false),
        "aarch64-unknown-linux-musl" => ("linux", "arm64", None, false),
        "armv7-unknown-linux-gnueabihf" | "armv7-unknown-linux-musleabihf" => {
            ("linux", "arm", Some("7"), false)
        }
        "arm-unknown-linux-musleabihf" => ("linux", "arm", Some("6"), false),
        "armv5te-unknown-linux-musleabi" => ("linux", "arm", Some("5"), false),
        _ => panic!("unsupported Mihomo target: {target}"),
    };
    let compiler = cc::Build::new().get_compiler();
    let openwrt = cfg!(feature = "openwrt") && target.contains("-linux-musl");
    let dir = prepare_bridge(&root, &out, openwrt);
    let mut build = go(&dir);
    build
        .env("GOOS", os)
        .env("GOARCH", arch)
        .env("CGO_ENABLED", "1")
        .env("CC", compiler.path());
    if let Some(version) = arm {
        build.env("GOARM", version);
    }
    let (mode, library) = if shared {
        ("c-shared", "libmihomo.so")
    } else {
        ("c-archive", "libmihomo.a")
    };
    build.args(["build", "-trimpath", "-buildvcs=false"]);
    if openwrt {
        build.args([
            "-ldflags=-s -w -funcalign=4",
            "-gcflags=github.com/klauspost/compress/...=-l",
        ]);
    } else {
        build.arg("-ldflags=-s -w");
    }
    run(build
        .arg(format!("-buildmode={mode}"))
        .arg("-o")
        .arg(out.join(library))
        .arg("."));
    if target.contains("-linux-musl") {
        // The musl loader does not supply argc/argv to archive constructors.
        // sce-platform calls the Go initializer before entering Rust main.
        run(
            Command::new(env::var_os("OBJCOPY").expect("use scripts/rust-openwrt-build.sh"))
                .args(["--rename-section", ".init_array=sce_go_init"])
                .arg(out.join(library)),
        );
    }
    for lock in ["go.mod", "go.sum"] {
        assert!(
            fs::read(dir.join(lock)).unwrap() == fs::read(root.join("bridge").join(lock)).unwrap(),
            "Go modified {lock}; update the bridge lock before building"
        );
    }

    // Validate the header from this build with the target C compiler.
    let width = env::var("CARGO_CFG_TARGET_POINTER_WIDTH").unwrap();
    run(compiler
        .to_command()
        .args(["-std=c11", "-fsyntax-only", "-I"])
        .arg(&out)
        .arg(format!("-DRUST_POINTER_WIDTH={width}"))
        .arg("abi.c"));
    println!("cargo::rustc-link-search=native={}", out.display());
    if shared {
        println!("cargo::rustc-link-lib=dylib=mihomo");
        println!("cargo::metadata=libdir={}", out.display());
    } else {
        println!("cargo::rustc-link-lib=static=mihomo");
        if os == "windows" {
            println!("cargo::rustc-link-lib=ws2_32");
        }
    }
}
