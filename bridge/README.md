# Mihomo bridge

The Rust service uses the Go module pinned by [go.mod](go.mod) and [go.sum](go.sum).
The bridge handles native subscription parsing for Clash and ClashR, decoding
of MRS rulesets and Age response encryption. Other formats use the Rust
importers. A rejected native subscription never falls back to a second parser.

Before preloading rules, the service configures the embedded Go runtime.
`compat` defaults to `GOMAXPROCS=1` and `GOGC=50` to reduce the working
set on routers. `force_max` defaults to `GOGC=500` to reduce collection
overhead during bursts. Explicit environment values take precedence.
`adaptive` leaves both settings to the Go runtime.

## Building

Install Rust, Go and a C compiler for the target. From the repository root,
run `cargo build --locked -p sce-app`. Cargo invokes
[the native build script](../crates/sce-native/build.rs). It copies the Go
bridge into its own build directory, generates validation code there and
checks the Rust bindings against the target's cgo header. The header, library
and Rust capability tables stay in Cargo's output directory.

GNU/Linux amd64 and arm64 use a shared library. The portable packaging script
stages the matching library with the executable. Windows amd64, GNU/Linux
ARMv7 and the OpenWrt builds link a Go archive. On musl the platform entry
point passes argc and argv to the Go initializer before Rust starts.

## Updating the dependency

The development workflow can refresh the pinned Go dependencies and the
two checked-in generated files, `mihomo_capabilities.json` and
`proxy_validation_generated.go`. For a local refresh, update the Go module
in this directory, run `go mod tidy` and run `bash build.sh`. Review the
module changes together with both generated files. The parameter generator
also reads the pinned Go syntax tree to determine which options cannot be
overridden. Preserve that step when changing the generator.

The service and its Mihomo dependency are distributed under GPL-3.0. See
[the project license](../LICENSE).
