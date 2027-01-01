# Build SubConverter-Extended

The Rust development build uses Cargo for the `sce` service, the
portable updater and the OpenWrt preference editor. It retains the Mihomo
Go module. Run the build commands from the repository root.

## Prerequisites

Use Rust 1.101.0, Go 1.26 or a compatible newer toolchain, a C compiler for
the selected target and Python 3 for packaging. Debian builds need
`build-essential`, `pkg-config`, `libcurl4-openssl-dev` and CA certificates.
The service checks that libcurl provides TLS. On Windows use the Rust
`x86_64-pc-windows-gnu` toolchain and MSYS2 UCRT64 GCC. Add the UCRT64 bin
directory to the current build environment.

Keep `Cargo.lock`, `bridge/go.mod`, `bridge/go.sum` and
`scripts/ci/dependencies.lock.json` together when reproducing a build. The
[Mihomo bridge](bridge/README.md) reads the pinned module's source during
compilation. A cold build needs access to the module and crate registries.
The development refresh updates Go modules and image pins. Review Cargo
dependency updates separately and commit the resulting lockfile with the
affected workspace manifests.

Keep the [local HTTP libraries](crates/sce-app/vendor/README.md) in the
build context. Their version pins preserve the v1 HTTP/1 request head limit
of 819,200 bytes, including the request line and all header fields. Reverse
proxies and clients may impose smaller limits.

## Local service

For local development, use a disposable directory. The following Linux example
uses a local preference and a synthetic node so no remote subscription is
needed.

```sh
work=$(mktemp -d)
printf '%s\n' '[common]' 'default_external_config=local.ini' '[server]' \
  'listen=127.0.0.1' 'port=25500' > "$work/pref.ini"
printf '%s\n' '[custom]' 'enable_rule_generator=false' > "$work/local.ini"
cargo run --locked -p sce-app --bin sce -- -f "$work/pref.ini"
```

From a second terminal, request a node list.

```sh
curl --get 'http://127.0.0.1:25500/sub' \
  --data-urlencode target=clash --data-urlencode list=true \
  --data-urlencode 'url=ss://YWVzLTEyOC1nY206cGFzc3dvcmQ@example.com:8388#Smoke'
```

For a normal installation use a complete set of factory resources. The
example preferences can reference remote templates. Configuration and
relative resource paths follow the selected preference file.

## Resource modes in the Rust build

Choose `compat` for small devices. It runs one conversion at a time and can
start another while waiting for downloads. Choose `adaptive` to adjust
parallelism with load. On dedicated public servers, `force_max` schedules
conversions across available CPUs and lets slow downloads yield their slots.
It ignores the ordinary connection and thread settings and tries to raise the
process file descriptor soft limit to the hard limit on Linux. Capacity
depends on hardware, subscription size and upstream latency.

In `force_max`, bodyless GET and HEAD requests to `/sub` can queue for up to
300 seconds separately from `request_deadline_ms`. Account for both intervals
when setting client and proxy timeouts. Other requests include queue time in
their deadline.

### Rust 开发版的资源模式

路由器等低配置设备建议用 `compat`。它一次执行一个转换计算，等待下载时可处理其他请求。
需要根据负载调整并行度时选 `adaptive`。独占服务器上的公共服务可用 `force_max`，
按可用 CPU 并行调度转换，慢下载会让出计算位置。此模式忽略普通模式的连接和线程数配置，
在 Linux 上尝试将本进程的文件描述符软限制提高到硬限制。实际容量取决于主机资源、
订阅规模和上游响应时间。

在 `force_max` 下，无请求体的 `/sub` GET 和 HEAD 请求可单独排队最多 300 秒，
余下处理时间受 `request_deadline_ms` 限制。客户端和反向代理的超时设置需要考虑两段时间。
其他请求的时限包含排队。

## Portable staging

On GNU/Linux, use `bash scripts/build-rust-linux.sh ./build/rust` to stage
`sce`, `sce-update`, `sce-launch` and the matching Go library when shared.
The script forwards additional Cargo build arguments. On Windows, run
`./scripts/build-rust-windows.ps1 -OutputDirectory ./build/windows-amd64`
from PowerShell. The Windows helper sets `PCRE2_SYS_STATIC=1` so a MinGW
PCRE2 DLL does not have to be installed on the target.

The packagers place the service in `SCE-RUNTIME` and provide a stable
`sce` entry point in the installation directory. The updater is
`sce-update`. On Windows both programs use the `.exe` suffix. Keep the
compatibility entries in the package. Flat v1 installers verify the original
names in the root and v1.16.2 also looks for them inside `SCE-RUNTIME`.

Distribution packages include templates, libraries and build metadata. Use the repository's
packagers in a clean build directory. Do not run packaging commands against
a live installation. Launch extracted packages with `start.sh` on Linux or
`start.ps1` / `start.bat` on Windows. For migration and rollback see the
bundled `UPDATE-README.txt`. Use the same verified release archive for a fresh install
or an offline migration. After extracting it separately, run
`sce-update migrate --from <old-installation>` there with the old service stopped.
The stable entries delegate to the selected runtime. Custom launcher files
remain under operator control. The two catalogs in `crates/sce-update` identify
official v1 executables and unchanged factory resources. To reproduce them
from verified archives, see `scripts/ci/legacy_portable.py` and
`scripts/ci/legacy_resources.py`.

## Containers and OpenWrt

The container starts `/usr/local/bin/start-sce` and runs `/usr/bin/sce`.
The original executable and startup paths remain available as compatibility
links in the image for existing command overrides.
The image name, port and volume paths are unchanged. Nonempty `SCE_*`
settings take precedence over corresponding v1 environment variables.

OpenWrt keeps `/usr/bin/subconverter-extended` as the public command.
It dispatches to `sce` or `sce-preferences`. New installations use
`/etc/subconverter-extended`. Existing installations retain their original
configuration directory, including edited resources and update state.

```sh
docker buildx build --load --platform linux/amd64 -t sce-local .
docker run --rm -p 127.0.0.1:25500:25500 sce-local
```

The default Dockerfile also supports Linux arm64 and ARMv7. Its `ci-export`
stage produces the inputs used by the GNU/Linux packager. The OpenWrt
cross-build uses a separate Dockerfile with an x86-64 Linux build host.

```sh
docker buildx build --platform linux/amd64 -f docker/Dockerfile.openwrt-rust \
  --build-arg OPENWRT_ARCH=arm64 --target openwrt-export \
  --output type=local,dest=build/openwrt-arm64 .
```

The supported SDK groups are `amd64`, `arm64`, `armv7`, `armv6` and `armel`.
The export includes the service, preference editor, private curl library,
APK download helper and licenses. Only this builder selects the `openwrt`
Cargo features and `openwrt/cargo.toml`. It generates the compact Mieru
codec in its private copy of the Go bridge.

The packaging step uses Python 3 and libdeflate (`libdeflate0` on Debian)
on the build host. Both formats install native files and include the LuCI
assets. Only APK includes the download helper. The service works without
LuCI, system curl or additional kernel modules.

When upgrading from v1, the original APK updater verifies both downloads.
The new updater finishes the same transaction after apk removes unused
dependencies. Restoring an older version still requires access to its
dependencies. On ARM, the v1.8.3 updater can fail architecture detection
before downloading a release. An existing package feed can deliver the fix
to devices that track the package by name.

A successful cross-build does not validate installation on a specific device.

## Workspace layout

| Package | Responsibility |
|---|---|
| sce-app | HTTP, CLI, fetching, templates, rules, diagnostics and service orchestration |
| sce-core | Request parameters, target selection, source tags, groups and YAML emission |
| sce-regex | PCRE2 matching and extended replacement expressions |
| sce-config | Preferences, imports, external configuration and reload validation |
| sce-native / sce-platform | Mihomo Go bindings and operating system entry points |
| sce-links / sce-formats | Legacy inputs, share links and client-specific configuration |
| sce-script | QuickJS host bindings, filtering and scheduled scripts |
| sce-runtime | Resource discovery, budgets, admission and cancellation |
| sce-statistics | Counters, time windows, checkpoints and write-ahead log |
| sce-preferences | OpenWrt configuration editing and migration |
| sce-update | Portable checks, installation, recovery and rollback |

The former C++ source and static-library interface remain available in
[the development baseline](https://github.com/Aethersailor/SubConverter-Extended/tree/9fed3a310defecfb5c90f55c72e4dcc177b8c7ec).
The Rust crates do not provide a binary-compatible C++ static library.
