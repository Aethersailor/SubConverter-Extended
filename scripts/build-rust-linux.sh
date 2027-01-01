#!/usr/bin/env bash
set -euo pipefail

# Stage a Linux service and its matching Go library from a single Cargo build.
# Pass --target for cross builds and configure the linker in the calling SDK.
output=$1
shift
mkdir -p "$output"
output=$(realpath "$output")
cd "$(dirname "$0")/.."
log=$(mktemp)
trap 'rm -f "$log"' EXIT
cargo build --locked --release -p sce-app --bin sce \
  --message-format=json-render-diagnostics "$@" >"$log"
# Existing launchers can execute the updater before selecting a loader.
# Keep its C runtime self-contained without changing how Go is linked.
cargo rustc --locked --release -p sce-update --bin sce-update \
  --message-format=json-render-diagnostics "$@" -- -C target-feature=+crt-static >>"$log"
# v1.16.2 invokes its fixed runtime name through the bundled ELF loader.
cargo build --locked --release -p sce-update --bin sce-launch --features portable-launcher \
  --message-format=json-render-diagnostics "$@" >>"$log"
python3 - "$log" "$output" <<'PY'
import json
import os
import shutil
import sys
from pathlib import Path

output = Path(sys.argv[2])
exe = updater = launcher = bridge = None
with open(sys.argv[1]) as log:
    for raw in log:
        item = json.loads(raw)
        if item["reason"] == "compiler-artifact" and item["target"]["name"] == "sce":
            exe = Path(item["executable"])
        if item["reason"] == "compiler-artifact" and item["target"]["name"] == "sce-update":
            updater = Path(item["executable"])
        if item["reason"] == "compiler-artifact" and item["target"]["name"] == "sce-launch":
            launcher = Path(item["executable"])
        if item["reason"] == "build-script-executed" and "sce-native" in item["package_id"]:
            bridge = Path(item["out_dir"])
if not exe or not updater or not launcher or not bridge or not (bridge / "libmihomo.h").is_file():
    raise SystemExit("missing program or matching Mihomo bridge")
library = bridge / "libmihomo.so"
if library.is_file():
    shutil.copy2(library, output / library.name)
elif not (bridge / "libmihomo.a").is_file():
    raise SystemExit("missing Mihomo object")
shutil.copy2(exe, output / "sce")
shutil.copy2(updater, output / "sce-update")
shutil.copy2(launcher, output / "sce-launch")
if destination := os.environ.get("SCE_BRIDGE_OUTPUT"):
    generated = Path(destination)
    generated.mkdir(parents=True, exist_ok=True)
    for name in ("go.mod", "go.sum", "proxy_validation_generated.go", "mihomo_capabilities.json"):
        shutil.copy2(bridge / "bridge" / name, generated / name)
PY
