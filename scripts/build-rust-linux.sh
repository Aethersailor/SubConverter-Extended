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
cargo build --locked --release -p sce-app -p sce-update --bins \
  --message-format=json-render-diagnostics "$@" >"$log"
python3 - "$log" "$output" <<'PY'
import json
import shutil
import sys
from pathlib import Path

output = Path(sys.argv[2])
exe = updater = bridge = None
with open(sys.argv[1]) as log:
    for raw in log:
        item = json.loads(raw)
        if item["reason"] == "compiler-artifact" and item["target"]["name"] == "subconverter":
            exe = Path(item["executable"])
        if item["reason"] == "compiler-artifact" and item["target"]["name"] == "subconverter-update":
            updater = Path(item["executable"])
        if item["reason"] == "build-script-executed" and "sce-native" in item["package_id"]:
            bridge = Path(item["out_dir"])
if not exe or not updater or not bridge or not (bridge / "libmihomo.h").is_file():
    raise SystemExit("missing program or matching Mihomo bridge")
library = bridge / "libmihomo.so"
if library.is_file():
    shutil.copy2(library, output / library.name)
elif not (bridge / "libmihomo.a").is_file():
    raise SystemExit("missing Mihomo object")
shutil.copy2(exe, output / "subconverter")
shutil.copy2(updater, output / "subconverter-update")
PY
