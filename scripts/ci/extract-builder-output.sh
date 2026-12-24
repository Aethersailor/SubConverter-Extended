#!/usr/bin/env bash
set -euo pipefail

OUTPUT="${1:?builder output directory is required}"
MODE="${2:?extract mode is required: shared or root}"
EXTRACT_GENERATED="${EXTRACT_GENERATED:-false}"

case "${MODE}" in
  shared|root) ;;
  *)
    echo "Unsupported extract mode: ${MODE}" >&2
    exit 1
    ;;
esac

cp -a "${OUTPUT}/src/subconverter" ./subconverter
chmod +x ./subconverter
cp -a "${OUTPUT}/src/subconverter-update" ./subconverter-update
chmod +x ./subconverter-update

rm -rf build/bridge-output
mkdir -p build/bridge-output

case "${MODE}" in
  shared)
    cp -a "${OUTPUT}/runtime-libs" ./runtime-libs
    cp -a "${OUTPUT}/src/bridge/libmihomo.so" build/bridge-output/libmihomo.so
    ;;
  root)
    cp -a "${OUTPUT}/runtime-root" ./runtime-root
    cp -a "${OUTPUT}/src/bridge/libmihomo.a" build/bridge-output/libmihomo.a
    ;;
esac

if [ "${EXTRACT_GENERATED}" = "true" ]; then
  cp -a "${OUTPUT}/src/bridge/go.mod" bridge/go.mod
  cp -a "${OUTPUT}/src/bridge/go.sum" bridge/go.sum
  cp -a "${OUTPUT}/src/bridge/libmihomo.h" bridge/libmihomo.h
  bridge_outputs="$(bash scripts/ci/generate-bridge.sh --outputs)"
  while IFS= read -r path; do
    cp -a "${OUTPUT}/src/$path" "$path"
  done <<< "$bridge_outputs"

  cp -a "${OUTPUT}/src/include/nlohmann/json.hpp" include/nlohmann/json.hpp
  cp -a "${OUTPUT}/src/include/inja.hpp" include/inja.hpp
  cp -a "${OUTPUT}/src/include/jpcre2.hpp" include/jpcre2.hpp
  cp -a "${OUTPUT}/src/include/quickjspp.hpp" include/quickjspp.hpp

  rm -rf include/libcron include/date include/toml11 include/toml.hpp
  cp -a "${OUTPUT}/src/include/libcron" include/
  cp -a "${OUTPUT}/src/include/date" include/
  cp -a "${OUTPUT}/src/include/toml.hpp" include/toml.hpp
  cp -a "${OUTPUT}/src/include/toml11" include/

  find include/libcron include/date include/toml11 -type f -print0 | xargs -0 sed -i 's/[[:blank:]]\+$//'
  sed -i 's/[[:blank:]]\+$//' include/toml.hpp
fi
