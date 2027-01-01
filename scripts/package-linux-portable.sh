#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:?version is required}"
ARCH="${2:?arch is required}"
REVISION="${SHA:?full source revision is required}"
RELEASE_BUILD_DATE="${BUILD_DATE:?build date is required}"
PACKAGE_DIR="SubConverter-Extended"
RUNTIME_DIR="${PACKAGE_DIR}"
if [ "${PACKAGE_PORTABLE:-true}" = "true" ]; then
  RUNTIME_DIR="${PACKAGE_DIR}/SCE-RUNTIME"
fi
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RENDER_LAUNCHER="${SCRIPT_DIR}/ci/render-linux-launcher.sh"
UPDATE_LAUNCHER="${SCRIPT_DIR}/templates/linux-update.sh"
UPDATE_README="${SCRIPT_DIR}/templates/portable-update-readme.txt"

copy_dir_contents() {
  local source_dir="$1"
  if [ ! -d "$source_dir" ]; then
    return 0
  fi

  shopt -s dotglob nullglob
  local entries=("${source_dir}"/*)
  if [ "${#entries[@]}" -gt 0 ]; then
    cp -a "${entries[@]}" "${RUNTIME_DIR}/"
  fi
  shopt -u dotglob nullglob
}

rm -rf "${PACKAGE_DIR}"
mkdir -p "${RUNTIME_DIR}"

install -m755 sce "${RUNTIME_DIR}/sce"
install -m755 sce-update "${PACKAGE_DIR}/sce-update"
python3 "${SCRIPT_DIR}/ci/stage_base.py" "${PACKAGE_DIR}/base" --portable
if [ -f libmihomo.so ]; then
  install -m755 libmihomo.so "${RUNTIME_DIR}/libmihomo.so"
fi

copy_dir_contents runtime-libs
copy_dir_contents runtime-root

identity_args=()
if [ "${VERSION}" = "dev" ]; then
  identity_args+=(--allow-dev)
fi
python3 scripts/ci/write_build_info.py write \
  --path "${PACKAGE_DIR}/BUILD-INFO.json" \
  --version "${VERSION}" \
  --revision "${REVISION}" \
  --build-date "${RELEASE_BUILD_DATE}" \
  "${identity_args[@]}"

bash "${RENDER_LAUNCHER}" "${PACKAGE_DIR}/start.sh" portable "__PORTABLE_ROOT__" "__ROOT_BASE__"
install -m755 "${UPDATE_LAUNCHER}" "${PACKAGE_DIR}/update.sh"
install -m644 "${UPDATE_README}" "${PACKAGE_DIR}/UPDATE-README.txt"
if [ "${RUNTIME_DIR}" != "${PACKAGE_DIR}" ]; then
  install -m755 "${SCRIPT_DIR}/templates/linux-portable-entry.sh" "${PACKAGE_DIR}/sce"
  install -m755 sce-launch "${RUNTIME_DIR}/subconverter"
  python3 "${SCRIPT_DIR}/ci/stage_base.py" "${PACKAGE_DIR}" --compat-1.16.2
  # The released updaters only accept directories and regular files.
  tar --hard-dereference -czf "SubConverter-Extended-${VERSION}-linux-${ARCH}.tar.gz" "${PACKAGE_DIR}"
fi
