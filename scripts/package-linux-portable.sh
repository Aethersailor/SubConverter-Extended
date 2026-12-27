#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:?version is required}"
ARCH="${2:?arch is required}"
REVISION="${SHA:?full source revision is required}"
RELEASE_BUILD_DATE="${BUILD_DATE:?build date is required}"
PACKAGE_DIR="SubConverter-Extended"
PROGRAM_DIR="${PACKAGE_DIR}/SCE-RUNTIME"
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
    cp -a "${entries[@]}" "${PROGRAM_DIR}/"
  fi
  shopt -u dotglob nullglob
}

rm -rf "${PACKAGE_DIR}"
mkdir -p "${PROGRAM_DIR}"
printf '1\n' > "${PROGRAM_DIR}/PORTABLE-LAYOUT"

# Stable entry points dispatch by filename. Keep the executable, dependencies
# and pristine resources together so an update only needs SCE-RUNTIME/.
install -m755 subconverter-update "${PACKAGE_DIR}/subconverter"
install -m755 subconverter-update "${PACKAGE_DIR}/subconverter-update"
install -m755 subconverter "${PROGRAM_DIR}/subconverter"
install -m755 subconverter-update "${PROGRAM_DIR}/subconverter-update"
python3 "${SCRIPT_DIR}/ci/stage_base.py" "${PACKAGE_DIR}/base" --portable
cp -a "${PACKAGE_DIR}/base" "${PACKAGE_DIR}/BASE-RESOURCES.json" "${PROGRAM_DIR}/"
install -m644 "${SCRIPT_DIR}/../bridge/cmd/portable-updater/base-v1.16.1.json" "${PROGRAM_DIR}/BASE-V1.16.1.json"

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
install -m644 "${PACKAGE_DIR}/BUILD-INFO.json" "${PROGRAM_DIR}/BUILD-INFO.json"

bash "${RENDER_LAUNCHER}" "${PACKAGE_DIR}/start.sh" portable "__PORTABLE_ROOT__" "__ROOT_BASE__"
install -m755 "${UPDATE_LAUNCHER}" "${PACKAGE_DIR}/update.sh"
install -m644 "${UPDATE_README}" "${PACKAGE_DIR}/UPDATE-README.txt"
if [ "${PACKAGE_PORTABLE:-true}" = "true" ]; then
  # The installed v1 updater accepts only directories and regular files.
  # Store each timezone alias as a file even when tzdata shares inodes.
  tar --hard-dereference -czf "SubConverter-Extended-${VERSION}-linux-${ARCH}.tar.gz" "${PACKAGE_DIR}"
fi
