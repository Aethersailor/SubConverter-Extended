#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:?version is required}"
LINUX_ARCH="${2:?linux arch is required}"
OPENWRT_ARCHES="${3:?OpenWrt apk arch list is required}"
SOURCE_DIR="${SOURCE_DIR:-build/bridge-output/openwrt-runtime}"

PACKAGE_NAME="subconverter-extended"
DISPLAY_NAME="SubConverter-Extended"
ROOT_DIR="/opt/${PACKAGE_NAME}"
WORK_DIR="build/openwrt-apk/${LINUX_ARCH}"
APK_RELEASE="${APK_RELEASE:-0}"
if [ "${VERSION}" = "dev" ]; then
  # apk-tools requires an ordered numeric package version. Keep the artifact,
  # embedded build identity and runtime version as dev, while using the
  # conventional non-release package-manager sentinel for dependency solving.
  APK_VERSION="0.0.0-r${APK_RELEASE}"
else
  APK_VERSION="${VERSION#v}-r${APK_RELEASE}"
fi
BUILD_TIME="${BUILD_TIME:-$(date +%s)}"
REPO_COMMIT="${GITHUB_SHA:-${SHA:-unknown}}"
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RENDER_LAUNCHER="${SCRIPT_DIR}/ci/render-linux-launcher.sh"
OPENWRT_DIR="${SCRIPT_DIR}/../openwrt"
OVERLAY_DIR="${OPENWRT_DIR}/root"
APK_SCRIPTS_DIR="${OPENWRT_DIR}/apk-scripts"
PACKAGE_DEPENDS="libc libgcc1 uci ubus ucode ucode-mod-uci ucode-mod-fs jsonfilter ca-bundle"

if [ ! -d "${SOURCE_DIR}" ]; then
  echo "Package source directory not found: ${SOURCE_DIR}" >&2
  exit 1
fi

if [ ! -d "${OVERLAY_DIR}" ] || [ ! -d "${APK_SCRIPTS_DIR}" ]; then
  echo "OpenWrt package overlay or lifecycle scripts are missing." >&2
  exit 1
fi

case "${APK_RELEASE}" in
  ''|*[!0-9]*)
    echo "APK_RELEASE must be a non-negative integer." >&2
    exit 1
    ;;
esac

if [[ ! "${VERSION}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] && \
   [ "${VERSION}" != "dev" ]; then
  echo "Invalid version '${VERSION}'; expected dev or vMAJOR.MINOR.PATCH." >&2
  exit 1
fi

case "${BUILD_TIME}" in
  ''|*[!0-9]*)
    echo "BUILD_TIME must be a non-negative integer." >&2
    exit 1
    ;;
esac

run_mkpkg() {
  local script="$1"
  # apk-tools 3 can return 1 for --help even when mkpkg is available.
  if [ "$EUID" -eq 0 ] && command -v apk >/dev/null 2>&1 && apk --version | grep -q '^apk-tools 3\.'; then
    sh "$script"
    return
  fi

  if command -v docker >/dev/null 2>&1; then
    local image="${APK_MKPKG_IMAGE:-mirror.gcr.io/library/alpine@sha256:28bd5fe8b56d1bd048e5babf5b10710ebe0bae67db86916198a6eec434943f8b}"
    docker run --rm \
      -v "${PWD}:/work" \
      -w /work \
      "${image}" \
      sh "$script"
    return
  fi

  echo "Use apk-tools v3 as root or run in an environment with Docker." >&2
  exit 1
}

create_launcher() {
  local path="$1"
  bash "${RENDER_LAUNCHER}" "${path}" openwrt "/opt/subconverter-extended" "/etc/subconverter-extended"
}

create_readme() {
  local path="$1"
  cat > "${path}" <<'EOF'
SubConverter-Extended OpenWrt package

The APK updater accepts an in-progress verified upgrade from v1.
The installed service uses its private download helper. A rollback to v1
still needs the packages required by that older release.

Install or upgrade on opkg-based OpenWrt:
  opkg install ./<package>.ipk

IPK updates are installed manually. The automatic updater is APK-only.
When upgrading from v1.16.1 or earlier, opkg stops the old service before
the new package can check whether it was running. Services enabled at boot
start again. If you had manually started a disabled service, start it again
after upgrading. From v1.16.2 onward, IPK upgrades preserve the running
state independently of boot enablement.

Install on apk-based OpenWrt:
  if [ ! -e /etc/apk/cache ] && [ ! -L /etc/apk/cache ]; then
    APK_CACHE=/opt/subconverter-extended-update/apk-cache
    mkdir -p "$APK_CACHE"
    ln -s "$APK_CACHE" /etc/apk/cache
  elif [ ! -d /etc/apk/cache ]; then
    echo "Unsupported /etc/apk/cache configuration" >&2
    exit 1
  fi
  apk add --allow-untrusted --force-non-repository --cache-packages \
    "/tmp/<package>.apk"

The persistent APK cache is required on OpenWrt apk-based systems so a locally
installed Release package remains available across reboot. Reuse an existing
/etc/apk/cache configuration instead of replacing it. Download the APK to /tmp.
The --cache-packages option saves a copy in the cache during installation.

The OpenWrt converter uses its own libcurl with mbedTLS. It supports HTTP,
HTTPS, HTTP/2, IDN, HTTP(S) proxies and SOCKS proxies. Custom scripts that
fetch URLs through the converter cannot use FTP, LDAP, SSH, Kerberos
authentication, or Brotli and Zstandard decoding. The APK updater uses the same private library.
No system curl executable, loop device, filesystem module or LuCI
installation is required. LuCI pages are included for systems with LuCI.

Start manually:
  subconverter-extended

Run as an OpenWrt service:
  /etc/init.d/subconverter-extended enable
  /etc/init.d/subconverter-extended start

LuCI reads and edits the selected preference file directly. Save writes the
file. Save & Apply also restarts a running service. External edits appear on
the settings page without a restart. Apply them there or run:
  /etc/init.d/subconverter-extended reload

The first upgrade from UCI overrides keeps a private backup before migrating
the service settings. The update schedule stays in UCI.

New installations use /etc/subconverter-extended. Upgrades from v1 keep
/etc/subconverter, even if both directories contain preferences. The service
records the absolute preference path in UCI and keeps the update journal in
its original directory. A symlinked configuration directory remains usable by
the service. LuCI editing and automatic updates require real directories.
The manual launcher checks these locations in order.
  1. PREF_PATH environment variable
  2. pref.toml in the configuration directory
  3. pref.yml in the configuration directory
  4. pref.ini in the configuration directory
  5. /opt/subconverter-extended/base/pref.toml (legacy fallback)
  6. /opt/subconverter-extended/base/pref.yml (legacy fallback)
  7. /opt/subconverter-extended/base/pref.ini (legacy fallback)

On first start, the launcher copies pref.example.toml to pref.toml in the
configuration directory if no user configuration exists. Existing files
are never overwritten. Compatibility links resolve relative resource paths
and keep older configurations working after an in-place package upgrade.

When upgrading from v1.8 through v1.16.5 or a package with a resource
manifest, the installer preserves edits made through the default base or
snippets link. It saves a private copy in the configuration directory and
points the link to that copy across upgrades and rollbacks. Unmodified
directories keep tracking the packaged defaults.
This covers regular files in the two linked directories. Custom directories
and custom top-level links are left alone. Nested symlinks are copied as
links without reading their targets. Check relative links outside the copied
tree after upgrading. Special files stay at their original location.
For a manual APK downgrade to a package that predates this protection,
run /usr/libexec/subconverter-extended-update preserve-resources first.
Stop if it reports an error. The built-in rollback handles this automatically.
Back up edits made directly under /opt before upgrading. Ensure /etc has
space for the whole edited directory. APK can replace files even if a hook
fails. On failure, check /opt/subconverter-extended/.recovery-* for saved
edits. Copy any /tmp/subconverter-extended-recovery-* directories off the
device before rebooting. After freeing space, compare the recovered files
with the installed defaults and merge your edits into your own base or
snippets directory. Keep backups until you verify the result.

The package includes LuCI under Services -> SubConverter-Extended and an
external updater. LuCI pages provide English and Simplified Chinese and follow
the LuCI language setting automatically. Stable GitHub Releases are the only
update source; public GitHub proxy endpoints may be used for both metadata and
assets.
EOF
}

install_overlay() {
  local root="$1"

  cp -a "${OVERLAY_DIR}/." "${root}/"
  find "${root}/etc/init.d" "${root}/etc/uci-defaults" \
       -type f -exec chmod 0755 {} +
  if [ -d "${root}/usr/libexec" ]; then
    find "${root}/usr/libexec" -type f -exec chmod 0755 {} +
  fi
}

embed_resource_migration() {
  python3 - "$1" "$OPENWRT_DIR/preserve-resources.sh" <<'PY'
import hashlib
from pathlib import Path
import sys

root = Path(sys.argv[1])
base = root / "opt/subconverter-extended/base"
updater = root / "usr/libexec/subconverter-extended-update"
template = Path(sys.argv[2]).read_text()
lines = []
for section in ("base", "snippets"):
    for path in sorted((base / section).iterdir()):
        if path.is_file() and not path.is_symlink():
            lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()} {path.relative_to(base)}")
marker = "exit 1 # @INSTALLED_RESOURCES@"
script = updater.read_text()
if not lines or script.count(marker) != 1 or template.count("@FACTORY_HASHES@") != 1:
    raise SystemExit("Cannot embed the OpenWrt resource inventory")
inventory = "\n".join(lines)
(base.parent / "BASE-RESOURCES.sha256").write_text(inventory + "\n")
updater.write_text(script.replace(marker, template.replace("@FACTORY_HASHES@", inventory)))
PY
}

normalize_package_modes() {
  local root="$1"

  # Windows and DrvFS worktrees commonly expose every file as executable.
  # Normalize staged executable text and mode bits before apk records metadata.
  find "${root}/etc/config" "${root}/etc/init.d" \
       "${root}/etc/uci-defaults" "${root}/lib/upgrade/keep.d" \
       "${root}/usr/libexec" "${root}/usr/share/luci/menu.d" \
       "${root}/usr/share/rpcd/acl.d" "${root}/usr/share/rpcd/ucode" \
       "${root}/www/luci-static/resources/subconverter_extended" \
       "${root}/www/luci-static/resources/view/subconverter_extended" \
       -type f -exec sed -i 's/\r$//' {} +
  find "${root}" -type d -exec chmod 0755 {} +
  find "${root}" -type f -exec chmod 0644 {} +

  chmod 0755 \
    "${root}${ROOT_DIR}/sce" "${root}${ROOT_DIR}/sce-preferences" \
    "${root}/usr/bin/subconverter-extended"
  find "${root}/etc/init.d" "${root}/etc/uci-defaults" \
       "${root}/usr/libexec" "${root}/usr/share/rpcd/ucode" \
       -type f -exec chmod 0755 {} +
  find "${root}${ROOT_DIR}" -type f \
       \( -name 'ld-*.so*' -o -name 'ld-linux*.so*' -o -name '*.so' \) \
       -exec chmod 0755 {} +
}

write_conffile_metadata() {
  local root="$1"
  local metadata_dir="${root}/lib/apk/packages"
  local conffile="/etc/config/${PACKAGE_NAME}"
  local checksum

  mkdir -p "${metadata_dir}"
  printf '%s\n' "${conffile}" > \
    "${metadata_dir}/${PACKAGE_NAME}.conffiles"
  checksum="$(sha256sum "${root}${conffile}" | awk '{print $1}')"
  printf '%s %s\n' "${conffile}" "${checksum}" > \
    "${metadata_dir}/${PACKAGE_NAME}.conffiles_static"
}

write_package_file_list() {
  local root="$1"
  local metadata_dir="${root}/lib/apk/packages"
  local temporary_list="${root}.package-list.$$"

  mkdir -p "${metadata_dir}"
  (
    cd "${root}"
    find . \( -type f -o -type l \) -printf '/%P\n' | LC_ALL=C sort
  ) > "${temporary_list}"
  mv -f "${temporary_list}" "${metadata_dir}/${PACKAGE_NAME}.list"
}

IFS=',' read -r -a ARCH_ARRAY <<< "${OPENWRT_ARCHES}"
arches=()
declare -A selected=()
for OPENWRT_ARCH in "${ARCH_ARRAY[@]}"; do
  OPENWRT_ARCH="$(printf '%s' "${OPENWRT_ARCH}" | xargs)"
  if [ -z "${OPENWRT_ARCH}" ]; then
    continue
  fi
  case "${OPENWRT_ARCH}" in
    x86_64|aarch64_generic|aarch64_cortex-a53|aarch64_cortex-a72|aarch64_cortex-a76|\
    arm_arm1176jzf-s_vfp|arm_arm926ej-s|arm_xscale|\
    arm_cortex-a5_vfpv4|arm_cortex-a7|arm_cortex-a7_vfpv4|\
    arm_cortex-a7_neon-vfpv4|arm_cortex-a8_vfpv3|arm_cortex-a9|\
    arm_cortex-a9_neon|arm_cortex-a9_vfpv3-d16|arm_cortex-a15_neon-vfpv4) ;;
    *)
      echo "Unsupported OpenWrt APK architecture: ${OPENWRT_ARCH}" >&2
      exit 1
      ;;
  esac

  if [[ ! ${selected[$OPENWRT_ARCH]+set} ]]; then
    selected[$OPENWRT_ARCH]=1
    arches+=("$OPENWRT_ARCH")
  fi
done

if [ "${#arches[@]}" -eq 0 ]; then
  echo "No OpenWrt APK architecture was selected." >&2
  exit 1
fi

# An architecture owns its staging tree. IPK must finish copying that tree
# before APK adds its loader symlink, metadata and ownership changes.
package_arch() (
  OPENWRT_ARCH="$1"
  PKG_DIR="${WORK_DIR}/${OPENWRT_ARCH}"
  PKG_ROOT="${PKG_DIR}/root"
  PKG_SCRIPT_DIR="${PKG_DIR}/apk-scripts"
  OUT_FILE="${DISPLAY_NAME}-${VERSION}-openwrt-${OPENWRT_ARCH}.apk"
  MKPKG_SCRIPT="${PKG_DIR}/mkpkg.sh"

  mkdir -p \
    "${PKG_ROOT}${ROOT_DIR}" \
    "${PKG_ROOT}/usr/bin" \
    "${PKG_ROOT}/usr/share/doc/${PACKAGE_NAME}"

  cp -a "${SOURCE_DIR}"/{sce,sce-preferences,lib,licenses,base,BUILD-INFO.json} "${PKG_ROOT}${ROOT_DIR}/"
  install_overlay "${PKG_ROOT}"
  embed_resource_migration "${PKG_ROOT}"
  sed -i "s/@SCE_APK_VERSION@/${APK_VERSION}/" "${PKG_ROOT}/usr/libexec/subconverter-extended-update"
  create_launcher "${PKG_ROOT}/usr/bin/subconverter-extended"
  create_readme "${PKG_ROOT}/usr/share/doc/${PACKAGE_NAME}/README.OpenWrt"
  mkdir -p "${PKG_ROOT}/usr/share/${PACKAGE_NAME}"
  printf 'apk\n' > "${PKG_ROOT}/usr/share/${PACKAGE_NAME}/package-manager"
  normalize_package_modes "${PKG_ROOT}"
  PACKAGE_VERSION="${APK_VERSION}" PACKAGE_DEPENDS="${PACKAGE_DEPENDS}" \
    bash "${SCRIPT_DIR}/package-openwrt-ipk.sh" \
      "${VERSION}" "${OPENWRT_ARCH}" "${PKG_ROOT}" "${PKG_DIR}/ipk"
  # The running pre-upgrade worker searches for ld-linux*.so* to probe
  # the newly installed APK and passes the old executable name to it.
  # musl's libc is also its dynamic loader.
  install -m755 "${SOURCE_DIR}/sce-fetch" "${PKG_ROOT}${ROOT_DIR}/sce-fetch"
  ln -s sce "${PKG_ROOT}${ROOT_DIR}/subconverter"
  ln -s /lib/libc.so "${PKG_ROOT}${ROOT_DIR}/lib/ld-linux-musl.so.1"
  write_conffile_metadata "${PKG_ROOT}"
  write_package_file_list "${PKG_ROOT}"
  mkdir -p "${PKG_SCRIPT_DIR}"
  cp -a "${APK_SCRIPTS_DIR}/." "${PKG_SCRIPT_DIR}/"
  # apk can replace files after a failed pre-upgrade. Always save the
  # service state for post-upgrade. Each hook retains its own set -e and
  # early exits; invoking either as an if/|| condition would disable that.
  {
    printf '%s\n' '#!/bin/sh' 'set +e' '(' 'set -- --apk'
    cat "${PKG_DIR}/ipk/preserve-resources.sh"
    printf '\n%s\n' ')' 'migration_result=$?' '('
    cat "${APK_SCRIPTS_DIR}/pre-upgrade"
    printf '\n%s\n' ')' 'upgrade_result=$?' \
      '[ "$upgrade_result" -eq 0 ] || exit "$upgrade_result"' \
      'exit "$migration_result"'
  } > "${PKG_SCRIPT_DIR}/pre-upgrade"
  sed -i 's/\r$//' "${PKG_SCRIPT_DIR}"/*
  chmod 0755 "${PKG_SCRIPT_DIR}"/*
  PKG_OWNER="$(stat -c '%u:%g' "${PKG_ROOT}")"

  cat > "${MKPKG_SCRIPT}" <<EOF
#!/bin/sh
set -eu
trap 'chown -R "${PKG_OWNER}" "${PKG_ROOT}"' EXIT
chown -R 0:0 "${PKG_ROOT}"
apk mkpkg \\
  --compat 3.0.0_pre1 \\
  --files "${PKG_ROOT}" \\
  --output "${OUT_FILE}" \\
  --info name:${PACKAGE_NAME} \\
  --info version:${APK_VERSION} \\
  --info arch:${OPENWRT_ARCH} \\
  --info description:"SubConverter-Extended portable package for OpenWrt" \\
  --info license:GPL-3.0-only \\
  --info origin:${PACKAGE_NAME} \\
  --info maintainer:"Aethersailor" \\
  --info url:"https://github.com/Aethersailor/SubConverter-Extended" \\
  --info repo-commit:${REPO_COMMIT} \\
  --info depends:"${PACKAGE_DEPENDS}" \\
  --info build-time:${BUILD_TIME} \\
  --script "pre-upgrade:${PKG_SCRIPT_DIR}/pre-upgrade" \\
  --script "post-install:${PKG_SCRIPT_DIR}/post-install" \\
  --script "post-upgrade:${PKG_SCRIPT_DIR}/post-upgrade" \\
  --script "pre-deinstall:${PKG_SCRIPT_DIR}/pre-deinstall" \\
  --script "post-deinstall:${PKG_SCRIPT_DIR}/post-deinstall"

apk adbdump "${OUT_FILE}" > "${OUT_FILE}.metadata"
if grep -q "\$(printf '\r')" "${OUT_FILE}.metadata" || ! awk '
  function finish_entry() {
    if (entry_mode == "") return
    modes++
    if (entry_mode == "0777" && !entry_target) exit 1
    if (entry_mode != "0644" && entry_mode != "0755" && entry_mode != "0777") exit 1
    entry_mode = ""
    entry_target = 0
  }
  \$1 == "-" && \$2 == "name:" { finish_entry(); next }
  \$1 == "user:"  { users++;  if (\$2 != "root") exit 1 }
  \$1 == "group:" { groups++; if (\$2 != "root") exit 1 }
  \$1 == "mode:"  { entry_mode = \$2; next }
  \$1 == "target:" { entry_target = 1; next }
  END { finish_entry(); if (!users || !groups || !modes) exit 1 }
' "${OUT_FILE}.metadata"; then
  echo "Refusing APK with CRLF scripts or non-canonical ownership/modes: ${OUT_FILE}" >&2
  rm -f "${OUT_FILE}.metadata" "${OUT_FILE}"
  exit 1
fi
rm -f "${OUT_FILE}.metadata"
EOF
  chmod +x "${MKPKG_SCRIPT}"

  rm -f "${OUT_FILE}"
  run_mkpkg "${MKPKG_SCRIPT}"
  python3 "${OPENWRT_DIR}/tools/compress.py" apk "${OUT_FILE}"
)

rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}"

# At most four packagers per runner. Reap every worker, including failures.
for ((i = 0; i < ${#arches[@]}; i += 4)); do
  pids=()
  for arch in "${arches[@]:i:4}"; do
    package_arch "$arch" &
    pids+=("$!")
  done
  status=0
  for pid in "${pids[@]}"; do
    wait "$pid" || status=$?
  done
  if ((status != 0)); then exit "$status"; fi
done
