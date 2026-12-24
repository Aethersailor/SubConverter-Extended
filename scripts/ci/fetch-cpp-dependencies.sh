#!/usr/bin/env bash
set -euo pipefail

cd "${1:?dependency directory is required}"
: "${QUICKJSPP_REF:?}" "${LIBCRON_REF:?}" "${TOML11_REF:?}"

checkout() {
  local dir="$1" repo="$2" revision="$3"
  git init "$dir"
  git -C "$dir" remote add origin "https://github.com/$repo.git"
  git -C "$dir" fetch --depth=1 origin "$revision"
  git -C "$dir" checkout --detach FETCH_HEAD
}

# The libcron library only needs the date submodule.
(
  checkout libcron PerMalmberg/libcron "$LIBCRON_REF"
  git -C libcron submodule update --init --depth=1 libcron/externals/date
) &
cron_pid=$!
checkout quickjspp ftk/quickjspp "$QUICKJSPP_REF" &
quick_pid=$!
checkout toml11 ToruNiina/toml11 "$TOML11_REF" &
toml_pid=$!

status=0
for pid in "$cron_pid" "$quick_pid" "$toml_pid"; do
  wait "$pid" || status=$?
done
exit "$status"
