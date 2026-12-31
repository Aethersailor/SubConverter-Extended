#!/bin/sh
set -eu

conf=${PREF_PATH:-/base/pref.toml}
case "$conf" in
  /*) ;;
  *) conf="$PWD/$conf" ;;
esac
if [ ! -e "$conf" ]; then
  mkdir -p "$(dirname "$conf")"
  cp /base/pref.example.toml "$conf"
fi
exec /usr/bin/subconverter -f "$conf"
