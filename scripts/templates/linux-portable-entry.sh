#!/bin/sh
set -eu

entry=$(readlink -f -- "$0")
exec "${entry%/*}/subconverter-update" launch "$@"
