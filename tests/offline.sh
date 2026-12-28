#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
for s in 512 4096; do
    "$1" "$2" "$work/$s.img" "$s"
    if command -v apfsck >/dev/null; then
        apfsck "$work/$s.img"
        apfsck "$work/$s.img.wide"
    fi
done
