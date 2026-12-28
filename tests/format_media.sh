#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
for sector in 512 4096; do
    for size in 128 512 1024 2048; do
        image="$work/$sector-$size.img"
        "$1" "$2" "$image" 1 "$sector" "$size"
        if [ "$#" -gt 2 ]; then
            "$3" "$image"
        fi
    done
done
