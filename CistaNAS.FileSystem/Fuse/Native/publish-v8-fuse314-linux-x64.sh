#!/bin/sh
# Explicit packaging step, not automatically enabled by the desktop or CLI.
set -eu
test "$(uname -s)" = Linux
test "$(uname -m)" = x86_64
test "$(pkg-config --modversion fuse3)" = 3.14.0
test "${1#/}" != "$1"
source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
out="$1/runtimes/linux-x64/native"
mkdir -p "$out"
staging=$(mktemp -d "$out/.v8-fuse-build.XXXXXX")
trap 'rm -f "$staging/v8-fuse314-linux-x64.so"; rmdir "$staging"' EXIT INT TERM
cc -std=c11 -Wall -Wextra -Werror -fPIC -shared "$source_dir/v8_fuse314_linux_x64.c" \
    $(pkg-config --cflags --libs fuse3) -o "$staging/v8-fuse314-linux-x64.so"
chmod 0644 "$staging/v8-fuse314-linux-x64.so"
mv -f -- "$staging/v8-fuse314-linux-x64.so" "$out/v8-fuse314-linux-x64.so"
