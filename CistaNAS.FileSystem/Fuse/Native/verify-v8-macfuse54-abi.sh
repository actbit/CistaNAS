#!/bin/sh
# Header and link qualification on a disposable Mac build runner. Never install the
# package, load a driver, register FSKit, modify trust or mount a user volume.
set -eu
test "$(uname -s)" = Darwin
case "${1:-}" in ""|--managed-smoke) ;; *) exit 2 ;; esac
work="$(mktemp -d)"
mounted=0
cleanup() {
    if [ "$mounted" = 1 ]; then hdiutil detach "$work/image" >/dev/null || return; fi
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/image"
curl --fail --location --silent --show-error --proto '=https' --output "$work/macfuse.dmg" \
    https://github.com/macfuse/macfuse/releases/download/macfuse-5.4.0/macfuse-5.4.0.dmg
# Official published digest, macfuse.github.io/2026/09/07/macfuse-5.4.0.html
printf '%s  %s\n' 861814f0ac7fa8f6547ea40cdd49a36ac84bcc7d34f38a1fa74e8cf68b0401c5 "$work/macfuse.dmg" | shasum -a 256 -c -
hdiutil attach -readonly -nobrowse -mountpoint "$work/image" "$work/macfuse.dmg"
mounted=1
# The signed image can contain both an installer and auxiliary packages.
# Prefer the documented root installer, otherwise require one unambiguous
# package. Do not recurse into package bundles or follow symlinks.
find "$work/image" -name '*.pkg' -prune -print > "$work/packages"
if [ -e "$work/image/Install macFUSE.pkg" ] && [ ! -L "$work/image/Install macFUSE.pkg" ]; then
    pkg="$work/image/Install macFUSE.pkg"
elif [ "$(wc -l < "$work/packages" | tr -d ' ')" = 1 ]; then
    pkg="$(cat "$work/packages")"
    test ! -L "$pkg"
else
    echo "Ambiguous or missing vendor package; public image entries:"
    ls -la "$work/image"
    cat "$work/packages"
    exit 1
fi
printf 'V8_MACFUSE54_PACKAGE %s\n' "$(basename "$pkg")"
pkgutil --check-signature "$pkg"
pkgutil --expand-full "$pkg" "$work/expanded"
hdiutil detach "$work/image"
mounted=0
find "$work/expanded" -type f -path '*/fuse3/fuse.h' > "$work/headers"
if [ "$(wc -l < "$work/headers" | tr -d ' ')" != 1 ]; then
    echo "Unexpected vendor header location:"
    find "$work/expanded" -name fuse.h -print
    cat "$work/headers"
    exit 1
fi
headers="$(dirname "$(cat "$work/headers")")"
src="$(cd "$(dirname "$0")" && pwd)"
xcrun clang -std=c11 -D_DARWIN_C_SOURCE -Wall -Wextra -Werror \
    -isystem "$headers" "$src/v8_macfuse54_abi_test.c" -o "$work/abi-test"
"$work/abi-test" > "$work/abi-result"
cat "$work/abi-result"
grep -Fx 'V8_MACFUSE54_HEADER_ABI_PASS OPEN STAT DIRECT_IO WRITE_1_14 NO_NATIVE_MOUNT' "$work/abi-result"
# Compile the real callback table and session boundary against the same verified
# header, then link against the exact extracted vendor library. In the explicit
# managed-smoke mode only, load that userspace library without attaching a driver.
xcrun clang -std=c11 -D_DARWIN_C_SOURCE -Wall -Wextra -Werror \
    -isystem "$headers" -c "$src/v8_macfuse54_bridge.c" -o "$work/native-bridge.o"
test -s "$work/native-bridge.o"
printf '%s\n' 'V8_MACFUSE54_NATIVE_CALLBACK_TABLE_COMPILED NO_NATIVE_MOUNT'

# Only the actual library file from the verified package, not a host library
# selected by the search path or a symlink to an unknown runtime.
find "$work/expanded" -type f -name 'libfuse3*.dylib' > "$work/libraries"
if [ "$(wc -l < "$work/libraries" | tr -d ' ')" != 1 ]; then
    echo "Unexpected vendor libfuse3 location:"
    cat "$work/libraries"
    exit 1
fi
library="$(cat "$work/libraries")"
xcrun clang -dynamiclib -Wl,-undefined,error "$work/native-bridge.o" "$library" -o "$work/libcistanas-mac54.dylib"
test -s "$work/libcistanas-mac54.dylib"
xcrun otool -L "$work/libcistanas-mac54.dylib"
xcrun nm -gU "$work/libcistanas-mac54.dylib" > "$work/exports"
for symbol in create qualify run stop free; do
    grep -E " _cistanas_mac54_${symbol}\$" "$work/exports"
done
printf '%s\n' 'V8_MACFUSE54_NATIVE_CALLBACK_TABLE_LINKED NO_NATIVE_MOUNT'

if [ "${1:-}" = --managed-smoke ]; then
    # The signed libfuse3 depends on MFMount.framework at an installed path.
    # Use only the uniquely extracted companion framework for this process.
    find "$work/expanded" -type d -name MFMount.framework -print > "$work/frameworks"
    if [ "$(wc -l < "$work/frameworks" | tr -d ' ')" != 1 ]; then
        echo "Unexpected vendor MFMount.framework location:"
        cat "$work/frameworks"
        exit 1
    fi
    framework="$(cat "$work/frameworks")"
    framework_binary="$framework/Versions/A/MFMount"
    test -f "$framework_binary"
    test ! -L "$framework_binary"
    xcrun otool -L "$framework_binary"
    # The real bridge checks both resolved vendor images by canonical path.
    # No installation, startup service, security setting or driver activation.
    CISTANAS_QA_MAC54_BRIDGE="$work/libcistanas-mac54.dylib" \
    CISTANAS_QA_MAC54_VENDOR="$library" \
    CISTANAS_QA_MAC54_FRAMEWORK="$framework_binary" \
    DYLD_FRAMEWORK_PATH="$(dirname "$framework")" \
    DYLD_LIBRARY_PATH="$(dirname "$library")" \
        dotnet run --project CistaNAS.V8Desktop.SmokeTests -c Release --no-build
fi
