#!/bin/bash
set -euo pipefail

# Odin releases from dev-2026-11 on (vendor raylib 6.2 / raygui 5.0) ship no
# raygui library for Linux — the binding links `system:raygui` instead, because
# a prebuilt one depends on the glibc of the machine that built it. This builds
# the matching raygui as deps/lib/libraygui.a; the Makefile adds deps/lib to the
# linker search path on Linux.
#
# No-op off Linux, on an older toolchain that still ships libraygui.a, and when
# the library is already built.

[ "$(uname -s)" = "Linux" ] || { echo "raygui-linux: not Linux, skipping"; exit 0; }
command -v odin >/dev/null || { echo "raygui-linux: odin not on PATH, skipping"; exit 0; }

BINDING="$(odin root)/vendor/raylib/raygui.odin"
if ! grep -A2 'ODIN_OS == .Linux' "$BINDING" 2>/dev/null | grep -q 'system:raygui'; then
    echo "raygui-linux: this Odin ships its own Linux raygui, skipping"
    exit 0
fi

OUT="$(cd "$(dirname "$0")" && pwd)/lib"
if [ -f "$OUT/libraygui.a" ]; then
    echo "raygui-linux: $OUT/libraygui.a already built, skipping"
    exit 0
fi

# Versions the vendor bindings target (vendor/raylib/raylib.odin VERSION,
# raygui.odin RAYGUI_VERSION).
RAYLIB_TAG=6.2
RAYGUI_TAG=5.0

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "raygui-linux: building raygui $RAYGUI_TAG against raylib $RAYLIB_TAG headers"
git clone --quiet --depth 1 --branch "$RAYLIB_TAG" https://github.com/raysan5/raylib "$WORK/raylib"
git clone --quiet --depth 1 --branch "$RAYGUI_TAG" https://github.com/raysan5/raygui "$WORK/raygui"
printf '#define RAYGUI_IMPLEMENTATION\n#include "raygui.h"\n' > "$WORK/raygui.c"
cc -c -O2 -fPIC -I"$WORK/raylib/src" -I"$WORK/raygui/src" -o "$WORK/raygui.o" "$WORK/raygui.c"
mkdir -p "$OUT"
ar rcs "$OUT/libraygui.a" "$WORK/raygui.o"
echo "raygui-linux: built $OUT/libraygui.a"
