#!/bin/sh
# Install the 3P command line tool and library.
#   ./install.sh                 -> ~/.local (no root needed)
#   sudo PREFIX=/usr/local ./install.sh
# Run ./build.sh first (or use the files of a release archive, which has the same layout).
set -e
cd "$(dirname "$0")"
PREFIX=${PREFIX:-$HOME/.local}
[ -x dist/p3cli ] || { echo "dist/p3cli not found: run ./build.sh first"; exit 1; }
mkdir -p "$PREFIX/bin" "$PREFIX/lib" "$PREFIX/include"
install -m 755 dist/p3cli "$PREFIX/bin/p3cli"
install -m 644 dist/libp3.a "$PREFIX/lib/libp3.a"
if [ -f dist/libp3.so.1 ]; then install -m 755 dist/libp3.so.1 "$PREFIX/lib/libp3.so.1"; ln -sf libp3.so.1 "$PREFIX/lib/libp3.so"; fi
install -m 644 dist/p3.h "$PREFIX/include/p3.h"
echo "Installed to $PREFIX (p3cli in $PREFIX/bin - make sure it is on your PATH)"
