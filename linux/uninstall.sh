#!/bin/sh
# Remove what install.sh installed (same PREFIX).
PREFIX=${PREFIX:-$HOME/.local}
rm -f "$PREFIX/bin/p3cli" "$PREFIX/lib/libp3.a" "$PREFIX/lib/libp3.so.1" "$PREFIX/lib/libp3.so" "$PREFIX/include/p3.h"
echo "Removed 3P from $PREFIX"
