#!/bin/sh
# 3P Compressor - Linux build (also macOS). No CMake needed.
#   ./build.sh          -> dist/p3cli, dist/libp3.a, dist/libp3.so.1, dist/p3.h
# Needs g++ 9+ or clang++ 10+. Override the compiler with CXX=clang++ ./build.sh
set -e
cd "$(dirname "$0")"
ROOT=..
mkdir -p dist obj
CXX=${CXX:-c++}
FLAGS="-std=c++17 -O2 -pthread -Wall -Wextra -I$ROOT/engine -I$ROOT/include"

echo "[p3cli] command line tool"
$CXX $FLAGS $ROOT/cli/p3cli.cpp -o dist/p3cli

echo "[libp3] C library (static and shared)"
$CXX $FLAGS -fPIC -fvisibility=hidden -c $ROOT/lib/p3capi.cpp -o obj/p3capi.o
ar rcs dist/libp3.a obj/p3capi.o
if [ "$(uname -s)" = "Linux" ]; then
  $CXX $FLAGS -fPIC -fvisibility=hidden -shared -DP3_BUILD_DLL -Wl,-soname,libp3.so.1 \
       -Wl,--version-script=$ROOT/lib/libp3.map $ROOT/lib/p3capi.cpp -o dist/libp3.so.1
fi
cp $ROOT/include/p3.h dist/p3.h

echo "Built: linux/dist/p3cli, libp3.a, libp3.so.1 (Linux), p3.h"
