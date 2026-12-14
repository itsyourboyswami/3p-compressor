# 3P Compressor for Linux

← [Back to main README](../README.md)

## Install (from a release archive)
```
tar xzf 3P-Compressor-<version>-linux-x64.tar.gz
cd 3P-Compressor-<version>-linux-x64
./install.sh                         # into ~/.local (no root)
# or: sudo PREFIX=/usr/local ./install.sh
p3cli --help
```
`./uninstall.sh` (same `PREFIX`) removes it. Installed: `bin/p3cli`, `lib/libp3.a`, `lib/libp3.so.1`, `include/p3.h`.

## Build from source
```
cd linux
./build.sh                           # -> dist/p3cli, dist/libp3.a, dist/libp3.so.1, dist/p3.h
./install.sh
```
Needs g++ 9+ or clang++ 10+ (`CXX=clang++ ./build.sh`). Runs on any x86-64 CPU; AVX2 is used automatically when present.
