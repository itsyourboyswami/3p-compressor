<p align="center">
  <img src="docs/assets/banner.svg" alt="3P Compressor" width="100%">
</p>

<p align="center">
  <a href="../../actions/workflows/ci.yml"><img alt="CI" src="https://github.com/itsyourboyswami/3p-compressor/actions/workflows/ci.yml/badge.svg"></a>
  <a href="../../releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/itsyourboyswami/3p-compressor?color=22d3ee&label=release"></a>
  <img alt="Platforms" src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-0b1220">
  <img alt="C++17" src="https://img.shields.io/badge/C%2B%2B-17-a78bfa">
  <a href="LICENSE"><img alt="License: Proprietary" src="https://img.shields.io/badge/license-proprietary-ef4444"></a>
</p>

<p align="center">
  <b>Lossless file compressor</b>: five modes from very fast to maximum ratio, special models for JPEG photos and WAV audio.<br>
  Every restored file is byte-for-byte identical to the original, and every block carries its own checksum.
</p>

<p align="center">
  <a href="#-download">Download</a> ·
  <a href="#-quick-start">Quick start</a> ·
  <a href="#%EF%B8%8F-modes">Modes</a> ·
  <a href="#-c-library-libp3">C library</a> ·
  <a href="#-build-from-source">Build</a> ·
  <a href="docs/FORMAT.md">File format</a> ·
  <a href="docs/CHANGELOG.md">Changelog</a>
</p>

---

## ✨ Highlights

| | |
|---|---|
| 🔒 **Byte-exact** | Restored files are identical to the originals. A CRC-32 protects every block, and `p3cli t` tests an archive without writing anything. |
| ⚡ **Five modes** | From *Turbo fastest* (`-z1`) for streaming backups to *Max* (`-m`) for the smallest files. |
| 📷 **JPEG model** | Baseline and progressive JPEGs come out about **23–28 % smaller** and restore bit-exact. |
| 🎵 **WAV model** | 16-bit WAV uses a lossless LPC codec that is **smaller than FLAC -8** and restores at about **150 MB/s**. |
| 🔁 **Streams & pipes** | `tar cf - dir \| p3cli c - -c -z` streams with bounded memory. |
| 🧩 **Everywhere** | Command line tool, Windows desktop app, Windows right-click menu and a C library (`libp3`) with a stable ABI. |
| 📦 **No dependencies** | Header-only C++17 engine. Windows builds are single static `.exe` files with no runtime to install. |

## 📥 Download

Ready-to-run builds are on the **[Releases](../../releases)** page.

| Platform | File | What's inside |
|---|---|---|
| 🪟 Windows 7+ (x64) | `3P-Compressor-<version>-windows-x64.zip` | `KCP-Studio.exe` (desktop app), `p3cli.exe` (command line), `3P-Shell.exe` (right-click menu) |
| 🐧 Linux (x86-64) | `3P-Compressor-<version>-linux-x64.tar.gz` | `p3cli`, `libp3.a`, `libp3.so.1`, `p3.h`, `install.sh` |

Setup guides: **[Windows](windows/README.md)** · **[Linux](linux/README.md)**

## 🚀 Quick start

```sh
p3cli c photo.jpg                 # compress (Fast mode)   -> photo.jpg.3p
p3cli c my-folder -m              # compress a whole folder with Max
p3cli x photo.jpg.3p              # restore
p3cli t archive.3p                # test: restore and discard
p3cli i archive.3p                # show what a .3p file holds

tar cf - dir | p3cli c - -c -z > dir.tar.3p     # streaming through a pipe
p3cli x dir.tar.3p -c | tar xf -                # ...and back
```

Run `p3cli --help` for every option: threads (`-t`), memory limit (`--memory 512M`), block size, `--verify` and more.

## ⚙️ Modes

| Flag | Mode | Best for |
|:---:|---|---|
| `-z1` | **Turbo fastest** | the quickest possible compress and restore |
| `-z`  | **Turbo** | fast backups, streaming through pipes |
| `-f`  | **Fast** *(default)* | everyday use: good ratio, fast restore |
| `-z0` | **Balanced** | strong ratio with very fast restore |
| `-m`  | **Max** | the smallest files (slow) |

<details>
<summary><b>Try it yourself</b>: a sample round trip on a 2 MB text file</summary>

```sh
seq 1 300000 > numbers.txt            # 1,988,895 bytes
for m in -z1 -z -f -z0 -m; do
  p3cli c numbers.txt out.3p $m -q && p3cli t out.3p -q && ls -l out.3p | awk -v m=$m '{print m, $5}'
done
```

| Mode | `-z1` | `-z` | `-f` | `-z0` | `-m` |
|---|---:|---:|---:|---:|---:|
| Output bytes | 475,322 | 120,068 | 157,547 | 28,013 | 16,785 |

The numbers depend heavily on the data. Already-compressed or random data cannot shrink, and 3P then adds only a few dozen bytes.
</details>

## 🧩 C library (libp3)

One header (`include/p3.h`), opaque handles, a stable 1.x ABI and status codes that match the CLI exit codes.

```c
#include "p3.h"

p3_ctx *ctx = p3_ctx_create();
p3_ctx_set(ctx, P3_PARAM_MODE, P3_MODE_FAST);

void *packed; size_t packed_n;
p3_compress(ctx, data, data_n, &packed, &packed_n);      /* returns P3_OK on success */

void *back; size_t back_n;
p3_decompress(ctx, packed, packed_n, &back, &back_n);

p3_free(packed); p3_free(back); p3_ctx_free(ctx);
```

A complete program is in [`examples/hello_p3.c`](examples/hello_p3.c). Streaming, file and folder functions, progress callbacks and thread rules are covered in the **[library guide](docs/LIBRARY.md)**.

## 🛠 Build from source

Needs a **C++17 compiler**: GCC 9+, Clang 10+ or MSVC 2019+.

<table>
<tr><th>🐧 Linux / macOS</th><th>🪟 Windows</th><th>🔧 CMake (any platform)</th></tr>
<tr valign="top"><td>

```sh
cd linux
./build.sh
./install.sh   # into ~/.local
```
Output: `linux/dist/`

</td><td>

```bat
cd windows
build.bat
```
MSVC prompt or MinGW-w64.<br>Output: `windows\dist\`

</td><td>

```sh
cmake -S . -B build \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
cmake --install build
```

</td></tr>
</table>

The default build runs on any x86-64 CPU and switches to AVX2 code at run time when the CPU has it. `-DP3_ENABLE_AVX2=ON` builds for AVX2 CPUs only. The output files are the same either way.

## 🗂 Repository layout

```
3p-compressor/
├── engine/        header-only C++17 compression engine
├── cli/           p3cli command line tool
├── include/       p3.h, the public C header
├── lib/           libp3 C library (p3capi.cpp, symbol map, pkg-config)
├── examples/      small programs that use libp3
├── windows/       desktop app (gui/), right-click menu (shell/), build.bat
├── linux/         build.sh, install.sh, uninstall.sh
├── docs/          FORMAT.md, LIBRARY.md, CHANGELOG.md, GITHUB_SETUP.md
└── .github/       CI and release workflows, issue templates
```

## 📚 Documentation

| Document | Contents |
|---|---|
| [docs/FORMAT.md](docs/FORMAT.md) | The `.3p` container format: headers, block framing, checksums, versioning |
| [docs/LIBRARY.md](docs/LIBRARY.md) | libp3 API guide: building, linking, threads, streaming, status codes |
| [docs/CHANGELOG.md](docs/CHANGELOG.md) | What changed in each version |
| [docs/GITHUB_SETUP.md](docs/GITHUB_SETUP.md) | How this repository is published and how releases are made |

> **Compatibility:** every version reads the files written by earlier ones (format 1 to 7). A file from a newer version is refused with a clear "made by a newer 3P version" message.

## 🏷 Releasing

Push a version tag and GitHub Actions builds both platforms and publishes the downloads:

```sh
git tag v18.48.0
git push origin v18.48.0
```

## 📄 License

**Proprietary.** Copyright © 2025-2026 Pankaj KC. All rights reserved.
You may view the source, and build and run it for up to 30 days to evaluate it. Any other use needs a written licence. See [LICENSE](LICENSE).

For commercial or evaluation licences, contact **Pankaj KC, 3P Files**: <https://pankajkc.com.np>
