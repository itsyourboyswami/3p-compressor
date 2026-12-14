# libp3 - C library (API version 1)

`include/p3.h` is the only header you need. `lib/p3capi.cpp` is the whole library; it wraps the header-only engine
(`engine3p.hpp`, `turbo3p.hpp`) behind a C interface.

## Building

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr/local
cmake --build build --target p3_static p3_shared
cmake --install build             # include/p3.h, libp3.a, libp3.so.1 (soname), pkgconfig/libp3.pc
```

Without CMake:

```sh
c++ -std=c++17 -O2 -fPIC -fvisibility=hidden -Iinclude -Iengine -c lib/p3capi.cpp -o p3capi.o
c++ -shared -pthread -Wl,--version-script=lib/libp3.map -Wl,-soname,libp3.so.1 p3capi.o -o libp3.so.1
ar rcs libp3.a p3capi.o
```

How to link:

- **Shared:** `cc app.c -lp3`.
- **Static:** `cc app.c libp3.a -lstdc++ -lpthread -lm`. The library is C++17 inside, so the C++ runtime is needed.
- **Windows DLL:** define `P3_USE_DLL` in the program and build the DLL with `P3_BUILD_DLL`.

The shared library exports only the `p3_*` functions (24 symbols, version node `P3_1`).

## Stability

These rules hold for every 1.x release:

- **No removals or renumbering.** Functions, enum values and parameter numbers are never removed or renumbered. New ones may be added.
- **No visible structures.** All handles are opaque, so no structure layout is part of the ABI. Only fixed-width C types cross the boundary.
- **Old files stay readable.** Files written by any 1.x library can be read by every later 1.x library.
- **Newer files are refused cleanly.** A file in a newer `.3p` format version than the library knows is refused with `P3_ERR_FORMAT` and the message "made by a newer 3P version".
- **Status codes match the CLI.** They are the same numbers as the `p3cli` exit codes.

## Threads and state

- **No global state.** The library has no mutable global state. Lookup tables are built once, thread-safely, and never change. Per-call flags are thread-local and reset at the start of each call.
- **One context, one thread at a time.** A `p3_ctx` must not be used by two threads at the same time. Any number of contexts can run in parallel.
- **Worker threads.** A context may start worker threads of its own (`P3_PARAM_THREADS`, 0 = automatic).
- **Thread-safe:** every result is byte-identical to the single-thread result, in all five modes, with 6-10 threads each using its own contexts.

## Functions

| Group | Functions |
|---|---|
| Version | `p3_version_string()` "18.48.0", `p3_version_number()` 184800, `p3_api_version()` 1, `p3_status_string(code)` |
| Context | `p3_ctx_create`, `p3_ctx_free`, `p3_ctx_set(ctx, param, value)`, `p3_ctx_get`, `p3_ctx_set_temp_dir`, `p3_ctx_set_progress`, `p3_ctx_last_error` |
| One-shot | `p3_compress(ctx, src, n, &dst, &dn)`, `p3_decompress(...)`, `p3_free(dst)`, `p3_get_content_size(ctx, src, n, &size)` |
| Callback streaming | `p3_compress_stream(ctx, read_fn, rd_user, write_fn, wr_user)`, `p3_decompress_stream(...)` |
| Push / pull streaming | `p3_stream_begin(ctx, 1/0)`, `p3_stream_write` (repeatable), `p3_stream_finish`, `p3_stream_read` until 0 bytes, `p3_stream_end` |
| Files | `p3_compress_file(ctx, in, out)`, `p3_decompress_file(ctx, in, out)` (in may be a folder; out NULL = next to the input) |

Parameters (`p3_ctx_set`):

| Parameter | Values |
|---|---|
| `P3_PARAM_MODE` | `P3_MODE_TURBO_FASTEST`, `P3_MODE_TURBO`, `P3_MODE_FAST` (default), `P3_MODE_BALANCED`, `P3_MODE_MAX` |
| `P3_PARAM_THREADS` | 0 = automatic, or 1–256 |
| `P3_PARAM_MEMORY_LIMIT` | bytes, 0 = none |
| `P3_PARAM_BLOCK_SIZE` | 0–5 = 8 MiB … 256 KiB |
| `P3_PARAM_MAX_OUTPUT` | bytes |
| `P3_PARAM_VERIFY`, `P3_PARAM_DEDUP`, `P3_PARAM_DETECT`, `P3_PARAM_NO_UNWRAP` | 0 / 1 |

Progress callback:

- It is called on the calling thread, about 10 times a second (push / pull in native mode: on the context's worker thread).
- Returning non-zero cancels the job with `P3_ERR_CANCELLED`.
- Partial output and temporary files are removed when a job is cancelled.

Status codes:

| Code | Name | Meaning |
|---|---|---|
| 0 | `P3_OK` | success |
| 2 | `P3_ERR_CANCELLED` | cancelled |
| 3 | `P3_ERR_IO` | I/O error, or a callback reported an error |
| 4 | `P3_ERR_FORMAT` | not a `.3p` stream, or a newer format |
| 5 | `P3_ERR_CORRUPT` | damaged data |
| 6 | `P3_ERR_MEMORY` | out of memory |
| 7 | `P3_ERR_DISK_FULL` | disk full |
| 8 | `P3_ERR_LIMIT` | a memory or output limit would be exceeded |
| 9 | `P3_ERR_PARAM` | invalid argument or parameter value |
| 10 | `P3_ERR_STATE` | call not allowed in the current state |

`p3_ctx_last_error(ctx)` gives the detail text, for example "block 3 of 12 (original bytes …) failed its checksum".

## Streaming: native for Turbo, spooled for the other modes (18.46)

**Native (no temporary files, output while input arrives).** Since 18.46 these run inside the engine as true streams, in
the Turbo stream format (FORMAT.md section 10):

- compressing in `P3_MODE_TURBO_FASTEST` or `P3_MODE_TURBO` with `p3_compress`, `p3_compress_stream` or push / pull;
- restoring a Turbo stream (any of the functions above; the format is recognised from the first 14 bytes).

Memory stays at a few 1 MiB windows plus the long-range history (`P3_MODE_TURBO`: about 500 MB by default; set
`P3_PARAM_MEMORY_LIMIT` to shrink it). With push / pull, `p3_stream_read` may be called at any time,
also before `p3_stream_finish`: it returns the output made so far (`*got` may be 0 — that is not the end; after
`p3_stream_finish`, 0 means the end). Read as you write to keep memory bounded; output that is not read is held in
memory. The engine runs on a worker thread owned by the context; `p3_stream_write` blocks while 16 MB of input are
waiting. With push / pull, the progress callback is called on that worker thread.

**Spooled (temporary files).** Fast, Balanced and Max, and restoring any other `.3p` format, still work on files: the
input is copied into a private folder in the temporary directory (`p3_ctx_set_temp_dir`, default: the system temporary
directory), created atomically per call and removed before the call returns. That needs about input + output of free
disk space, and output starts only after all input has been read (`p3_stream_read` before `p3_stream_finish` returns 0
bytes). `p3_compress_file` and `p3_decompress_file` never spool.

**Compatibility.** The API did not change (still version 1, 24 functions). Two visible differences from 18.45:
`p3_stream_read` before `p3_stream_finish` returns `P3_OK` (it returned `P3_ERR_STATE`), and Turbo results of the
memory and stream functions are format 5, which 18.45 and older cannot read. Files compressed with `p3_compress_file`
are unchanged (format 5 only for `-z` files above the long-range cap).

## Example

`examples/p3_example.c` compresses standard input to standard output with a 512 MB memory limit:

```c
p3_ctx* c = p3_ctx_create();
p3_ctx_set(c, P3_PARAM_MODE, P3_MODE_FAST);
p3_ctx_set(c, P3_PARAM_MEMORY_LIMIT, (int64_t)512 << 20);
int rc = p3_compress_stream(c, read_stdin, NULL, write_stdout, NULL);
if (rc != P3_OK) fprintf(stderr, "p3: %s (%s)\n", p3_status_string(rc), p3_ctx_last_error(c));
p3_ctx_free(c);
```
