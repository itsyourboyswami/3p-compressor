// Copyright (c) 2025-2026 Pankaj KC. All rights reserved. Proprietary - see LICENSE.
/*
 * p3.h - C API of the 3P compression library (libp3), API version 1.
 *
 * Stability promise for API version 1.x:
 *   - Functions, enum values and parameter numbers below are never removed, renamed or renumbered. New ones are added only.
 *   - All handles are opaque; no structure layout is part of the ABI. Every function uses only fixed-width C types.
 *   - Files written by any 1.x library can be read by every later 1.x library (the .3p format is versioned separately,
 *     see FORMAT.md; a library refuses formats newer than it knows with P3_ERR_FORMAT).
 *
 * Threading: the library keeps no global mutable state. A p3_ctx may be used by one thread at a time; any number of
 * contexts may run in parallel. A context may also use worker threads of its own (P3_PARAM_THREADS).
 *
 * Memory and temporary files: the engine works on files, so data given through the memory and callback functions is
 * spooled to a private folder inside the temporary directory (p3_ctx_set_temp_dir; default: the
 * system temporary directory), which is removed before the call returns. Expect free disk space of about input + output.
 * Callback "streaming" keeps memory bounded, but output is produced only after all input has been read.
 *
 * Strings are UTF-8. Sizes are bytes.
 */
#ifndef P3_H
#define P3_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32) && defined(P3_BUILD_DLL)
#  define P3_API __declspec(dllexport)
#elif defined(_WIN32) && defined(P3_USE_DLL)
#  define P3_API __declspec(dllimport)
#elif defined(__GNUC__)
#  define P3_API __attribute__((visibility("default")))
#else
#  define P3_API
#endif

#define P3_API_VERSION 1

/* ---------------------------------------------------------------- status codes (same numbers as the CLI exit codes) */
typedef enum p3_status {
    P3_OK             = 0,
    P3_ERR_CANCELLED  = 2,   /* the progress callback asked to stop */
    P3_ERR_IO         = 3,   /* read / write / temporary-file error, or a callback reported an error */
    P3_ERR_FORMAT     = 4,   /* not a .3p stream, or made by a newer 3P version */
    P3_ERR_CORRUPT    = 5,   /* damaged or truncated data (checksum, structure) */
    P3_ERR_MEMORY     = 6,   /* out of memory */
    P3_ERR_DISK_FULL  = 7,
    P3_ERR_LIMIT      = 8,   /* P3_PARAM_MAX_OUTPUT or P3_PARAM_MEMORY_LIMIT would be exceeded */
    P3_ERR_PARAM      = 9,   /* invalid argument or parameter value */
    P3_ERR_STATE      = 10   /* function called in the wrong state (e.g. p3_stream_write after p3_stream_finish) */
} p3_status;

/* ---------------------------------------------------------------- parameters */
typedef enum p3_param {
    P3_PARAM_MODE         = 1,  /* p3_mode, default P3_MODE_FAST */
    P3_PARAM_THREADS      = 2,  /* worker threads, 0 = automatic (default), 1..256 */
    P3_PARAM_MEMORY_LIMIT = 3,  /* bytes, 0 = no limit (default). Caps worker threads; fails with P3_ERR_LIMIT if the
                                   chosen mode cannot run within it (see MEMORY.md for the needs of each mode) */
    P3_PARAM_BLOCK_SIZE   = 4,  /* independent block size for FAST/BALANCED/MAX: 0 = 8 MiB (default), 1 = 4 MiB,
                                   2 = 2 MiB, 3 = 1 MiB, 4 = 512 KiB, 5 = 256 KiB. Output never depends on THREADS. */
    P3_PARAM_MAX_OUTPUT   = 5,  /* decompression: refuse streams whose original size is larger (P3_ERR_LIMIT); 0 = none */
    P3_PARAM_VERIFY       = 6,  /* 1 = decode every block again while compressing (slower), default 0 */
    P3_PARAM_DEDUP        = 7,  /* 1 = find long-distance repeats (default), 0 = off */
    P3_PARAM_DETECT       = 8,  /* 1 = detect audio, images, records, deflate streams, executables (default), 0 = off */
    P3_PARAM_NO_UNWRAP    = 9,  /* 1 = do not recompress deflate / JPEG data (fastest restore), default 0 */
    P3_PARAM_FORCE_INT_   = 0x7FFFFFFF  /* not a parameter: keeps the type int-sized so any value is valid to pass */
} p3_param;

typedef enum p3_mode {
    P3_MODE_TURBO_FASTEST = 1,  /* -z1 */
    P3_MODE_TURBO         = 2,  /* -z  */
    P3_MODE_FAST          = 3,  /* -f  (default) */
    P3_MODE_BALANCED      = 4,  /* -z0 */
    P3_MODE_MAX           = 5   /* -m  */
} p3_mode;

/* ---------------------------------------------------------------- version and messages */
P3_API const char* p3_version_string(void);          /* e.g. "18.48.0" */
P3_API uint32_t    p3_version_number(void);          /* major * 10000 + minor * 100 + patch, e.g. 184500 */
P3_API int         p3_api_version(void);             /* P3_API_VERSION the library was built with */
P3_API const char* p3_status_string(int status);     /* static English text, never NULL */

/* ---------------------------------------------------------------- context */
typedef struct p3_ctx p3_ctx;
P3_API p3_ctx*     p3_ctx_create(void);              /* NULL only when out of memory */
P3_API void        p3_ctx_free(p3_ctx* ctx);         /* NULL is allowed; ends any open stream */
P3_API int         p3_ctx_set(p3_ctx* ctx, p3_param param, int64_t value);
P3_API int         p3_ctx_get(const p3_ctx* ctx, p3_param param, int64_t* value);
P3_API int         p3_ctx_set_temp_dir(p3_ctx* ctx, const char* dir_utf8);   /* NULL or "" = system default */
/* progress: called about 10 times per second from the calling thread; return non-zero to cancel (P3_ERR_CANCELLED) */
typedef int (*p3_progress_fn)(void* user, double fraction_done, uint64_t bytes_out);
P3_API int         p3_ctx_set_progress(p3_ctx* ctx, p3_progress_fn fn, void* user);
P3_API const char* p3_ctx_last_error(const p3_ctx* ctx);  /* detail text of the last failure on this context ("" if none) */

/* ---------------------------------------------------------------- one-shot, memory to memory
 * The output buffer is allocated by the library; release it with p3_free(). */
P3_API int  p3_compress(p3_ctx* ctx, const void* src, size_t src_size, void** dst, size_t* dst_size);
P3_API int  p3_decompress(p3_ctx* ctx, const void* src, size_t src_size, void** dst, size_t* dst_size);
P3_API void p3_free(void* p);
/* original size stored in a .3p stream, read from its header only (no decoding) */
P3_API int  p3_get_content_size(p3_ctx* ctx, const void* src, size_t src_size, uint64_t* size);

/* ---------------------------------------------------------------- callback streaming (bounded memory)
 * read:  fill up to `cap` bytes, return the count, 0 at end of input, or -1 on error.
 * write: consume all `len` bytes, return 0, or -1 on error (the operation then fails with P3_ERR_IO). */
typedef int64_t (*p3_read_fn)(void* user, void* buf, size_t cap);
typedef int     (*p3_write_fn)(void* user, const void* buf, size_t len);
P3_API int  p3_compress_stream(p3_ctx* ctx, p3_read_fn rd, void* rd_user, p3_write_fn wr, void* wr_user);
P3_API int  p3_decompress_stream(p3_ctx* ctx, p3_read_fn rd, void* rd_user, p3_write_fn wr, void* wr_user);

/* ---------------------------------------------------------------- push / pull streaming
 *   p3_stream_begin(ctx, 1 = compress | 0 = decompress)
 *   p3_stream_write(...) any number of times      (input)
 *   p3_stream_finish(...)                         (runs the job)
 *   p3_stream_read(...) until *got == 0           (output)
 *   p3_stream_end(...)                            (releases temporary files; also done by p3_ctx_free)          */
P3_API int  p3_stream_begin(p3_ctx* ctx, int compress);
P3_API int  p3_stream_write(p3_ctx* ctx, const void* data, size_t len);
P3_API int  p3_stream_finish(p3_ctx* ctx, uint64_t* output_size);
P3_API int  p3_stream_read(p3_ctx* ctx, void* buf, size_t cap, size_t* got);
P3_API int  p3_stream_end(p3_ctx* ctx);

/* ---------------------------------------------------------------- files
 * out_path: the file to write (overwritten). NULL = next to the input (compress: "<name>.3p"; decompress: stored name). */
P3_API int  p3_compress_file(p3_ctx* ctx, const char* in_path, const char* out_path);
P3_API int  p3_decompress_file(p3_ctx* ctx, const char* in_path, const char* out_path);

#ifdef __cplusplus
}
#endif
#endif /* P3_H */
