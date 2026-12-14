/* hello_p3.c - compress a buffer with libp3 and restore it.
 *   Linux:  cc examples/hello_p3.c -Iinclude linux/dist/libp3.a -lstdc++ -lpthread -lm -o hello_p3
 */
#include <stdio.h>
#include <string.h>
#include "p3.h"

int main(void) {
    static char text[64 * 1024];
    size_t n = 0;
    for (int i = 0; n + 64 < sizeof text; i++)            /* some compressible sample data */
        n += (size_t)snprintf(text + n, sizeof text - n, "record %d: lossless, byte-exact\n", i);

    p3_ctx *ctx = p3_ctx_create();
    if (!ctx) return 1;
    p3_ctx_set(ctx, P3_PARAM_MODE, P3_MODE_FAST);

    void *packed = NULL; size_t packed_n = 0;
    int rc = p3_compress(ctx, text, n, &packed, &packed_n);
    if (rc != P3_OK) { fprintf(stderr, "compress: %s\n", p3_status_string(rc)); return 1; }

    void *back = NULL; size_t back_n = 0;
    rc = p3_decompress(ctx, packed, packed_n, &back, &back_n);
    if (rc != P3_OK) { fprintf(stderr, "decompress: %s\n", p3_status_string(rc)); return 1; }

    printf("libp3 %s: %zu -> %zu bytes, restored %s\n", p3_version_string(), n, packed_n,
           (back_n == n && memcmp(back, text, n) == 0) ? "OK" : "MISMATCH");
    p3_free(packed); p3_free(back); p3_ctx_free(ctx);
    return 0;
}
