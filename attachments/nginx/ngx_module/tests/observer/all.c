// Trial, not to be kept: every position of both sides, for small rings.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../ngx_cp_observer_ring.h"
#define DIE(x) do { if (!(x)) { printf("line %d N=%u w=%u r=%u L=%u\n", __LINE__, N, w, r, L); return 1; } } while (0)
static char data[65536];
int main(void)
{
    static const uint32_t lengths[] = { 1, 4096, 4097, 8192, 12289, 16384, 20481, 61440, 61441, 65532 };
    unsigned long cases = 0;
    memset(data, 0x5A, sizeof(data));
    for (uint32_t N = 2; N <= 36; N++) {
        size_t bytes = 82 + (N + 1) * 4096u;
        unsigned char *base = malloc(bytes), *model = malloc(bytes);
        for (uint32_t w = 0; w < N; w++) for (uint32_t r = 0; r < 65536; r += r <= N ? 1 : 257) for (size_t k = 0; k < 10; k++) {
            uint32_t L = lengths[k], n = (L + 4095) / 4096, at = N;
            const char *f = data; uint16_t s = (uint16_t)L, v;
            ObserverRing ring;
            memset(base, 0x11, bytes);
            v = (uint16_t)r; memcpy(base + 78, &v, 2);
            memcpy(model, base, bytes);
            DIE(observer_ring_init(&ring, base, bytes, (uint16_t)N) == 0);
            ring.write_pos = (uint16_t)w;
            if (r < N) {
                /* one free segment stays before r; places are tried from w, then from 0 */
                uint32_t used = (w + N - r) % N;
                if (w + n <= N && used + n < N) at = w;
                else if (w >= r && used + (N - w) + n < N) at = 0;
            }
            ObserverResult got = observer_ring_write(&ring, &f, &s, 1);
            DIE(got == (r >= N ? OBSERVER_BROKEN : at == N ? OBSERVER_FULL : OBSERVER_WRITTEN));
            if (got == OBSERVER_WRITTEN) {
                uint16_t end = (uint16_t)((at + n) % N);
                memcpy(model + 4178 + at * 4096, data, L);
                v = 0xFFFD;
                if (at != w) for (uint32_t i = w; i < N; i++) memcpy(model + 82 + 2 * i, &v, 2);
                for (uint32_t i = 1; i < n; i++) memcpy(model + 82 + 2 * (at + i), &v, 2);
                memcpy(model + 82 + 2 * at, &s, 2);
                memcpy(model + 76, &end, 2);
                DIE(ring.write_pos == end);
            } else DIE(ring.write_pos == w);
            DIE(memcmp(base, model, bytes) == 0);
            cases++;
        }
        free(base); free(model);
    }
    printf("cases %lu\n", cases);
    return 0;
}
