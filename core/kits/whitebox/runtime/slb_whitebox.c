#include "slb_whitebox.h"
#define WB_XT (4 + 9 * 16 * 256 * 4)
#define WB_FT (WB_XT + 9 * 4 * 8 * 3 * 256)
static const uint8_t SR[16] = {0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11};
static uint32_t rd(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

int slb_wb_check(const uint8_t *t, size_t len) { return len == SLB_WB_SIZE && rd(t) == 0x31414257u ? 0 : -1; }

void slb_wb_encrypt_block(const uint8_t *t, const uint8_t in[16], uint8_t out[16]) {
  uint8_t s[16], x[16];
  for (int i = 0; i < 16; i++) s[i] = in[i];
  for (int r = 0; r < 9; r++) {
    for (int i = 0; i < 16; i++) x[i] = s[SR[i]];
    for (int j = 0; j < 4; j++) {
      const uint8_t *tb = t + 4 + (size_t)((r * 16 + 4 * j) * 256) * 4;
      uint32_t a = rd(tb + x[4 * j] * 4), b = rd(tb + (256 + x[4 * j + 1]) * 4), c = rd(tb + (512 + x[4 * j + 2]) * 4), d = rd(tb + (768 + x[4 * j + 3]) * 4);
      s[4 * j] = s[4 * j + 1] = s[4 * j + 2] = s[4 * j + 3] = 0;
      for (int n = 0; n < 8; n++) {
        const uint8_t *xb = t + WB_XT + (size_t)(((r * 4 + j) * 8 + n) * 3) * 256;
        int sh = 4 * n;
        uint8_t p = xb[((a >> sh) & 15) << 4 | ((b >> sh) & 15)];
        uint8_t q = xb[256 + (((c >> sh) & 15) << 4 | ((d >> sh) & 15))];
        uint8_t v = xb[512 + (p << 4 | q)];
        s[4 * j + (n >> 1)] |= (n & 1) ? (uint8_t)(v << 4) : v;
      }
    }
  }
  for (int i = 0; i < 16; i++) out[i] = t[WB_FT + i * 256 + s[SR[i]]];
  for (int i = 0; i < 16; i++) { ((volatile uint8_t *)s)[i] = 0; ((volatile uint8_t *)x)[i] = 0; }
}

void slb_wb_ctr(const uint8_t *t, const uint8_t nonce[12], const uint8_t *in, uint8_t *out, size_t len) {
  uint8_t cb[16], ks[16];
  for (int i = 0; i < 12; i++) cb[i] = nonce[i];
  uint32_t n = 0;
  for (size_t off = 0; off < len; off += 16, n++) {
    cb[12] = (uint8_t)(n >> 24); cb[13] = (uint8_t)(n >> 16); cb[14] = (uint8_t)(n >> 8); cb[15] = (uint8_t)n;
    slb_wb_encrypt_block(t, cb, ks);
    for (size_t k = 0; k < 16 && off + k < len; k++) out[off + k] = in[off + k] ^ ks[k];
  }
  for (int i = 0; i < 16; i++) ((volatile uint8_t *)ks)[i] = 0;
}
