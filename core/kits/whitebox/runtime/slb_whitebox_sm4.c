#include "slb_whitebox_sm4.h"
#define ROUND (8 * 6 * 256 + 4 * 256 * 4)
#define OUTO (4 + 32 * ROUND)
static uint32_t rd(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
int slb_wb_sm4_check(const uint8_t *t, size_t len) { return len == SLB_WB_SM4_SIZE && t[0] == 'W' && t[1] == 'B' && t[2] == 'S' && t[3] == '1' ? 0 : -1; }
void slb_wb_sm4_encrypt_block(const uint8_t *t, const uint8_t in[16], uint8_t out[16]) {
  uint32_t X[36];
  for (int i = 0; i < 4; i++) X[i] = (uint32_t)in[4 * i] << 24 | (uint32_t)in[4 * i + 1] << 16 | (uint32_t)in[4 * i + 2] << 8 | in[4 * i + 3];
  for (int r = 0; r < 32; r++) {
    const uint8_t *base = t + 4 + (size_t)r * ROUND;
    uint32_t a = X[r], b = X[r + 1], c = X[r + 2], d = X[r + 3], y = 0, nw = 0;
    for (int n = 0; n < 8; n++) {
      const uint8_t *xb = base + n * 1536;
      int s = 4 * n;
      uint8_t t1 = xb[((b >> s) & 15) << 4 | ((c >> s) & 15)];
      y |= (uint32_t)xb[256 + (t1 << 4 | ((d >> s) & 15))] << s;
    }
    const uint8_t *tb = base + 12288;
    uint32_t q0 = rd(tb + (y & 255) * 4), q1 = rd(tb + (256 + ((y >> 8) & 255)) * 4), q2 = rd(tb + (512 + ((y >> 16) & 255)) * 4), q3 = rd(tb + (768 + (y >> 24)) * 4);
    for (int n = 0; n < 8; n++) {
      const uint8_t *xb = base + n * 1536;
      int s = 4 * n;
      uint8_t p = xb[512 + (((q0 >> s) & 15) << 4 | ((q1 >> s) & 15))];
      uint8_t q = xb[768 + (((q2 >> s) & 15) << 4 | ((q3 >> s) & 15))];
      uint8_t u = xb[1024 + (p << 4 | q)];
      nw |= (uint32_t)xb[1280 + (u << 4 | ((a >> s) & 15))] << s;
    }
    X[r + 4] = nw;
  }
  for (int w = 0; w < 4; w++) {
    uint32_t v = 0, x = X[35 - w];
    for (int n = 0; n < 8; n++) v |= (uint32_t)t[OUTO + (w * 8 + n) * 16 + ((x >> (4 * n)) & 15)] << (4 * n);
    out[4 * w] = (uint8_t)(v >> 24); out[4 * w + 1] = (uint8_t)(v >> 16); out[4 * w + 2] = (uint8_t)(v >> 8); out[4 * w + 3] = (uint8_t)v;
  }
  for (int i = 0; i < 36; i++) ((volatile uint32_t *)X)[i] = 0;
}
void slb_wb_sm4_ctr(const uint8_t *t, const uint8_t nonce[12], const uint8_t *in, uint8_t *out, size_t len) {
  uint8_t cb[16], ks[16];
  for (int i = 0; i < 12; i++) cb[i] = nonce[i];
  uint32_t n = 0;
  for (size_t off = 0; off < len; off += 16, n++) {
    cb[12] = (uint8_t)(n >> 24); cb[13] = (uint8_t)(n >> 16); cb[14] = (uint8_t)(n >> 8); cb[15] = (uint8_t)n;
    slb_wb_sm4_encrypt_block(t, cb, ks);
    for (size_t k = 0; k < 16 && off + k < len; k++) out[off + k] = in[off + k] ^ ks[k];
  }
}
