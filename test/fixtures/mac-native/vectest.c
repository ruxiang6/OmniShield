// SO / 函数虚拟化向量指令自检：自动向量化循环 + NEON 内建函数覆盖解释器全部向量子操作（置换、查表、扩宽 / 窄化、按元素、归约、浮点、结构读写），输出哈希
#include <stdint.h>
#include <string.h>
#define EXP __attribute__((noinline))
EXP uint32_t slb_v_sum(const uint32_t *a, int n) { uint32_t s = 0; for (int i = 0; i < n; i++) s += a[i]; return s; }
EXP void slb_v_xor(uint8_t *d, const uint8_t *s, const uint8_t *k, int n) { for (int i = 0; i < n; i++) d[i] = s[i] ^ k[i & 15]; }
EXP void slb_v_add16(uint16_t *d, const uint16_t *a, const uint16_t *b, int n) { for (int i = 0; i < n; i++) d[i] = a[i] + b[i] * 3; }
EXP float slb_v_dot(const float *a, const float *b, int n) { float s = 0; for (int i = 0; i < n; i++) s += a[i] * b[i]; return s; }
EXP void slb_v_scale(float *d, const float *a, float k, int n) { for (int i = 0; i < n; i++) d[i] = a[i] * k + 1.0f; }
EXP int slb_v_count(const uint8_t *s, int n, uint8_t c) { int r = 0; for (int i = 0; i < n; i++) r += s[i] == c; return r; }
EXP void slb_v_upper(char *s, int n) { for (int i = 0; i < n; i++) if (s[i] >= 'a' && s[i] <= 'z') s[i] -= 32; }
EXP uint32_t slb_v_max(const int32_t *a, int n) { int32_t m = a[0]; for (int i = 1; i < n; i++) m = a[i] > m ? a[i] : m; return (uint32_t)m; }
EXP void slb_v_widen(uint32_t *d, const uint8_t *s, int n) { for (int i = 0; i < n; i++) d[i] = (uint32_t)s[i] << 4; }
EXP void slb_v_narrow(uint8_t *d, const uint32_t *s, int n) { for (int i = 0; i < n; i++) d[i] = (uint8_t)(s[i] >> 3); }
EXP void slb_v_i2f(float *d, const int32_t *s, int n) { for (int i = 0; i < n; i++) d[i] = (float)s[i] * 0.5f; }
EXP void slb_v_f2i(int32_t *d, const float *s, int n) { for (int i = 0; i < n; i++) d[i] = (int32_t)s[i]; }
EXP void slb_v_rev(uint8_t *d, const uint8_t *s, int n) { for (int i = 0; i < n; i++) d[i] = s[n - 1 - i]; }
EXP uint64_t slb_v_sum64(const uint64_t *a, int n) { uint64_t s = 0; for (int i = 0; i < n; i++) s += a[i] >> 1; return s; }
EXP void slb_v_clamp(int16_t *d, const int32_t *s, int n) { for (int i = 0; i < n; i++) { int32_t x = s[i]; d[i] = x > 32767 ? 32767 : x < -32768 ? -32768 : x; } }
EXP void slb_v_fill(uint32_t *d, uint32_t v, int n) { for (int i = 0; i < n; i++) d[i] = v + i; }
EXP void slb_v_abs(int32_t *d, const int32_t *s, int n) { for (int i = 0; i < n; i++) d[i] = s[i] < 0 ? -s[i] : s[i]; }
EXP void slb_v_mix(uint32_t *d, const uint32_t *a, int n) { for (int i = 0; i < n; i++) d[i] = (a[i] << 7 | a[i] >> 25) ^ (a[i] & 0xff00ff00u); }
EXP double slb_v_dsum(const double *a, int n) { double s = 0; for (int i = 0; i < n; i++) s += a[i] * 1.5; return s; }
EXP void slb_v_interleave(uint8_t *d, const uint8_t *r, const uint8_t *g, int n) { for (int i = 0; i < n; i++) { d[2 * i] = r[i]; d[2 * i + 1] = g[i]; } }
EXP void slb_v_lut(uint8_t *d, const uint8_t *s, int n) { static const uint8_t T[16] = {3,1,4,1,5,9,2,6,5,3,5,8,9,7,9,3}; for (int i = 0; i < n; i++) d[i] = T[s[i] & 15]; }
EXP int slb_v_mulsum(const int16_t *a, const int16_t *b, int n) { int s = 0; for (int i = 0; i < n; i++) s += a[i] * b[i]; return s; }
#include <arm_neon.h>
#include <stdio.h>
#define N EXP
N void slb_n1(uint8_t *o, const uint8_t *a, const uint8_t *b) {
  uint8x16_t x = vld1q_u8(a), y = vld1q_u8(b);
  vst1q_u8(o, vzip1q_u8(x, y)); vst1q_u8(o + 16, vzip2q_u8(x, y)); vst1q_u8(o + 32, vuzp1q_u8(x, y)); vst1q_u8(o + 48, vuzp2q_u8(x, y));
  vst1q_u8(o + 64, vtrn1q_u8(x, y)); vst1q_u8(o + 80, vtrn2q_u8(x, y)); vst1q_u8(o + 96, vextq_u8(x, y, 5)); vst1q_u8(o + 112, vqtbl1q_u8(x, vandq_u8(y, vdupq_n_u8(31))));
  vst1q_u8(o + 128, vbslq_u8(vcgtq_u8(x, y), x, y)); vst1q_u8(o + 144, vrev64q_u8(x)); vst1q_u8(o + 160, vrbitq_u8(x)); vst1q_u8(o + 176, vclzq_u8(x));
  vst1q_u8(o + 192, vqaddq_u8(x, y)); vst1q_u8(o + 208, vqsubq_u8(x, y)); vst1q_u8(o + 224, vabdq_u8(x, y)); vst1q_u8(o + 240, vmvnq_u8(vceqq_u8(x, y)));
  vst1_u8(o + 256, vpadd_u8(vget_low_u8(x), vget_high_u8(y))); vst1_u8(o + 264, vext_u8(vget_low_u8(x), vget_low_u8(y), 3));
  vst1q_u8(o + 272, vqtbx2q_u8(x, (uint8x16x2_t){{x, y}}, vandq_u8(y, vdupq_n_u8(63))));
  vst1q_u8(o + 288, vsliq_n_u8(x, y, 3)); vst1q_u8(o + 304, vsriq_n_u8(x, y, 2)); vst1q_u8(o + 320, vtstq_u8(x, y));
  vst1q_u8(o + 336, vbicq_u8(x, y)); vst1q_u8(o + 352, vornq_u8(x, y)); vst1q_u8(o + 368, vbslq_u8(vdupq_n_u8(0x5a), y, x));
}
N void slb_n2(int16_t *o, const int16_t *a, const int16_t *b) {
  int16x8_t x = vld1q_s16(a), y = vld1q_s16(b);
  vst1q_s16(o, vmlaq_laneq_s16(x, y, x, 3)); vst1q_s16(o + 8, vmulq_lane_s16(x, vget_low_s16(y), 2)); vst1q_s16(o + 16, vqaddq_s16(x, y)); vst1q_s16(o + 24, vqsubq_s16(x, y));
  int32x4_t l = vmull_s16(vget_low_s16(x), vget_low_s16(y)); l = vmlal_high_s16(l, x, y); l = vmlsl_lane_s16(l, vget_low_s16(x), vget_low_s16(y), 1);
  vst1q_s32((int32_t *)(o + 32), l);
  vst1q_s32((int32_t *)(o + 40), vaddl_high_s16(x, y)); vst1q_s32((int32_t *)(o + 48), vsubw_s16(l, vget_low_s16(y)));
  vst1q_s16(o + 56, vcombine_s16(vqmovn_s32(l), vmovn_s32(vaddl_s16(vget_low_s16(x), vget_low_s16(y)))));
  vst1_u16((uint16_t *)o + 64, vqmovun_s32(l)); vst1q_s16(o + 68, vrev32q_s16(x)); vst1q_s16(o + 76, vabsq_s16(vnegq_s16(x)));
  vst1q_s16(o + 84, vcltzq_s16(x)); vst1q_s16(o + 92, (int16x8_t)vcgezq_s16(x)); vst1q_s16(o + 100, (int16x8_t)vclezq_s16(y)); vst1q_s16(o + 108, (int16x8_t)vcgtzq_s16(y));
  o[116] = vaddvq_s16(x); o[117] = vmaxvq_s16(x); o[118] = vminvq_s16(y); *(int32_t *)(o + 120) = vaddlvq_s16(y); o[122] = vmaxvq_u16((uint16x8_t)y);
  vst1q_s16(o + 124, vshrq_n_s16(x, 3)); vst1q_s16(o + 132, vsraq_n_s16(x, y, 15)); vst1q_s16(o + 140, (int16x8_t)vshrq_n_u16((uint16x8_t)x, 9));
  vst1q_s16(o + 148, vmaxq_s16(x, y)); vst1q_s16(o + 156, vpminq_s16(x, y)); vst1q_s16(o + 164, vmlsq_s16(x, y, x)); vst1q_s32((int32_t *)(o + 172), vshll_high_n_s16(x, 5)); vst1q_s16(o + 300, vshrn_high_n_s32(vget_low_s16(x), l, 4));
  vst1q_s16(o + 180, (int16x8_t)vcgeq_s16(x, y)); vst1q_s16(o + 188, (int16x8_t)vcleq_u16((uint16x8_t)x, (uint16x8_t)y));
  int16x8x2_t t = vld2q_s16(a); vst1q_s16(o + 196, vaddq_s16(t.val[0], t.val[1])); int16x4x3_t t3 = vld3_s16(b); vst3_s16(o + 204, t3);
  int16x8_t d = vld1q_dup_s16(a + 5); vst1q_s16(o + 216, d); int16x8_t e = vld1q_lane_s16(b + 3, x, 6); vst1q_lane_s16(o + 224, e, 6); vst1q_s16(o + 225, e);
  int16x4x4_t q4 = vld4_dup_s16(a); vst4_s16(o + 240, q4); int32x4x2_t m2 = vld1q_s32_x2((const int32_t *)b); vst1q_s32_x2((int32_t *)(o + 256), m2);
}
N void slb_n3(float *o, const float *a, const float *b, double *od, const double *ad) {
  float32x4_t x = vld1q_f32(a), y = vld1q_f32(b);
  vst1q_f32(o, vfmaq_laneq_f32(x, y, x, 2)); vst1q_f32(o + 4, vmulq_n_f32(x, b[7])); vst1q_f32(o + 8, vfmsq_f32(x, y, x)); vst1q_f32(o + 12, vdivq_f32(x, y));
  vst1q_f32(o + 16, vmaxq_f32(x, y)); vst1q_f32(o + 20, vminnmq_f32(x, y)); vst1q_f32(o + 24, vabdq_f32(x, y)); vst1q_f32(o + 28, vpaddq_f32(x, y));
  vst1q_f32(o + 32, vsqrtq_f32(vabsq_f32(x))); vst1q_f32(o + 36, vnegq_f32(x)); vst1q_f32(o + 40, vcvtq_f32_s32(vcvtq_s32_f32(x))); vst1q_f32(o + 44, vcvtq_f32_u32(vcvtq_u32_f32(y)));
  vst1q_u32((uint32_t *)o + 48, vcgeq_f32(x, y)); vst1q_u32((uint32_t *)o + 52, vcgtq_f32(x, y)); vst1q_u32((uint32_t *)o + 56, vceqq_f32(x, y));
  o[60] = vmaxvq_f32(x); o[61] = vminvq_f32(y); o[62] = vmaxnmvq_f32(x); o[63] = vminnmvq_f32(y); o[64] = vpadds_f32(vget_low_f32(x)); o[65] = vpmaxs_f32(vget_low_f32(y)); o[66] = vmuls_laneq_f32(a[9], x, 3);
  float32x2_t h = vget_high_f32(x); o[67] = vget_lane_f32(vmul_lane_f32(h, vget_low_f32(y), 1), 0); o[68] = vfmas_laneq_f32(a[1], b[2], y, 1);
  float64x2_t dx = vld1q_f64(ad), dy = vld1q_f64(ad + 2);
  vst1q_f64(od, vfmaq_laneq_f64(dx, dy, dx, 1)); vst1q_f64(od + 2, vpaddq_f64(dx, dy)); od[4] = vpaddd_f64(dx); od[5] = vmaxnmvq_f64(dy);
  vst1q_f64(od + 6, vcvtq_f64_s64(vcvtq_s64_f64(dy))); vst1q_f64(od + 8, vmulq_laneq_f64(dx, dy, 0)); od[10] = vabdd_f64(ad[0], ad[3]);
  int64x2_t ix = vcvtq_s64_f64(dx); od[11] = (double)vaddvq_s64(ix); od[12] = (double)vgetq_lane_s64(vshlq_n_s64(ix, 3), 1) + (double)vshrd_n_s64(vgetq_lane_s64(ix, 0), 2);
  uint64x2_t u = vcgtq_s64(ix, vdupq_n_s64(1)); od[13] = (double)vgetq_lane_u64(u, 0) + (double)vaddd_u64(vgetq_lane_u64(vsubq_u64(u, vdupq_n_u64(3)), 1), 1);
  od[14] = (double)vcvtd_s64_f64(ad[1]) + (double)vcvts_s32_f32(a[3]) + vcvts_f32_u32((uint32_t)b[1]);
}
N int slb_n4(uint32_t *o, int32_t k, uint64_t g) {
  uint32x4_t v = vdupq_n_u32((uint32_t)k); v = vsetq_lane_u32((uint32_t)g, v, 2); uint64x2_t w = vdupq_n_u64(g); w = vsetq_lane_u64(77, w, 0);
  uint32x4_t s = vorrq_u32(v, vdupq_n_u32(0x00ff0000)); s = vbicq_u32(s, vdupq_n_u32(0x0000ff00)); s = vmvnq_u32(s); uint16x8_t m = vdupq_n_u16(0xff00);
  vst1q_u32(o, v); vst1q_u64((uint64_t *)(o + 4), w); vst1q_u32(o + 8, s); vst1q_u16((uint16_t *)(o + 12), vorrq_u16(m, vdupq_n_u16(0x34)));
  int8x16_t b = vreinterpretq_s8_u32(v); o[16] = (uint32_t)vgetq_lane_s8(b, 9); o[17] = vgetq_lane_u16(vreinterpretq_u16_u32(v), 5); int64_t sm = vgetq_lane_s16(vreinterpretq_s16_u32(v), 1);
  uint32x4_t c = vcopyq_laneq_u32(v, 0, s, 3); vst1q_u32(o + 18, c); o[22] = vdups_laneq_u32(s, 1); o[23] = vgetq_lane_u8(vcntq_u8(vreinterpretq_u8_u32(s)), 3);
  return (int)sm + (int)vgetq_lane_u64(w, 1);
}
static uint64_t H = 1469598103934665603ull;
static void hb(const void *p, size_t n) { const uint8_t *b = p; for (size_t i = 0; i < n; i++) { H ^= b[i]; H *= 1099511628211ull; } }
int main(void) {
  static uint8_t A[4096], B[4096], O[8192]; static float F[1024], G[1024], FO[1024]; static double D[512], DO[512];
  uint32_t x = 12345; for (int i = 0; i < 4096; i++) { x = x * 1103515245 + 12345; A[i] = x >> 16; B[i] = x >> 8; }
  for (int i = 0; i < 1024; i++) { F[i] = (float)((int)(A[i] * 7) - 900) / 13.0f; G[i] = (float)((int)B[i] - 120) / 7.0f + (i % 9 == 0 ? 0 : 0.5f); }
  for (int i = 0; i < 512; i++) D[i] = (double)((int)(A[i] ^ B[i]) - 128) / 3.0;
  for (int n = 0; n < 70; n += (n < 20 ? 1 : 7)) {
    memset(O, 0, sizeof O);
    uint32_t r = slb_v_sum((uint32_t *)A, n); hb(&r, 4);
    slb_v_xor(O, A, B, n); slb_v_add16((uint16_t *)(O + 512), (uint16_t *)A, (uint16_t *)B, n); float f = slb_v_dot(F, G, n); hb(&f, 4);
    slb_v_scale(FO, F, 1.75f, n); hb(FO, n * 4); r = slb_v_count(A, n, 7); hb(&r, 4); memcpy(O + 1024, A, 80); slb_v_upper((char *)O + 1024, n);
    r = n ? slb_v_max((int32_t *)A, n) : 0; hb(&r, 4); slb_v_widen((uint32_t *)(O + 1200), A, n); slb_v_narrow(O + 1600, (uint32_t *)B, n);
    slb_v_i2f((float *)(O + 1700), (int32_t *)A, n); slb_v_f2i((int32_t *)(O + 2000), G, n); slb_v_rev(O + 2300, A, n);
    uint64_t q = slb_v_sum64((uint64_t *)B, n); hb(&q, 8); slb_v_clamp((int16_t *)(O + 2400), (int32_t *)B, n); slb_v_fill((uint32_t *)(O + 2600), 0xabcdu, n);
    slb_v_abs((int32_t *)(O + 2900), (int32_t *)A, n); slb_v_mix((uint32_t *)(O + 3200), (uint32_t *)B, n); double d = slb_v_dsum(D, n); hb(&d, 8);
    slb_v_interleave(O + 3500, A, B, n); slb_v_lut(O + 3700, B, n); int s = slb_v_mulsum((int16_t *)A, (int16_t *)B, n); hb(&s, 4);
    hb(O, 4096);
  }
  printf("auto %016llx\n", (unsigned long long)H);
  for (int k = 0; k < 40; k++) {
    memset(O, 0, sizeof O); memset(FO, 0, sizeof FO); memset(DO, 0, sizeof DO);
    slb_n1(O, A + k * 17, B + k * 31); hb(O, 400);
    slb_n2((int16_t *)O, (int16_t *)(A + k * 64), (int16_t *)(B + k * 64)); hb(O, 640);
    slb_n3(FO, F + k * 9, G + k * 7, DO, D + k * 5); hb(FO, 69 * 4); hb(DO, 15 * 8);
    memset(O, 0, 128); int t = slb_n4((uint32_t *)O, (int32_t)(A[k] * 977 - 30000), ((uint64_t)B[k] << 40) | A[k + 3]); hb(O, 96); hb(&t, 4);
  }
  printf("neon %016llx\n", (unsigned long long)H);
  return 0;
}
