// x86_64 函数虚拟化自检（Rosetta 运行）：自动向量化循环 + SSE / SSSE3 / SSE4.1 / SSE4.2 内建函数，输出哈希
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
#include <stdio.h>
#include <immintrin.h>
int g_seed = 1;
#define N EXP
N void slb_s1(uint8_t *o, const uint8_t *a, const uint8_t *b) {
  __m128i x = _mm_loadu_si128((const __m128i *)a), y = _mm_loadu_si128((const __m128i *)b);
  __m128i r[24] = { _mm_add_epi8(x, y), _mm_subs_epu8(x, y), _mm_adds_epi16(x, y), _mm_avg_epu8(x, y), _mm_min_epu8(x, y), _mm_max_epi16(x, y), _mm_cmpeq_epi8(x, y), _mm_cmpgt_epi32(x, y),
    _mm_unpacklo_epi8(x, y), _mm_unpackhi_epi16(x, y), _mm_unpacklo_epi64(x, y), _mm_packs_epi16(x, y), _mm_packus_epi16(x, y), _mm_shuffle_epi32(x, 0x1b), _mm_shufflelo_epi16(x, 0x93), _mm_shufflehi_epi16(y, 0x39),
    _mm_srli_epi16(x, 3), _mm_slli_epi32(y, 7), _mm_srai_epi16(x, 2), _mm_srli_si128(x, 5), _mm_slli_si128(y, 3), _mm_mullo_epi16(x, y), _mm_mulhi_epu16(x, y), _mm_madd_epi16(x, y) };
  for (int i = 0; i < 24; i++) _mm_storeu_si128((__m128i *)(o + 16 * i), r[i]);
  __m128i r2[16] = { _mm_shuffle_epi8(x, _mm_and_si128(y, _mm_set1_epi8(15))), _mm_alignr_epi8(x, y, 7), _mm_abs_epi16(x), _mm_hadd_epi32(x, y), _mm_maddubs_epi16(x, y), _mm_sign_epi8(x, y),
    _mm_min_epi32(x, y), _mm_max_epu16(x, y), _mm_mullo_epi32(x, y), _mm_cvtepu8_epi32(x), _mm_cvtepi16_epi64(y), _mm_blend_epi16(x, y, 0xa5), _mm_blendv_epi8(x, y, _mm_cmpgt_epi8(x, y)), _mm_packus_epi32(x, y),
    _mm_insert_epi32(x, _mm_extract_epi8(y, 9), 2), _mm_cmpgt_epi64(x, y) };
  for (int i = 0; i < 16; i++) _mm_storeu_si128((__m128i *)(o + 384 + 16 * i), r2[i]);
  *(int *)(o + 640) = _mm_movemask_epi8(_mm_cmpeq_epi8(x, y)) + _mm_extract_epi16(x, 5) + _mm_testz_si128(x, y) * 1000 + _mm_testc_si128(x, y) * 7;
  *(uint64_t *)(o + 644) = (uint64_t)_mm_cvtsi128_si64(_mm_sad_epu8(x, y)) + _mm_extract_epi64(y, 1);
  _mm_storeu_si128((__m128i *)(o + 652), _mm_insert_epi64(_mm_cvtsi32_si128(_mm_cvtsi128_si32(x)), (long long)a[3] << 40, 1));
}
N void slb_s2(float *o, const float *a, const float *b, double *od, const double *ad) {
  __m128 x = _mm_loadu_ps(a), y = _mm_loadu_ps(b);
  __m128 r[20] = { _mm_add_ps(x, y), _mm_mul_ps(x, y), _mm_div_ps(x, y), _mm_min_ps(x, y), _mm_max_ps(x, y), _mm_sqrt_ps(_mm_andnot_ps(_mm_set1_ps(-0.0f), x)), _mm_cmplt_ps(x, y), _mm_cmpunord_ps(x, _mm_div_ps(x, _mm_setzero_ps())),
    _mm_shuffle_ps(x, y, 0x4e), _mm_unpacklo_ps(x, y), _mm_movehl_ps(x, y), _mm_movelh_ps(x, y), _mm_add_ss(x, y), _mm_sqrt_ss(_mm_mul_ss(x, x)), _mm_hadd_ps(x, y), _mm_addsub_ps(x, y),
    _mm_round_ps(x, _MM_FROUND_TO_NEAREST_INT | _MM_FROUND_NO_EXC), _mm_floor_ps(y), _mm_blend_ps(x, y, 5), _mm_insert_ps(x, y, 0x9c) };
  for (int i = 0; i < 20; i++) _mm_storeu_ps(o + 4 * i, r[i]);
  o[80] = _mm_cvtss_f32(_mm_dp_ps(x, y, 0xf1)) * 0 + (float)_mm_movemask_ps(_mm_cmpge_ps(x, y)) + (float)_mm_cvtss_si32(x) + (float)_mm_cvttss_si64(y) + (float)_mm_extract_ps(x, 2) * 0;
  __m128d dx = _mm_loadu_pd(ad), dy = _mm_loadu_pd(ad + 2);
  __m128d rd[10] = { _mm_add_pd(dx, dy), _mm_mul_sd(dx, dy), _mm_div_pd(dx, dy), _mm_max_sd(dx, dy), _mm_sqrt_pd(_mm_mul_pd(dx, dx)), _mm_unpackhi_pd(dx, dy), _mm_shuffle_pd(dx, dy, 1), _mm_cvtps_pd(x), _mm_cvtepi32_pd(_mm_cvttpd_epi32(dy)), _mm_round_sd(dx, dy, _MM_FROUND_TO_ZERO) };
  for (int i = 0; i < 10; i++) _mm_storeu_pd(od + 2 * i, rd[i]);
  od[20] = (double)_mm_cvtsd_si64(dx) + (double)_mm_cvttsd_si32(dy) + _mm_cvtsd_f64(_mm_cvtsi64_sd(dx, (long long)ad[1] * 3)) + (double)_mm_comilt_sd(dx, dy) + (double)_mm_ucomieq_sd(dx, dx) + (double)_mm_movemask_pd(_mm_cmpneq_pd(dx, dy));
  od[21] = _mm_cvtss_f32(_mm_cvtsd_ss(x, dy)) + (double)_mm_cvtss_f32(_mm_rcp_ss(_mm_set_ss(4.0f))) * 0;
}
static uint64_t H = 1469598103934665603ull;
static void hb(const void *p, size_t n) { const uint8_t *b = p; for (size_t i = 0; i < n; i++) { H ^= b[i]; H *= 1099511628211ull; } }
int main(void) {
  static uint8_t A[4096], B[4096], O[8192]; static float F[1024], G[1024], FO[1024]; static double D[512], DO[512];
  uint32_t x = 12345 * g_seed; for (int i = 0; i < 4096; i++) { x = x * 1103515245 + 12345; A[i] = x >> 16; B[i] = x >> 8; }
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
    slb_s1(O, A + k * 17, B + k * 31); hb(O, 668);
    slb_s2(FO, F + k * 9, G + k * 7, DO, D + k * 5); hb(FO, 81 * 4); hb(DO, 22 * 8);
  }
  printf("sse %016llx\n", (unsigned long long)H);
  return 0;
}
