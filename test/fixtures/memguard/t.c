/* 关键数值内存保护：本机单元测试（C / C++ 共用，-DCPP 用 C++ 包装） */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include "slb_safe.h"

static int fired = 0;
static void cb(const char *w) { (void)w; fired++; }
static int contains(const void *p, size_t n, const void *v, size_t vl) {
  for (size_t i = 0; i + vl <= n; i++) if (!memcmp((const char *)p + i, v, vl)) return 1;
  return 0;
}

int main(void) {
  slb_safe_on_tamper(cb);
  int bad = 0;
  /* 1. 正确性：随机运算与明文一致 */
  srand(7);
  slb_i32 a; slb_i64 b; slb_f32 c; slb_f64 d;
  int32_t pa = 0; int64_t pb = 0; float pc = 0; double pd = 0;
  slb_i32_set(&a, 0); slb_i64_set(&b, 0); slb_f32_set(&c, 0); slb_f64_set(&d, 0);
  for (int i = 0; i < 10000; i++) {
    int r = rand() - RAND_MAX / 2;
    pa += r; slb_i32_set(&a, slb_i32_get(&a) + r);
    pb += (int64_t)r * 977; slb_i64_set(&b, slb_i64_get(&b) + (int64_t)r * 977);
    pc += r / 7.0f; slb_f32_set(&c, slb_f32_get(&c) + r / 7.0f);
    pd += r / 3.0; slb_f64_set(&d, slb_f64_get(&d) + r / 3.0);
  }
  if (pa != slb_i32_get(&a) || pb != slb_i64_get(&b) || pc != slb_f32_get(&c) || pd != slb_f64_get(&d)) bad |= 1;
  if (fired) bad |= 2;
  /* 2. 同一个值两次写入，密文不同（模糊搜索追不上） */
  slb_i32 x, y;
  slb_i32_set(&x, 123456789); slb_i32_set(&y, 123456789);
  if (x.b.c == y.b.c) bad |= 4;
  /* 3. 密文里没有明文（诱饵除外）：去掉诱饵字段后整块内存搜不到 */
  int32_t v = 123456789;
  if (contains(&x.b, offsetof(slb__box, bait), &v, 4)) bad |= 8;
  /* 4. 修改器改诱饵：真实值不变，触发回调 */
  x.b.bait = 999;
  if (slb_i32_get(&x) != 123456789 || fired != 1) bad |= 16;
  /* 5. 直接改密文：校验不符，触发回调，恢复为改前的合法值 */
  x.b.c ^= 0x10;
  if (slb_i32_get(&x) != 123456789 || fired != 2) bad |= 32;
  /* 6. 恢复后再正常读写不误报 */
  slb_i32_set(&x, 5);
  if (slb_i32_get(&x) != 5 || fired != 2) bad |= 64;
#ifdef __cplusplus
  slb::SafeInt g = 100;
  g += 50; g++; g -= 1; g *= 2;
  slb::SafeFloat f = 1.5f;
  f *= 2;
  slb::SafeLong L = 1;
  for (int i = 0; i < 40; i++) L *= 2;
  int gi = g;
  if (gi != 300 || (float)f != 3.0f || (int64_t)L != (1LL << 40) || fired != 2) bad |= 128;
#endif
  printf("RESULT %d fired=%d\n", bad, fired);
  return bad;
}
