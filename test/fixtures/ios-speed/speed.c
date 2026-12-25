/* 测试用变速器（模拟越狱变速插件）：DYLD 函数替换接管时钟函数，返回 2 倍速的时间。
 * 编译 -DONLY_MACH 时只接管 mach_absolute_time（部分接管的变速器）。 */
#include <mach/mach_time.h>
#include <stdint.h>
#include <sys/time.h>
#include <time.h>
#define DYLD_INTERPOSE(_r, _o) __attribute__((used)) static struct { const void *r; const void *o; } _ip_##_o __attribute__((section("__DATA,__interpose"))) = {(const void *)(unsigned long)&_r, (const void *)(unsigned long)&_o};
static uint64_t bm, bn;
static struct timeval bt;
static uint64_t fast_mach(void) { uint64_t t = mach_absolute_time(); if (!bm) bm = t; return bm + (t - bm) * 2; }
DYLD_INTERPOSE(fast_mach, mach_absolute_time)
#ifndef ONLY_MACH
static uint64_t fast_nsec(clockid_t c) { uint64_t t = clock_gettime_nsec_np(c); if (!bn) bn = t; return bn + (t - bn) * 2; }
static int fast_tod(struct timeval *tv, void *tz) {
  int r = gettimeofday(tv, tz);
  if (!tv) return r;
  if (!bt.tv_sec) bt = *tv;
  double base = bt.tv_sec + bt.tv_usec / 1e6, now = tv->tv_sec + tv->tv_usec / 1e6, f = base + (now - base) * 2;
  tv->tv_sec = (time_t)f;
  tv->tv_usec = (suseconds_t)((f - (double)tv->tv_sec) * 1e6);
  return r;
}
DYLD_INTERPOSE(fast_nsec, clock_gettime_nsec_np)
DYLD_INTERPOSE(fast_tod, gettimeofday)
#endif
