/*
 * 测试用变速器（只用于 test/android-speed.mjs）：经 wrap.<包名> 属性 LD_PRELOAD 进应用进程，时间按 2 倍速流逝。
 * 真实时间经 syscall() 直接读内核，不经过被接管的函数。三个变体（编译时选）：
 *   默认        符号接管（interpose）libc 的 clock_gettime / gettimeofday，所有时钟加速
 *   -DMONO_ONLY 同上，但只加速 CLOCK_MONOTONIC（游戏引擎帧计时用的时钟；墙上时间不变）
 *   -DINLINE    不导出符号，加载时直接改写 libc 里 clock_gettime / gettimeofday 的函数头跳到这里（GG 修改器式 inline hook）
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define SPEED 2
static long long base[16];
static int have[16];

static long long real_ns(clockid_t id) {
  struct timespec t;
  syscall(SYS_clock_gettime, id, &t);
  return (long long)t.tv_sec * 1000000000LL + t.tv_nsec;
}
static long long fake_ns(clockid_t id) {
  long long now = real_ns(id);
#ifdef MONO_ONLY
  if (id != CLOCK_MONOTONIC) return now;
#endif
  int i = (unsigned)id < 16 ? (int)id : 15;
  if (!have[i]) { base[i] = now; have[i] = 1; }
  return base[i] + (now - base[i]) * SPEED;
}

#ifdef INLINE
#define VIS static __attribute__((used))
#define F_CGT fake_clock_gettime
#define F_GTOD fake_gettimeofday
#else
#define VIS __attribute__((visibility("default")))
#define F_CGT clock_gettime
#define F_GTOD gettimeofday
#endif

VIS int F_CGT(clockid_t id, struct timespec *ts) {
  long long n = fake_ns(id);
  ts->tv_sec = n / 1000000000LL;
  ts->tv_nsec = n % 1000000000LL;
  return 0;
}
VIS int F_GTOD(struct timeval *tv, struct timezone *tz) {
  long long n = fake_ns(CLOCK_REALTIME);
  if (tv) { tv->tv_sec = n / 1000000000LL; tv->tv_usec = (n % 1000000000LL) / 1000; }
  return 0;
}

#ifdef INLINE
/* arm64：LDR X16, #8; BR X16; .quad 目标 —— 16 字节。经 /proc/self/mem 写只读代码页（与外挂经 /proc/<pid>/mem 改写同理） */
static void patch(void *fn, void *to) {
  if (!fn) return;
  uint32_t code[4] = {0x58000050 /* ldr x16, #8 */, 0xd61f0200 /* br x16 */, 0, 0};
  uint64_t t = (uint64_t)to;
  code[2] = (uint32_t)t;
  code[3] = (uint32_t)(t >> 32);
  int fd = open("/proc/self/mem", O_RDWR);
  if (fd < 0) return;
  pwrite64(fd, code, 16, (off64_t)(uintptr_t)fn);
  close(fd);
  __builtin___clear_cache((char *)fn, (char *)fn + 16);
}
__attribute__((constructor)) static void init(void) {
  void *h = dlopen("libc.so", RTLD_NOW | RTLD_NOLOAD);
  if (!h) return;
  patch(dlsym(h, "clock_gettime"), (void *)fake_clock_gettime);
  patch(dlsym(h, "gettimeofday"), (void *)fake_gettimeofday);
}
#endif
