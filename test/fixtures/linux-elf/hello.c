// Linux ELF 加壳校验样本（独立环境，不依赖 libc）：_start → 计算 → write 输出 → exit
#include <stdint.h>
#if defined(__x86_64__)
static long sys3(long n, long a, long b, long c) { long r; __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory"); return r; }
#define NR_WRITE 1
#define NR_EXIT 60
#else
static long sys3(long n, long a, long b, long c) { register long x8 __asm__("x8") = n, x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c; __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory"); return x0; }
#define NR_WRITE 64
#define NR_EXIT 93
#endif
static const char SECRET[] = "LINUX-ELF-SECRET-STRING-7c1e";
__attribute__((noinline)) uint32_t slb_mix(uint32_t x) { for (int i = 0; i < 1000; i++) x = x * 1103515245u + 12345u ^ (x >> 7); return x; }
__attribute__((used)) void slb_main(void) {
  char out[64];
  uint32_t h = slb_mix(42);
  int n = 0;
  for (const char *p = SECRET; *p; p++) h = (h ^ (uint8_t)*p) * 16777619u;
  out[n++] = 'O'; out[n++] = 'K'; out[n++] = ' ';
  for (int i = 7; i >= 0; i--) out[n++] = "0123456789abcdef"[(h >> (i * 4)) & 15];
  out[n++] = '\n';
  sys3(NR_WRITE, 1, (long)out, n);
  sys3(NR_EXIT, 0, 0, 0);
}
#if defined(__x86_64__)
__attribute__((naked)) void _start(void) { __asm__("xor %ebp, %ebp\n and $-16, %rsp\n call slb_main\n hlt\n"); }
#else
__attribute__((naked)) void _start(void) { __asm__("mov x29, #0\n bl slb_main\n brk #0\n"); }
#endif
