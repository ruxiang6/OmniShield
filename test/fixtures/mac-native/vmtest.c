// macOS arm64 函数虚拟化自检：递归、64 位运算、跳转表、函数指针、浮点、可变参数、libc 调用、全局变量
#include <stdio.h>
#include <string.h>
#include <stdint.h>
int g_counter = 7;
static char g_buf[64];
__attribute__((noinline)) long long slb_fib(int n) { return n < 2 ? n : slb_fib(n - 1) + slb_fib(n - 2); }
__attribute__((noinline)) uint64_t slb_mix(uint64_t a, uint32_t b, int32_t c) {
  uint64_t r = a * 0x9E3779B97F4A7C15ull ^ (a >> 13) ^ ((uint64_t)b << 7);
  r += (uint64_t)(c / 3) + (uint64_t)(c % 7) + __builtin_popcountll(a);
  r += (uint64_t)((unsigned __int128)a * b >> 64);
  return (r << 9) | (r >> 55);
}
__attribute__((noinline)) const char *slb_name(int k) {
  switch (k) { case 0: return "zero"; case 1: return "one"; case 2: return "two"; case 3: return "three"; case 4: return "four"; case 5: return "five"; case 6: return "six"; default: return "many"; }
}
static int add(int a, int b) { return a + b; }
static int mul(int a, int b) { return a * b; }
__attribute__((noinline)) int slb_apply(int k, int a, int b) { int (*volatile f)(int, int) = k ? mul : add; return f(a, b) + g_counter++; }
__attribute__((noinline)) double slb_fp(double x, float y, int n) {
  double s = 0; for (int i = 1; i <= n; i++) s += x / i - (double)y * i;
  return s * 0.5 + (s > 0 ? 1.25 : -1.25);
}
__attribute__((noinline)) const char *slb_fmt(int v, double d) { snprintf(g_buf, sizeof g_buf, "v=%d d=%.3f len=%zu", v, d, strlen("abcdef")); return g_buf; }
int main(void) {
  printf("VM_OK %lld %llu %s%s %d %d %.4f %s %d\n", slb_fib(22), (unsigned long long)slb_mix(0x123456789abcdefull, 77, -12345), slb_name(3), slb_name(9), slb_apply(0, 6, 7), slb_apply(1, 6, 7), slb_fp(2.5, 1.25f, 9), slb_fmt(42, 3.14159), g_counter);
  return 0;
}
