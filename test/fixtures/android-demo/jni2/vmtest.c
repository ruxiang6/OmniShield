// SO 虚拟化（BK-012）自检：覆盖整数 / 位域 / 128 位乘 / 跳转表 / 函数指针 / 递归 / libc 调用 / 浮点 / 栈参数 / 结构体返回 / 原子操作 / 栈保护
#include <jni.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdatomic.h>

#define EXP __attribute__((visibility("default"), noinline))

EXP int64_t slb_vm_int(int64_t a, int64_t b, uint32_t c, int32_t d) {
  int64_t r = a * 31 + b / 7 - (b % 5);
  uint64_t u = (uint64_t)a;
  r ^= (int64_t)(u >> 3) ^ (a >> 2) ^ (int64_t)((uint64_t)c << 17);
  r += (int64_t)(c / 3u) + (int64_t)(c % 1000u) + d / -3 + d % 7;
  r += (int64_t)__builtin_clzll(u | 1) + __builtin_popcount(c) + (int64_t)__builtin_bswap32(c);
  r += (int64_t)((unsigned __int128)u * 0x9E3779B97F4A7C15ull >> 64);
  r += (int64_t)(((__int128)a * b) >> 64);
  r += a > b ? 11 : 13;
  r += (c & 0x80000000u) ? 1 : 2;
  r += (int64_t)(int16_t)(uint16_t)c + (int64_t)(int8_t)d;
  r = (r << 7) | (int64_t)((uint64_t)r >> 57);
  return r;
}

struct bits { unsigned a : 3, b : 9, c : 13; int d : 7; };
EXP uint32_t slb_vm_bits(uint32_t x) {
  struct bits s;
  memset(&s, 0, sizeof s);
  s.a = x; s.b = x >> 3; s.c = x * 7; s.d = (int)x;
  uint32_t r = s.a + s.b * 3u + s.c * 5u + (uint32_t)(s.d * 11);
  r ^= (x >> 5) & 0x3ff;
  r |= (x & 0xf0) << 20;
  return r;
}

EXP const char *slb_vm_switch(int k) {
  switch (k) {
    case 0: return "zero";
    case 1: return "one";
    case 2: return "two";
    case 3: return "three";
    case 4: return "four";
    case 5: return "five";
    case 6: return "six";
    case 7: return "seven";
    case 8: return "eight";
    default: return "many";
  }
}

typedef int (*binop)(int, int);
static int op_add(int a, int b) { return a + b; }
static int op_mul(int a, int b) { return a * b; }
static int op_sub(int a, int b) { return a - b; }
EXP int slb_vm_fptr(int k, int a, int b) {
  static binop const ops[3] = {op_add, op_mul, op_sub};
  volatile binop f = ops[k % 3];
  return f(a, b);
}

EXP int64_t slb_vm_fib(int n) { return n < 2 ? n : slb_vm_fib(n - 1) + slb_vm_fib(n - 2); }

EXP double slb_vm_fp(double x, float y, int n) {
  double s = 0;
  for (int i = 1; i <= n; i++) s += x / i - (double)y * i + (i & 1 ? 0.5 : -0.25);
  float f = (float)s * y + 1.5f;
  s = s * 1e-3 + f;
  s = s < 0 ? -s : s;
  s = __builtin_sqrt(s) + __builtin_fma(x, 2.0, 0.125);
  int64_t t = (int64_t)(s * 1000);
  uint32_t u = (uint32_t)(f > 0 ? f : -f);
  return (double)t / 1000.0 + (double)u + (x > y ? 1.0 : 2.0);
}

EXP int64_t slb_vm_many(int a, int b, int c, int d, int e, int f, int g, int h, int i, int64_t j, double k, double l) {
  return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * h + 9 * i + 10 * j + (int64_t)(k * 100) + (int64_t)(l * 1000);
}

struct big { int64_t a, b, c, d; };
EXP struct big slb_vm_struct(int64_t x) {
  struct big r = {x, x * 2, x * 3, slb_vm_many(1, 2, 3, 4, 5, 6, 7, 8, 9, x, 0.5, 0.25)};
  return r;
}

static atomic_int g_counter;
EXP int slb_vm_atomic(int n) {
  for (int i = 0; i < n; i++) atomic_fetch_add_explicit(&g_counter, 2, memory_order_acq_rel);
  int expect = atomic_load(&g_counter);
  atomic_compare_exchange_strong(&g_counter, &expect, expect + 100);
  return atomic_load(&g_counter);
}

EXP void slb_vm_buf(char *out, size_t n, const char *in) {
  char tmp[96];
  size_t len = strlen(in);
  for (size_t i = 0; i < len && i < sizeof tmp - 1; i++) tmp[i] = (char)(in[i] ^ 0x20);
  tmp[len < sizeof tmp - 1 ? len : sizeof tmp - 1] = 0;
  snprintf(out, n, "%s/%zu/%.3f/%d", tmp, len, 3.14159 * (double)len, (int)(len * 7));
}

EXP uint32_t slb_vm_hash(const uint8_t *p, size_t n) {
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 16777619u; }
  uint64_t w = 0;
  memcpy(&w, p, n < 8 ? n : 8);
  return h ^ (uint32_t)(w >> 13) ^ (uint32_t)w;
}

JNIEXPORT jstring JNICALL Java_com_example_shielddemo_MainActivity_soVmTest(JNIEnv *env, jclass cls) {
  char out[512], buf[128];
  struct big s = slb_vm_struct(12345);
  slb_vm_buf(buf, sizeof buf, "Hello-VM");
  int n = snprintf(out, sizeof out, "%lld;%u;%s%s%s;%d;%d;%lld;%.6f;%lld;%lld,%lld,%lld,%lld;%d;%s;%08x",
                   (long long)slb_vm_int(-123456789012345LL, 987654321, 0xdeadbeefu, -77), slb_vm_bits(0x12345678u),
                   slb_vm_switch(3), slb_vm_switch(8), slb_vm_switch(42), slb_vm_fptr(1, 6, 7), slb_vm_fptr(5, 9, 4),
                   (long long)slb_vm_fib(20), slb_vm_fp(2.75, 1.25f, 9), (long long)slb_vm_many(1, -2, 3, -4, 5, -6, 7, -8, 9, -10, 1.25, -2.5),
                   (long long)s.a, (long long)s.b, (long long)s.c, (long long)s.d, slb_vm_atomic(5), buf, slb_vm_hash((const uint8_t *)"abcdefghij", 10));
  (void)n;
  return (*env)->NewStringUTF(env, out);
}
