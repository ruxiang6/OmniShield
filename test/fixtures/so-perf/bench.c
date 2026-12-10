// SO 性能测试库：典型计算（CRC32 / 快排 / 矩阵乘 / 递归 / 字符串处理），供 test/so-perf.mjs 比较原版、加壳、加壳 + 函数虚拟化
#include <stdint.h>
#include <stddef.h>
#include <string.h>
__attribute__((visibility("default"))) uint32_t bench_crc(const uint8_t *p, size_t n) {
  uint32_t c = 0xffffffffu;
  for (size_t i = 0; i < n; i++) { c ^= p[i]; for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u))); }
  return ~c;
}
static void qs(int *a, int l, int r) { while (l < r) { int i = l, j = r, p = a[(l + r) >> 1]; while (i <= j) { while (a[i] < p) i++; while (a[j] > p) j--; if (i <= j) { int t = a[i]; a[i] = a[j]; a[j] = t; i++; j--; } } if (j - l < r - i) { qs(a, l, j); l = i; } else { qs(a, i, r); r = j; } } }
__attribute__((visibility("default"))) int bench_sort(int *a, int n) { qs(a, 0, n - 1); return a[n / 2]; }
__attribute__((visibility("default"))) double bench_mat(const double *a, const double *b, double *c, int n) {
  for (int i = 0; i < n; i++) for (int j = 0; j < n; j++) { double s = 0; for (int k = 0; k < n; k++) s += a[i * n + k] * b[k * n + j]; c[i * n + j] = s; }
  return c[n + 1];
}
__attribute__((visibility("default"))) long bench_fib(int n) { return n < 2 ? n : bench_fib(n - 1) + bench_fib(n - 2); }
__attribute__((visibility("default"))) size_t bench_str(char *buf, size_t n) {
  size_t words = 0; int in = 0;
  for (size_t i = 0; i < n; i++) { char ch = buf[i]; if (ch >= 'a' && ch <= 'z') buf[i] = (char)(ch - 32); int w = ch != ' '; if (w && !in) words++; in = w; }
  return words + (size_t)strlen(buf) % 7;
}
