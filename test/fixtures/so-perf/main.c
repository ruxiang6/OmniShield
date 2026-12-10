// SO 性能测试驱动：dlopen 计时（含加壳库的解密）+ 各函数多次调用计时，输出 JSON
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <time.h>
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e3 + t.tv_nsec / 1e6; }
int main(int argc, char **argv) {
  double t0 = now();
  void *h = dlopen(argv[1], RTLD_NOW);
  double tl = now() - t0;
  if (!h) { printf("{\"err\":\"%s\"}\n", dlerror()); return 1; }
  uint32_t (*crc)(const uint8_t *, size_t) = dlsym(h, "bench_crc");
  int (*srt)(int *, int) = dlsym(h, "bench_sort");
  double (*mat)(const double *, const double *, double *, int) = dlsym(h, "bench_mat");
  long (*fib)(int) = dlsym(h, "bench_fib");
  size_t (*str)(char *, size_t) = dlsym(h, "bench_str");
  size_t N = 1 << 20; uint8_t *buf = malloc(N); for (size_t i = 0; i < N; i++) buf[i] = (uint8_t)(i * 2654435761u >> 13);
  int M = 200000; int *arr = malloc(M * sizeof(int));
  int D = 96; double *a = malloc(D * D * 8), *b = malloc(D * D * 8), *c = malloc(D * D * 8); for (int i = 0; i < D * D; i++) { a[i] = (i % 17) * 0.5; b[i] = (i % 13) * 0.25; }
  char *s = malloc(N + 1); for (size_t i = 0; i < N; i++) s[i] = (i % 7 == 0) ? ' ' : 'a' + (char)(i % 26); s[N] = 0;
  double r[5]; uint64_t chk = 0; double t;
  t = now(); for (int k = 0; k < 20; k++) chk += crc(buf, N); r[0] = now() - t;
  t = now(); for (int k = 0; k < 10; k++) { for (int i = 0; i < M; i++) arr[i] = (int)((i * 1103515245u + k) >> 7); chk += srt(arr, M); } r[1] = now() - t;
  t = now(); for (int k = 0; k < 10; k++) chk += (uint64_t)mat(a, b, c, D); r[2] = now() - t;
  t = now(); chk += fib(30); r[3] = now() - t;
  t = now(); for (int k = 0; k < 20; k++) { for (size_t i = 0; i < N; i++) s[i] = (i % 7 == 0) ? ' ' : 'a' + (char)(i % 26); chk += str(s, N); } r[4] = now() - t;
  printf("{\"load\":%.3f,\"crc\":%.2f,\"sort\":%.2f,\"mat\":%.2f,\"fib\":%.2f,\"str\":%.2f,\"chk\":%llu}\n", tl, r[0], r[1], r[2], r[3], r[4], (unsigned long long)chk);
  return 0;
}
