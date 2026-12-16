// 测试辅助（test/android-memdump.mjs）：按 /proc/<pid>/maps 导出进程可读的应用内存（系统分区映射除外），
// 每段写成 <起始地址>.bin。用 pread 按地址直接读 /proc/<pid>/mem（设备上的 dd 跳过时会从地址 0 逐段读而报错）。
// 用法（root）：memdump <pid> <输出目录>
#define _FILE_OFFSET_BITS 64
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
  if (argc < 3) return 2;
  char path[64];
  snprintf(path, sizeof path, "/proc/%s/maps", argv[1]);
  FILE *m = fopen(path, "r");
  snprintf(path, sizeof path, "/proc/%s/mem", argv[1]);
  int mem = open(path, O_RDONLY);
  if (!m || mem < 0) return 1;
  char line[1024];
  long long total = 0;
  int regions = 0;
  static char buf[1 << 20];
  while (fgets(line, sizeof line, m)) {
    unsigned long long s, e;
    char perm[8];
    if (sscanf(line, "%llx-%llx %7s", &s, &e, perm) != 3 || perm[0] != 'r') continue;
    if (strstr(line, " /system/") || strstr(line, " /apex/") || strstr(line, " /vendor/") || strstr(line, " /product/") || strstr(line, "[vvar]") || strstr(line, "[vectors]")) continue;
    if (e - s > (256ull << 20)) continue;
    char out[512];
    snprintf(out, sizeof out, "%s/%llx.bin", argv[2], s);
    FILE *o = fopen(out, "wb");
    if (!o) continue;
    for (unsigned long long a = s; a < e;) {
      size_t n = (e - a) < sizeof buf ? (size_t)(e - a) : sizeof buf;
      ssize_t r = pread(mem, buf, n, (off_t)a);
      if (r <= 0) break;
      fwrite(buf, 1, (size_t)r, o);
      total += r;
      a += (unsigned long long)r;
    }
    fclose(o);
    regions++;
  }
  printf("%d %lld\n", regions, total);
  return 0;
}
