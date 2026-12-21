/* 模拟内存修改器（GameGuardian / 八门神器的「精确数值搜索 + 全部修改」）：root 下读 /proc/<pid>/maps 的可写区域，
 * 经 /proc/<pid>/mem 搜 4 字节对齐的 int；给了新值就把命中处全部改写。输出：HITS <命中数> */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
  if (argc < 3) return 2;
  int pid = atoi(argv[1]);
  int want = atoi(argv[2]);
  int edit = argc > 3;
  int nv = edit ? atoi(argv[3]) : 0;
  char p[64];
  snprintf(p, sizeof(p), "/proc/%d/maps", pid);
  FILE *m = fopen(p, "r");
  snprintf(p, sizeof(p), "/proc/%d/mem", pid);
  int fd = open(p, O_RDWR);
  if (!m || fd < 0) return 3;
  char line[512];
  long hits = 0;
  static char buf[1 << 20];
  while (fgets(line, sizeof(line), m)) {
    unsigned long a, b;
    char perm[8];
    if (sscanf(line, "%lx-%lx %7s", &a, &b, perm) != 3 || perm[0] != 'r' || perm[1] != 'w') continue;
    if (strstr(line, "[vvar]") || strstr(line, "[vsyscall]")) continue;
    /* 与 GameGuardian 默认搜索范围一致：不搜栈（[stack]、线程栈 stack_and_tls）——值被读出使用的瞬间会在栈上留临时明文，修改它不影响存储的值 */
    if (strstr(line, "[stack") || strstr(line, "stack_and_tls")) continue;
    for (unsigned long o = a; o < b; o += sizeof(buf)) {
      size_t n = b - o < sizeof(buf) ? b - o : sizeof(buf);
      ssize_t r = pread(fd, buf, n, (off_t)o);
      if (r <= 0) break;
      for (ssize_t i = 0; i + 4 <= r; i += 4) {
        int v;
        memcpy(&v, buf + i, 4);
        if (v == want) {
          hits++;
          if (edit) pwrite(fd, &nv, 4, (off_t)(o + i));
        }
      }
    }
  }
  printf("HITS %ld\n", hits);
  return 0;
}
