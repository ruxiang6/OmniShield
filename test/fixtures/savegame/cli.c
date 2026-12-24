/* 存档 SDK 测试用命令行（C 版）：cli <目录> <应用密钥hex> <设备标识> <镜像文件> write <槽位> <数据hex> | read <槽位>；环境变量 SLB_MIN=n 模拟服务端计数器 */
#define SLB_SAVE_IMPLEMENTATION
#include "slb_save.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static uint64_t g_min;
static uint64_t cmin(void *c, const char *s) { (void)c; (void)s; return g_min; }
static void ccommit(void *c, const char *s, uint64_t n) { (void)c; printf("COMMIT %s %llu\n", s, (unsigned long long)n); }
static void unhex(const char *h, uint8_t *o, size_t *n) { size_t l = strlen(h) / 2; for (size_t i = 0; i < l; i++) { unsigned v; sscanf(h + i * 2, "%2x", &v); o[i] = (uint8_t)v; } *n = l; }
int main(int argc, char **argv) {
  if (argc < 7) return 2;
  static uint8_t key[64], data[1 << 20];
  size_t kl, dl = 0;
  unhex(argv[2], key, &kl);
  slb_save_store st;
  slb_save_open(&st, argv[1], key, kl, argv[3]);
  if (strcmp(argv[4], "-")) slb_save_set_mirror(&st, argv[4]);
  if (getenv("SLB_MIN")) { g_min = strtoull(getenv("SLB_MIN"), 0, 10); slb_save_set_counter_source(&st, cmin, ccommit, 0); }
  if (!strcmp(argv[5], "write")) {
    if (argc > 7) unhex(argv[7], data, &dl);
    printf("STATUS %s\n", slb_save_status_name(slb_save_write(&st, argv[6], data, dl)));
  } else {
    uint8_t *o; size_t n;
    int s = slb_save_read(&st, argv[6], &o, &n);
    printf("STATUS %s ", slb_save_status_name(s));
    for (size_t i = 0; i < n; i++) printf("%02x", o[i]);
    printf("\n");
    free(o);
  }
  return 0;
}
