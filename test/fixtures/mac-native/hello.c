// macOS 原生程序样本：计算 + 输出
#include <stdio.h>
#include <string.h>
static const char SECRET[] = "MAC-NATIVE-SECRET-3f9";
int main(int argc, char **argv) {
  unsigned h = 2166136261u;
  for (const char *p = SECRET; *p; p++) h = (h ^ (unsigned char)*p) * 16777619u;
  printf("MAC_OK %08x args=%d\n", h, argc);
  return 0;
}
