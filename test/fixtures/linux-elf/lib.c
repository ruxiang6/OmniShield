// Linux 共享库样本：导出函数 + 常量字符串
#include <stdint.h>
static const char KEY[] = "LINUX-SO-SECRET-KEY-91ab";
__attribute__((visibility("default"))) uint32_t slb_lib_hash(const char *s) { uint32_t h = 2166136261u; for (; *s; s++) h = (h ^ (uint8_t)*s) * 16777619u; for (const char *p = KEY; *p; p++) h ^= (uint8_t)*p << ((p - KEY) % 24); return h; }
