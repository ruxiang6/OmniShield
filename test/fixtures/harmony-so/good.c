// 干净样本：只导出模块注册入口，内部函数隐藏；带长度检查的拷贝
#include <string.h>
#include <stdio.h>
static int pin_ok(const char *a, const char *b) { char t[32]; strncpy(t, a, sizeof t - 1); t[31] = 0; return memcmp(t, b, strlen(b)) == 0; }
__attribute__((visibility("default"))) int RegisterEntryModule(const char *a, char *o, unsigned n) { snprintf(o, n, "%d", pin_ok(a, "x")); return 0; }
