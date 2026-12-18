/* 防模拟执行测试样本：业务签名库（攻击者想把它从安装包里抠出来，放进 unidbg 里直接调用 bank_sign 算签名） */
#include <stdint.h>
static const char SECRET[] = "SO-SECRET-KEY-2026";
__attribute__((visibility("default"))) int bank_sign(const char *in, char *out) {
  uint32_t h = 2166136261u;
  for (const char *p = SECRET; *p; p++) h = (h ^ (uint8_t)*p) * 16777619u;
  for (const char *p = in; *p; p++) h = (h ^ (uint8_t)*p) * 16777619u;
  static const char X[] = "0123456789abcdef";
  for (int i = 0; i < 8; i++) out[i] = X[(h >> (28 - i * 4)) & 15];
  out[8] = 0;
  return 8;
}
