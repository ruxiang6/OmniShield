// 鸿蒙安装包模式 SO 虚拟化测试（test/harmony-pkgmode.mjs）：导出的核心算法函数（发布包的 .so 只保留导出符号，SO 虚拟化按名选它们）
#include <cstdint>
#include <cstddef>

#define EXPORT extern "C" __attribute__((visibility("default"), noinline))

// 手续费：分段费率、取整、上下限（循环 + 分支 + 乘除 + 64 位运算）
EXPORT int64_t slb_fee(int64_t cents, int32_t rate) {
  static const int64_t tiers[] = {10000, 100000, 1000000, 10000000};
  int64_t fee = 0, rest = cents, prev = 0;
  for (int i = 0; i < 4 && rest > 0; i++) {
    int64_t span = tiers[i] - prev;
    int64_t take = rest < span ? rest : span;
    fee += take * (rate - i * 5) / 10000;
    rest -= take;
    prev = tiers[i];
  }
  if (rest > 0) fee += rest * (rate / 4) / 10000;
  if (fee < 1) fee = 1;
  if (fee > 500000) fee = 500000;
  return fee;
}

// 校验码：逐字节混合 + 移位旋转 + switch（跳转表）
EXPORT uint32_t slb_mac(const char *p, size_t n) {
  uint32_t h = 0x811c9dc5u, k = 0x9e3779b9u;
  for (size_t i = 0; i < n; i++) {
    uint8_t c = (uint8_t)p[i];
    switch (c % 5) {
      case 0: h ^= c; h *= 16777619u; break;
      case 1: h += (uint32_t)c << 3; h = (h << 7) | (h >> 25); break;
      case 2: h ^= k; k = k * 2654435761u + c; break;
      case 3: h = h * 31u + c; break;
      default: h -= c ^ (h >> 11); break;
    }
  }
  h ^= h >> 16;
  h *= 0x85ebca6bu;
  h ^= h >> 13;
  return h;
}
