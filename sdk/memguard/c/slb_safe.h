/*
 * slb_safe.h：关键数值内存保护（游戏招标 GM-091「关键内存加密 / 隐藏，防搜索定位数值」）——单头文件，C99 / C++11，无依赖。
 *
 * 用法（C++）：
 *   #include "slb_safe.h"
 *   slb::SafeInt gold = 100;          // 金币、血量、分数、体力、倍率……
 *   gold += 50;                       // 运算符照常用
 *   int g = gold;                     // 读取（发现被改即触发回调，返回改前的合法值）
 *   slb::on_tamper([](const char *what) { 上报 / 封号 / 退出; });
 * 用法（C）：slb_i32 v; slb_i32_set(&v, 100); int x = slb_i32_get(&v);
 *
 * 原理：
 *   · 值与每个实例自己的随机密钥异或后存放（每次写入换新密钥）：内存里没有明文，GameGuardian / 八门神器 / Cheat Engine 按数值搜不到；
 *     「改变 / 未改变」模糊搜索也追不上（同一个值每次写入密文都不同）
 *   · 校验：另存「密文 ⊕ 密钥」的打散校验值，密文或密钥被改，读取时校验不符 → 判定内存修改
 *   · 蜜罐：同时存一份明文诱饵（修改器能搜到它）；读取时诱饵与真实值不一致 → 有人改过诱饵 = 正在用修改器 → 触发回调。
 *     真实值不受影响（继续用加密的那份）。可用 SLB_SAFE_NO_HONEYPOT 关掉诱饵
 *   · 回调：slb_safe_on_tamper 注册（C 函数指针）；没注册时默认什么都不做（只把值恢复为改前的合法值）
 *   线程安全：单个对象的读写与普通变量一样需要调用方同步；回调注册是原子的
 */
#ifndef SLB_SAFE_H
#define SLB_SAFE_H
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*slb_tamper_cb)(const char *what);
/* 头文件内的单例（inline static 变量的 C 版本：弱符号） */
#if defined(_MSC_VER)
__declspec(selectany) volatile slb_tamper_cb slb__cb = 0;
__declspec(selectany) volatile uint64_t slb__seed = 0;
#else
__attribute__((weak)) volatile slb_tamper_cb slb__cb = 0;
__attribute__((weak)) volatile uint64_t slb__seed = 0;
#endif

static inline void slb_safe_on_tamper(slb_tamper_cb cb) { slb__cb = cb; }

/* 随机密钥：splitmix64（种子 = 地址 + 时钟 + 计数），不依赖 libc 随机数（避免被 hook 成固定值） */
static inline uint64_t slb__rand(const void *p) {
  uint64_t t;
#if defined(__aarch64__)
  __asm__ volatile("mrs %0, cntvct_el0" : "=r"(t));
#elif defined(__x86_64__) || defined(__i386__)
  uint32_t lo, hi;
  __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
  t = ((uint64_t)hi << 32) | lo;
#else
  t = (uint64_t)(uintptr_t)&t;
#endif
  uint64_t z = (slb__seed += 0x9E3779B97F4A7C15ull) ^ t ^ (uint64_t)(uintptr_t)p;
  z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
  z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
  z ^= z >> 31;
  return z ? z : 0x5DEECE66Dull;
}
static inline uint64_t slb__mix(uint64_t c, uint64_t k) {
  uint64_t z = c * 0xD6E8FEB86659FD93ull ^ (k + 0x632BE59BD9B4E019ull);
  z = (z ^ (z >> 32)) * 0x9E3779B97F4A7C15ull;
  return z ^ (z >> 29);
}
static inline void slb__fire(const char *what) {
  slb_tamper_cb cb = slb__cb;
  if (cb) cb(what);
}

/* 64 位通用存储：所有类型都按 64 位位模式存 */
typedef struct {
  uint64_t c;   /* 密文 */
  uint64_t k;   /* 本实例密钥（每次写入更换） */
  uint64_t h;   /* 校验 */
  uint64_t last; /* 最近一次合法值（密文 ⊕ 另一把密钥），用于被改后恢复 */
  uint64_t lk;
#ifndef SLB_SAFE_NO_HONEYPOT
  uint64_t bait; /* 明文诱饵：给修改器搜的 */
#endif
} slb__box;

static inline void slb__put(slb__box *b, uint64_t v) {
  uint64_t k = slb__rand(b);
  b->k = k;
  b->c = v ^ k;
  b->h = slb__mix(b->c, k);
  b->lk = slb__rand(&b->lk);
  b->last = v ^ b->lk;
#ifndef SLB_SAFE_NO_HONEYPOT
  b->bait = v;
#endif
}
/* 读：校验不符 → 回调 + 恢复为最近一次合法值；诱饵被改 → 回调（真实值不受影响） */
static inline uint64_t slb__get(slb__box *b, const char *what) {
  if (slb__mix(b->c, b->k) != b->h) {
    slb__fire(what);
    uint64_t v = b->last ^ b->lk;
    slb__put(b, v);
    return v;
  }
  uint64_t v = b->c ^ b->k;
#ifndef SLB_SAFE_NO_HONEYPOT
  if (b->bait != v) {
    slb__fire(what);
    b->bait = v;
  }
#endif
  return v;
}

typedef struct { slb__box b; } slb_i32;
typedef struct { slb__box b; } slb_i64;
typedef struct { slb__box b; } slb_f32;
typedef struct { slb__box b; } slb_f64;
static inline void slb_i32_set(slb_i32 *x, int32_t v) { slb__put(&x->b, (uint64_t)(uint32_t)v); }
static inline int32_t slb_i32_get(slb_i32 *x) { return (int32_t)(uint32_t)slb__get(&x->b, "int"); }
static inline void slb_i64_set(slb_i64 *x, int64_t v) { slb__put(&x->b, (uint64_t)v); }
static inline int64_t slb_i64_get(slb_i64 *x) { return (int64_t)slb__get(&x->b, "long"); }
static inline void slb_f32_set(slb_f32 *x, float v) { uint32_t u; memcpy(&u, &v, 4); slb__put(&x->b, u); }
static inline float slb_f32_get(slb_f32 *x) { uint32_t u = (uint32_t)slb__get(&x->b, "float"); float v; memcpy(&v, &u, 4); return v; }
static inline void slb_f64_set(slb_f64 *x, double v) { uint64_t u; memcpy(&u, &v, 8); slb__put(&x->b, u); }
static inline double slb_f64_get(slb_f64 *x) { uint64_t u = slb__get(&x->b, "double"); double v; memcpy(&v, &u, 8); return v; }

#ifdef __cplusplus
}

namespace slb {
inline void on_tamper(slb_tamper_cb cb) { slb_safe_on_tamper(cb); }
template <typename T, typename Box, void (*Set)(Box *, T), T (*Get)(Box *)>
class Safe {
  Box x_;
 public:
  Safe(T v = T()) { Set(&x_, v); }
  Safe(const Safe &o) { Set(&x_, const_cast<Safe &>(o).get()); }
  Safe &operator=(const Safe &o) { Set(&x_, const_cast<Safe &>(o).get()); return *this; }
  Safe &operator=(T v) { Set(&x_, v); return *this; }
  T get() { return Get(&x_); }
  operator T() { return get(); }
  Safe &operator+=(T d) { Set(&x_, get() + d); return *this; }
  Safe &operator-=(T d) { Set(&x_, get() - d); return *this; }
  Safe &operator*=(T d) { Set(&x_, get() * d); return *this; }
  Safe &operator/=(T d) { Set(&x_, get() / d); return *this; }
  Safe &operator++() { Set(&x_, get() + 1); return *this; }
  Safe &operator--() { Set(&x_, get() - 1); return *this; }
  T operator++(int) { T v = get(); Set(&x_, v + 1); return v; }
  T operator--(int) { T v = get(); Set(&x_, v - 1); return v; }
};
typedef Safe<int32_t, slb_i32, slb_i32_set, slb_i32_get> SafeInt;
typedef Safe<int64_t, slb_i64, slb_i64_set, slb_i64_get> SafeLong;
typedef Safe<float, slb_f32, slb_f32_set, slb_f32_get> SafeFloat;
typedef Safe<double, slb_f64, slb_f64_set, slb_f64_get> SafeDouble;
}  // namespace slb
#endif
#endif
