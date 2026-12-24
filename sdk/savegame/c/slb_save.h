/*
 * slb_save.h：本地存档加密与防回滚（游戏招标 GM-074「本地存档加密，防改进度、属性、存档复制回滚」）——单头文件，C99 / C++11，无依赖。
 * 与 Java 版（com.slbshield.save.SaveStore）、Unity / C# 版（SlbSave）格式完全一致，互相能读。
 *
 * 用法：
 *   #define SLB_SAVE_IMPLEMENTATION      // 在一个 .c / .cpp 里定义一次
 *   #include "slb_save.h"
 *   slb_save_store st;
 *   slb_save_open(&st, "/data/data/<包名>/files/saves", app_key, 32, device_id);   // device_id：ANDROID_ID 等设备标识
 *   slb_save_write(&st, "slot1", data, len);                                          // 写存档（原子写：临时文件 + 改名）
 *   uint8_t *out; size_t n; int s = slb_save_read(&st, "slot1", &out, &n);           // 读存档，用完 free(out)
 *   if (s != SLB_SAVE_OK) { 篡改 / 回档 / 换设备拷来的存档：按业务处理 }
 *   slb_save_on_violation(&st, cb, ctx);                                              // 违规回调（篡改 / 回档）
 *
 * 安全性：
 *   · 加密：密钥流第 i 块 = HMAC-SHA256(加密密钥, 随机数 ‖ i)；校验：HMAC-SHA256(校验密钥, 文件头 ‖ 密文)——改任何一个字节都读不出来
 *   · 设备绑定：master = HMAC-SHA256(应用密钥, "slbsave-v1|" ‖ 设备标识)——别的设备上的存档拷过来读不了（防分享改好的存档）
 *   · 槽位绑定：文件头里的槽位标识 = HMAC(校验密钥, "slot|" ‖ 存档名) 前 8 字节——把 A 槽的存档改名成 B 槽会被识别
 *   · 防回滚：每次写入计数器 +1，台账（.slbsave.ledger）记录每个槽位的最新计数器；旧存档拷回来 → 计数器小于台账 → SLB_SAVE_ROLLBACK。
 *     台账自身带代数，代数另存一份镜像（slb_save_set_mirror 指定另一个目录里的文件；Java 版默认 SharedPreferences、Unity 版默认 PlayerPrefs）；
 *     台账被删 / 被回滚 → SLB_SAVE_LEDGER_TAMPERED / SLB_SAVE_ROLLBACK
 *   · 限制（如实说明）：有 root 的人把存档、台账、镜像一起回滚到旧状态，纯本地无法识别——需要时用 slb_save_set_counter_source 接服务端计数器
 *   · 应用密钥在客户端里：请配合加固（字符串加密 / 代码虚拟化）保护取密钥的代码
 * 文件格式（小端）：'SLBS' | 版本 1 | 0 | 0 0 | 槽位标识(8) | 计数器 u64 | 随机数(16) | 长度 u32 | 密文 | 校验(32)
 * 台账：'SLBL' | 版本 1 | 0 0 0 | 代数 u64 | 条目数 u32 | (槽位标识(8) 计数器 u64)* | 校验(32) = HMAC(校验密钥, "ledger" ‖ 前面全部)
 * 镜像：'SLBM' | 代数 u64 | 校验(32) = HMAC(校验密钥, "mirror" ‖ 代数)
 */
#ifndef SLB_SAVE_H
#define SLB_SAVE_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { SLB_SAVE_OK = 0, SLB_SAVE_MISSING = 1, SLB_SAVE_TAMPERED = 2, SLB_SAVE_ROLLBACK = 3, SLB_SAVE_LEDGER_TAMPERED = 4, SLB_SAVE_IO = 5 };
typedef void (*slb_save_violation_cb)(void *ctx, const char *slot, int status);
/* 服务端计数器（可选）：min 返回服务端记录的该槽位最小计数器（不知道返回 0）；commit 在每次写入成功后调用 */
typedef uint64_t (*slb_save_min_cb)(void *ctx, const char *slot);
typedef void (*slb_save_commit_cb)(void *ctx, const char *slot, uint64_t counter);

#define SLB_SAVE_MAX_SLOTS 256
typedef struct {
  char dir[1024];
  char mirror[1024];
  uint8_t kenc[32], kmac[32];
  slb_save_violation_cb on_violation;
  void *vctx;
  slb_save_min_cb cmin;
  slb_save_commit_cb ccommit;
  void *cctx;
} slb_save_store;

int slb_save_open(slb_save_store *st, const char *dir, const uint8_t *app_key, size_t key_len, const char *device_id);
void slb_save_set_mirror(slb_save_store *st, const char *mirror_file);
void slb_save_on_violation(slb_save_store *st, slb_save_violation_cb cb, void *ctx);
void slb_save_set_counter_source(slb_save_store *st, slb_save_min_cb min, slb_save_commit_cb commit, void *ctx);
int slb_save_write(slb_save_store *st, const char *slot, const uint8_t *data, size_t len);
int slb_save_read(slb_save_store *st, const char *slot, uint8_t **out, size_t *out_len);
const char *slb_save_status_name(int status);

#ifdef __cplusplus
}
#endif

#ifdef SLB_SAVE_IMPLEMENTATION
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

/* ── SHA-256 / HMAC ─────────────────────────────────────── */
typedef struct { uint32_t h[8]; uint8_t b[64]; uint64_t n; size_t bl; } slbs_sha;
static const uint32_t slbs_k[64] = {0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define SLBS_R(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
static void slbs_blk(slbs_sha *c, const uint8_t *p) {
  uint32_t w[64], a, b, d, e, f, g, h, cc, t1, t2;
  for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[i * 4] << 24 | (uint32_t)p[i * 4 + 1] << 16 | (uint32_t)p[i * 4 + 2] << 8 | p[i * 4 + 3];
  for (int i = 16; i < 64; i++) w[i] = (SLBS_R(w[i - 2], 17) ^ SLBS_R(w[i - 2], 19) ^ (w[i - 2] >> 10)) + w[i - 7] + (SLBS_R(w[i - 15], 7) ^ SLBS_R(w[i - 15], 18) ^ (w[i - 15] >> 3)) + w[i - 16];
  a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
  for (int i = 0; i < 64; i++) {
    t1 = h + (SLBS_R(e, 6) ^ SLBS_R(e, 11) ^ SLBS_R(e, 25)) + ((e & f) ^ (~e & g)) + slbs_k[i] + w[i];
    t2 = (SLBS_R(a, 2) ^ SLBS_R(a, 13) ^ SLBS_R(a, 22)) + ((a & b) ^ (a & cc) ^ (b & cc));
    h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
  }
  c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}
static void slbs_init(slbs_sha *c) {
  static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  memcpy(c->h, iv, sizeof iv); c->n = 0; c->bl = 0;
}
static void slbs_upd(slbs_sha *c, const void *d, size_t n) {
  const uint8_t *p = (const uint8_t *)d;
  c->n += n;
  while (n) {
    size_t t = 64 - c->bl < n ? 64 - c->bl : n;
    memcpy(c->b + c->bl, p, t); c->bl += t; p += t; n -= t;
    if (c->bl == 64) { slbs_blk(c, c->b); c->bl = 0; }
  }
}
static void slbs_fin(slbs_sha *c, uint8_t out[32]) {
  uint64_t bits = c->n * 8;
  uint8_t pad = 0x80, z = 0, L[8];
  slbs_upd(c, &pad, 1);
  while (c->bl != 56) slbs_upd(c, &z, 1);
  for (int i = 0; i < 8; i++) L[i] = (uint8_t)(bits >> (56 - 8 * i));
  slbs_upd(c, L, 8);
  for (int i = 0; i < 8; i++) { out[i * 4] = (uint8_t)(c->h[i] >> 24); out[i * 4 + 1] = (uint8_t)(c->h[i] >> 16); out[i * 4 + 2] = (uint8_t)(c->h[i] >> 8); out[i * 4 + 3] = (uint8_t)c->h[i]; }
}
/* HMAC-SHA256(key, a ‖ b) */
static void slbs_hmac(const uint8_t *key, size_t kl, const void *a, size_t al, const void *b, size_t bl, uint8_t out[32]) {
  uint8_t k[64], ih[32];
  slbs_sha c;
  memset(k, 0, 64);
  if (kl > 64) { slbs_init(&c); slbs_upd(&c, key, kl); slbs_fin(&c, k); } else memcpy(k, key, kl);
  for (int i = 0; i < 64; i++) k[i] ^= 0x36;
  slbs_init(&c); slbs_upd(&c, k, 64); if (al) slbs_upd(&c, a, al); if (bl) slbs_upd(&c, b, bl); slbs_fin(&c, ih);
  for (int i = 0; i < 64; i++) k[i] ^= 0x36 ^ 0x5c;
  slbs_init(&c); slbs_upd(&c, k, 64); slbs_upd(&c, ih, 32); slbs_fin(&c, out);
}
static int slbs_eq(const uint8_t *a, const uint8_t *b, size_t n) { uint8_t d = 0; for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i]; return d == 0; }
static void slbs_put64(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static uint64_t slbs_get64(const uint8_t *p) { uint64_t v = 0; for (int i = 7; i >= 0; i--) v = v << 8 | p[i]; return v; }
static void slbs_put32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static uint32_t slbs_get32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static int slbs_random(uint8_t *out, size_t n) {
#if defined(_WIN32)
  HCRYPTPROV p;
  if (!CryptAcquireContextA(&p, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) return 0;
  BOOL ok = CryptGenRandom(p, (DWORD)n, out);
  CryptReleaseContext(p, 0);
  return ok ? 1 : 0;
#else
  int fd = open("/dev/urandom", O_RDONLY);
  if (fd < 0) return 0;
  size_t g = 0;
  while (g < n) { ssize_t r = read(fd, out + g, n - g); if (r <= 0) break; g += (size_t)r; }
  close(fd);
  return g == n;
#endif
}
static void slbs_xor(const uint8_t kenc[32], const uint8_t nonce[16], uint8_t *buf, size_t n) {
  uint8_t blk[20], ks[32];
  memcpy(blk, nonce, 16);
  for (size_t i = 0; i < n; i += 32) {
    slbs_put32(blk + 16, (uint32_t)(i / 32));
    slbs_hmac(kenc, 32, blk, 20, NULL, 0, ks);
    for (size_t k = 0; k < 32 && i + k < n; k++) buf[i + k] ^= ks[k];
  }
}
static void slbs_slot_id(const slb_save_store *st, const char *slot, uint8_t id[8]) {
  uint8_t h[32];
  slbs_hmac(st->kmac, 32, "slot|", 5, slot, strlen(slot), h);
  memcpy(id, h, 8);
}
static int slbs_path(char *out, size_t n, const char *dir, const char *name, const char *suffix) {
  int r = snprintf(out, n, "%s/%s%s", dir, name, suffix);
  return r > 0 && (size_t)r < n;
}
/* 只允许普通文件名：存档名里不能有路径分隔符 / .. */
static int slbs_slot_ok(const char *slot) {
  if (!slot || !*slot || strlen(slot) > 200 || !strcmp(slot, ".") || !strcmp(slot, "..")) return 0;
  for (const char *p = slot; *p; p++) if (*p == '/' || *p == '\\' || *p == ':') return 0;
  return slot[0] != '.';
}
static uint8_t *slbs_load(const char *path, size_t *n) {
  FILE *f = fopen(path, "rb");
  if (!f) return NULL;
  fseek(f, 0, SEEK_END);
  long sz = ftell(f);
  fseek(f, 0, SEEK_SET);
  if (sz < 0 || sz > (64L << 20)) { fclose(f); return NULL; }
  uint8_t *b = (uint8_t *)malloc((size_t)sz + 1);
  if (!b) { fclose(f); return NULL; }
  size_t g = fread(b, 1, (size_t)sz, f);
  fclose(f);
  if (g != (size_t)sz) { free(b); return NULL; }
  *n = (size_t)sz;
  return b;
}
/* 原子写：临时文件 → 刷盘 → 改名 */
static int slbs_store(const char *path, const uint8_t *d, size_t n) {
  char tmp[1100];
  if (snprintf(tmp, sizeof tmp, "%s.tmp", path) >= (int)sizeof tmp) return 0;
  FILE *f = fopen(tmp, "wb");
  if (!f) return 0;
  int ok = fwrite(d, 1, n, f) == n && fflush(f) == 0;
#if !defined(_WIN32)
  if (ok) fsync(fileno(f));
#endif
  fclose(f);
  if (!ok) { remove(tmp); return 0; }
#if defined(_WIN32)
  return MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) ? 1 : 0;
#else
  return rename(tmp, path) == 0;
#endif
}

/* ── 台账 ──────────────────────────────────────────────── */
typedef struct { uint64_t gen; uint32_t n; uint8_t id[SLB_SAVE_MAX_SLOTS][8]; uint64_t cnt[SLB_SAVE_MAX_SLOTS]; } slbs_ledger;
/* 返回 1 = 有效；0 = 不存在；-1 = 存在但无效 */
static int slbs_ledger_load(const slb_save_store *st, slbs_ledger *L) {
  char p[1100];
  memset(L, 0, sizeof *L);
  if (!slbs_path(p, sizeof p, st->dir, ".slbsave.ledger", "")) return -1;
  size_t n;
  uint8_t *b = slbs_load(p, &n);
  if (!b) return 0;
  int ok = n >= 52 && !memcmp(b, "SLBL", 4) && b[4] == 1;
  uint32_t cnt = ok ? slbs_get32(b + 16) : 0;
  ok = ok && cnt <= SLB_SAVE_MAX_SLOTS && n == 20 + (size_t)cnt * 16 + 32;
  if (ok) {
    uint8_t t[32];
    slbs_hmac(st->kmac, 32, "ledger", 6, b, n - 32, t);
    ok = slbs_eq(t, b + n - 32, 32);
  }
  if (ok) {
    L->gen = slbs_get64(b + 8);
    L->n = cnt;
    for (uint32_t i = 0; i < cnt; i++) { memcpy(L->id[i], b + 20 + i * 16, 8); L->cnt[i] = slbs_get64(b + 28 + i * 16); }
  }
  free(b);
  return ok ? 1 : -1;
}
static int slbs_ledger_save(const slb_save_store *st, const slbs_ledger *L) {
  char p[1100];
  if (!slbs_path(p, sizeof p, st->dir, ".slbsave.ledger", "")) return 0;
  size_t n = 20 + (size_t)L->n * 16 + 32;
  uint8_t *b = (uint8_t *)calloc(1, n);
  if (!b) return 0;
  memcpy(b, "SLBL", 4);
  b[4] = 1;
  slbs_put64(b + 8, L->gen);
  slbs_put32(b + 16, L->n);
  for (uint32_t i = 0; i < L->n; i++) { memcpy(b + 20 + i * 16, L->id[i], 8); slbs_put64(b + 28 + i * 16, L->cnt[i]); }
  slbs_hmac(st->kmac, 32, "ledger", 6, b, n - 32, b + n - 32);
  int ok = slbs_store(p, b, n);
  free(b);
  return ok;
}
/* 镜像：返回代数；没有 / 无效返回 0（无效时 *bad = 1） */
static uint64_t slbs_mirror_load(const slb_save_store *st, int *bad) {
  *bad = 0;
  if (!st->mirror[0]) return 0;
  size_t n;
  uint8_t *b = slbs_load(st->mirror, &n);
  if (!b) return 0;
  uint64_t g = 0;
  if (n == 44 && !memcmp(b, "SLBM", 4)) {
    uint8_t t[32];
    slbs_hmac(st->kmac, 32, "mirror", 6, b + 4, 8, t);
    if (slbs_eq(t, b + 12, 32)) g = slbs_get64(b + 4);
    else *bad = 1;
  } else *bad = 1;
  free(b);
  return g;
}
static void slbs_mirror_save(const slb_save_store *st, uint64_t gen) {
  if (!st->mirror[0]) return;
  uint8_t b[44];
  memcpy(b, "SLBM", 4);
  slbs_put64(b + 4, gen);
  slbs_hmac(st->kmac, 32, "mirror", 6, b + 4, 8, b + 12);
  slbs_store(st->mirror, b, 44);
}
/* 取台账并核对镜像：返回 SLB_SAVE_OK / ROLLBACK / LEDGER_TAMPERED */
static int slbs_ledger_check(const slb_save_store *st, slbs_ledger *L) {
  int r = slbs_ledger_load(st, L);
  int mbad;
  uint64_t mg = slbs_mirror_load(st, &mbad);
  if (r < 0 || mbad) return SLB_SAVE_LEDGER_TAMPERED;
  if (r == 0) return mg > 0 ? SLB_SAVE_LEDGER_TAMPERED : SLB_SAVE_OK; /* 台账被删（镜像说写过）或者首次使用 */
  if (L->gen < mg) return SLB_SAVE_ROLLBACK;                         /* 台账被换成旧的 */
  return SLB_SAVE_OK;
}
static int slbs_find(const slbs_ledger *L, const uint8_t id[8]) {
  for (uint32_t i = 0; i < L->n; i++) if (!memcmp(L->id[i], id, 8)) return (int)i;
  return -1;
}
static int slbs_violate(slb_save_store *st, const char *slot, int s) {
  if (s != SLB_SAVE_OK && s != SLB_SAVE_MISSING && s != SLB_SAVE_IO && st->on_violation) st->on_violation(st->vctx, slot, s);
  return s;
}

/* ── 对外接口 ──────────────────────────────────────────── */
int slb_save_open(slb_save_store *st, const char *dir, const uint8_t *app_key, size_t key_len, const char *device_id) {
  memset(st, 0, sizeof *st);
  if (!dir || strlen(dir) >= sizeof st->dir || !app_key || key_len < 16) return SLB_SAVE_IO;
  strcpy(st->dir, dir);
  uint8_t m[32];
  slbs_hmac(app_key, key_len, "slbsave-v1|", 11, device_id ? device_id : "", device_id ? strlen(device_id) : 0, m);
  slbs_hmac(m, 32, "enc", 3, NULL, 0, st->kenc);
  slbs_hmac(m, 32, "mac", 3, NULL, 0, st->kmac);
  memset(m, 0, 32);
  return SLB_SAVE_OK;
}
void slb_save_set_mirror(slb_save_store *st, const char *f) {
  st->mirror[0] = 0;
  if (f && strlen(f) < sizeof st->mirror) strcpy(st->mirror, f);
}
void slb_save_on_violation(slb_save_store *st, slb_save_violation_cb cb, void *ctx) { st->on_violation = cb; st->vctx = ctx; }
void slb_save_set_counter_source(slb_save_store *st, slb_save_min_cb min, slb_save_commit_cb commit, void *ctx) { st->cmin = min; st->ccommit = commit; st->cctx = ctx; }

int slb_save_write(slb_save_store *st, const char *slot, const uint8_t *data, size_t len) {
  if (!slbs_slot_ok(slot) || len > (64u << 20)) return SLB_SAVE_IO;
  slbs_ledger L;
  int lc = slbs_ledger_check(st, &L);
  if (lc == SLB_SAVE_LEDGER_TAMPERED) memset(&L, 0, sizeof L); /* 写入时重建台账（违规已在读取时上报） */
  uint8_t id[8];
  slbs_slot_id(st, slot, id);
  int k = slbs_find(&L, id);
  uint64_t counter = (k >= 0 ? L.cnt[k] : 0) + 1;
  if (st->cmin) { uint64_t m = st->cmin(st->cctx, slot); if (m >= counter) counter = m + 1; }
  size_t n = 44 + len + 32;
  uint8_t *b = (uint8_t *)malloc(n);
  if (!b) return SLB_SAVE_IO;
  memcpy(b, "SLBS", 4);
  b[4] = 1; b[5] = 0; b[6] = 0; b[7] = 0;
  memcpy(b + 8, id, 8);
  slbs_put64(b + 16, counter);
  if (!slbs_random(b + 24, 16)) { free(b); return SLB_SAVE_IO; }
  slbs_put32(b + 40, (uint32_t)len);
  if (len) memcpy(b + 44, data, len);
  slbs_xor(st->kenc, b + 24, b + 44, len);
  slbs_hmac(st->kmac, 32, b, 44 + len, NULL, 0, b + 44 + len);
  char p[1100];
  int ok = slbs_path(p, sizeof p, st->dir, slot, "") && slbs_store(p, b, n);
  free(b);
  if (!ok) return SLB_SAVE_IO;
  if (k < 0) {
    if (L.n >= SLB_SAVE_MAX_SLOTS) return SLB_SAVE_IO;
    k = (int)L.n++;
    memcpy(L.id[k], id, 8);
  }
  L.cnt[k] = counter;
  L.gen++;
  int mbad;
  uint64_t mg = slbs_mirror_load(st, &mbad);
  if (L.gen <= mg) L.gen = mg + 1;
  if (!slbs_ledger_save(st, &L)) return SLB_SAVE_IO;
  slbs_mirror_save(st, L.gen);
  if (st->ccommit) st->ccommit(st->cctx, slot, counter);
  return SLB_SAVE_OK;
}

int slb_save_read(slb_save_store *st, const char *slot, uint8_t **out, size_t *out_len) {
  *out = NULL;
  *out_len = 0;
  if (!slbs_slot_ok(slot)) return SLB_SAVE_IO;
  char p[1100];
  if (!slbs_path(p, sizeof p, st->dir, slot, "")) return SLB_SAVE_IO;
  size_t n;
  uint8_t *b = slbs_load(p, &n);
  if (!b) return SLB_SAVE_MISSING;
  uint8_t id[8], t[32];
  slbs_slot_id(st, slot, id);
  int s = SLB_SAVE_OK;
  if (n < 76 || memcmp(b, "SLBS", 4) || b[4] != 1 || (size_t)slbs_get32(b + 40) != n - 76) s = SLB_SAVE_TAMPERED;
  if (s == SLB_SAVE_OK) {
    slbs_hmac(st->kmac, 32, b, n - 32, NULL, 0, t);
    if (!slbs_eq(t, b + n - 32, 32) || memcmp(b + 8, id, 8)) s = SLB_SAVE_TAMPERED; /* 被改 / 别的设备 / 别的槽位 */
  }
  uint64_t counter = s == SLB_SAVE_OK ? slbs_get64(b + 16) : 0;
  slbs_ledger L;
  if (s == SLB_SAVE_OK) {
    int lc = slbs_ledger_check(st, &L);
    int k = slbs_find(&L, id);
    if (lc != SLB_SAVE_OK) s = lc;
    else if (k >= 0 && counter < L.cnt[k]) s = SLB_SAVE_ROLLBACK;
    else if (st->cmin && counter < st->cmin(st->cctx, slot)) s = SLB_SAVE_ROLLBACK;
    else if (k < 0 || counter > L.cnt[k]) {
      /* 台账落后（写完存档、更新台账前中断）或首次见到：补记 */
      if (k < 0 && L.n < SLB_SAVE_MAX_SLOTS) { k = (int)L.n++; memcpy(L.id[k], id, 8); }
      if (k >= 0) {
        int mbad;
        uint64_t mg = slbs_mirror_load(st, &mbad);
        L.cnt[k] = counter;
        L.gen = (L.gen > mg ? L.gen : mg) + 1;
        if (slbs_ledger_save(st, &L)) slbs_mirror_save(st, L.gen);
      }
    }
  }
  if (s == SLB_SAVE_OK) {
    size_t len = n - 76;
    uint8_t *d = (uint8_t *)malloc(len + 1);
    if (!d) { free(b); return SLB_SAVE_IO; }
    memcpy(d, b + 44, len);
    slbs_xor(st->kenc, b + 24, d, len);
    d[len] = 0;
    *out = d;
    *out_len = len;
  }
  free(b);
  return slbs_violate(st, slot, s);
}

const char *slb_save_status_name(int s) {
  switch (s) {
    case SLB_SAVE_OK: return "OK";
    case SLB_SAVE_MISSING: return "MISSING";
    case SLB_SAVE_TAMPERED: return "TAMPERED";
    case SLB_SAVE_ROLLBACK: return "ROLLBACK";
    case SLB_SAVE_LEDGER_TAMPERED: return "LEDGER_TAMPERED";
    default: return "IO";
  }
}
#endif /* SLB_SAVE_IMPLEMENTATION */
#endif /* SLB_SAVE_H */
