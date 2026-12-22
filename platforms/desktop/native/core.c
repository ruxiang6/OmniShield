/*
 * SLB-Shield 桌面端原生核心（每次加固重新生成 + 编译，Windows / macOS / Linux 同一份源码）。
 *
 * 业务代码的解密只在这里完成，JS 层不持有任何种子或密钥。所有环境检查都不是 if 分支，而是混进密钥派生：
 *   D = HKDF(内嵌秘密, sha256(加载器), "slb-native/v1|" + Fuse开关 + 哨兵数量 + 平台asar记录⊕实际头部
 *                                      + exe资源目录⊕模块资源目录 + 自身代码段哈希 + 调试器标志)
 *   K = W(本平台包装值，公开) ⊕ D
 * 正常环境下各个 ⊕ 项为全 0、调试标志为 0；任何一项被改，算出来的 K 就是错的，密文的 HMAC 校验不过。
 * 文件路径全部由原生代码自己确定（进程路径、模块自身路径），asar 由原生代码自己解析，不信任 JS 传入的任何路径。
 * Node-API 函数在运行时从宿主进程解析（不链接 node.lib），同一个产物可被 Electron 主进程与 utilityProcess 加载。
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE /* dlsym(RTLD_DEFAULT, …) */
#endif
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include "gen.h" /* 构建时生成：SECRET（掩码形式）、加密字符串表、加载器名 */

#if defined(_WIN32)
#include <windows.h>
#include <aclapi.h>
#define EXPORT __declspec(dllexport)
#else
#include <dlfcn.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#define EXPORT __attribute__((visibility("default")))
#endif
#if defined(__APPLE__)
#include <mach-o/dyld.h>
#include <sys/sysctl.h>
#include <sys/ptrace.h>
#endif
#if defined(__linux__)
#include <sys/prctl.h>
#include <pthread.h>
#elif defined(__APPLE__)
#include <pthread.h>
#endif
/*@@SHIELD_SUPPORT@@*/

/* ── 字符串（构建时按随机密钥异或编码，见 gen.h） ───────────────── */
static char sbuf[S_COUNT][160];
static int sdone[S_COUNT];
static const char *S(int i) {
  if (!sdone[i]) {
    /* volatile 逐字节读取：防止编译器在编译期把解密做完、把明文写进指令 */
    const volatile unsigned char *p = (const volatile unsigned char *)S_DATA + S_OFF[i];
    const volatile unsigned char *kk = (const volatile unsigned char *)S_KEY;
    int n = S_LEN[i];
    for (int k = 0; k < n; k++) sbuf[i][k] = (char)(p[k] ^ kk[(k * 13 + i) % sizeof(S_KEY)]);
    sbuf[i][n] = 0;
    sdone[i] = 1;
  }
  return sbuf[i];
}

/* ── SHA-256 / HMAC / HKDF ─────────────────────────────── */
typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t n; } sha256_ctx;
/* 算法常量以随机掩码存放（gen.h），运行时还原：常量特征扫描认不出算法 */
static uint32_t K256[64], SHA_IV[8], SIGMA[4];
static void crypto_init(void) {
  static int done = 0;
  if (done) return;
  const volatile uint32_t *m = (const volatile uint32_t *)&C_MASK;
  for (int i = 0; i < 64; i++) K256[i] = K256_M[i] ^ *m;
  for (int i = 0; i < 8; i++) SHA_IV[i] = IV_M[i] ^ *m;
  for (int i = 0; i < 4; i++) SIGMA[i] = SIGMA_M[i] ^ *m;
  done = 1;
}
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
static void sha_block(sha256_ctx *c, const uint8_t *p) {
  uint32_t w[64], a, b, cc, d, e, f, g, h;
  for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[i * 4] << 24 | (uint32_t)p[i * 4 + 1] << 16 | (uint32_t)p[i * 4 + 2] << 8 | p[i * 4 + 3];
  for (int i = 16; i < 64; i++) {
    uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3), s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
  for (int i = 0; i < 64; i++) {
    uint32_t t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
    uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & cc) ^ (b & cc));
    h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
  }
  c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}
static void sha_init(sha256_ctx *c) {
  crypto_init();
  memcpy(c->h, SHA_IV, 32); c->len = 0; c->n = 0;
}
static void sha_update(sha256_ctx *c, const void *data, size_t len) {
  const uint8_t *p = (const uint8_t *)data;
  c->len += len;
  while (len) {
    size_t k = 64 - c->n < len ? 64 - c->n : len;
    memcpy(c->buf + c->n, p, k); c->n += k; p += k; len -= k;
    if (c->n == 64) { sha_block(c, c->buf); c->n = 0; }
  }
}
static void sha_final(sha256_ctx *c, uint8_t out[32]) {
  uint64_t bits = c->len * 8;
  uint8_t pad = 0x80, z = 0;
  sha_update(c, &pad, 1);
  while (c->n != 56) sha_update(c, &z, 1);
  uint8_t l[8];
  for (int i = 0; i < 8; i++) l[i] = (uint8_t)(bits >> (56 - 8 * i));
  sha_update(c, l, 8);
  for (int i = 0; i < 8; i++) { out[i * 4] = c->h[i] >> 24; out[i * 4 + 1] = c->h[i] >> 16; out[i * 4 + 2] = c->h[i] >> 8; out[i * 4 + 3] = c->h[i]; }
}
static void sha256(const void *d, size_t n, uint8_t out[32]) { sha256_ctx c; sha_init(&c); sha_update(&c, d, n); sha_final(&c, out); }
static void hmac(const uint8_t *key, size_t kl, const void *a, size_t al, const void *b, size_t bl, uint8_t out[32]) {
  uint8_t k[64] = {0}, ip[64], op[64], ih[32];
  if (kl > 64) sha256(key, kl, k); else memcpy(k, key, kl);
  for (int i = 0; i < 64; i++) { ip[i] = k[i] ^ 0x36; op[i] = k[i] ^ 0x5c; }
  sha256_ctx c; sha_init(&c); sha_update(&c, ip, 64); sha_update(&c, a, al); if (bl) sha_update(&c, b, bl); sha_final(&c, ih);
  sha_init(&c); sha_update(&c, op, 64); sha_update(&c, ih, 32); sha_final(&c, out);
}
/* RFC 5869，输出 32 字节 */
static void hkdf(const uint8_t *ikm, size_t il, const uint8_t *salt, size_t sl, const char *info, size_t infl, uint8_t out[32]) {
  uint8_t prk[32], one = 1;
  hmac(salt, sl, ikm, il, NULL, 0, prk);
  uint8_t *tmp = (uint8_t *)malloc(infl + 1);
  memcpy(tmp, info, infl); tmp[infl] = one;
  hmac(prk, 32, tmp, infl + 1, NULL, 0, out);
  free(tmp);
}

/* ── ChaCha20（RFC 8439，计数器从 0 起） ──────────────────────── */
#define QR(a, b, c, d) a += b; d ^= a; d = (d << 16) | (d >> 16); c += d; b ^= c; b = (b << 12) | (b >> 20); a += b; d ^= a; d = (d << 8) | (d >> 24); c += d; b ^= c; b = (b << 7) | (b >> 25);
static uint32_t le32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void chacha20(const uint8_t key[32], const uint8_t nonce[12], uint8_t *buf, size_t len) {
  crypto_init();
  uint32_t st[16] = {SIGMA[0], SIGMA[1], SIGMA[2], SIGMA[3]};
  for (int i = 0; i < 8; i++) st[4 + i] = le32(key + 4 * i);
  st[12] = 0;
  for (int i = 0; i < 3; i++) st[13 + i] = le32(nonce + 4 * i);
  uint8_t ks[64];
  for (size_t off = 0; off < len; off += 64) {
    uint32_t x[16];
    memcpy(x, st, 64);
    for (int r = 0; r < 10; r++) { QR(x[0], x[4], x[8], x[12]) QR(x[1], x[5], x[9], x[13]) QR(x[2], x[6], x[10], x[14]) QR(x[3], x[7], x[11], x[15]) QR(x[0], x[5], x[10], x[15]) QR(x[1], x[6], x[11], x[12]) QR(x[2], x[7], x[8], x[13]) QR(x[3], x[4], x[9], x[14]) }
    for (int i = 0; i < 16; i++) { uint32_t v = x[i] + st[i]; ks[4 * i] = v; ks[4 * i + 1] = v >> 8; ks[4 * i + 2] = v >> 16; ks[4 * i + 3] = v >> 24; }
    size_t n = len - off < 64 ? len - off : 64;
    for (size_t i = 0; i < n; i++) buf[off + i] ^= ks[i];
    st[12]++;
  }
}

/* ── 文件（Windows 用宽字符路径，支持中文目录） ─────────────────── */
typedef struct { uint8_t *p; size_t n; void *h1, *h2; } map_t;
static int map_file(const char *path, map_t *m) {
  memset(m, 0, sizeof(*m));
#if defined(_WIN32)
  wchar_t w[4096];
  if (!MultiByteToWideChar(CP_UTF8, 0, path, -1, w, 4096)) return 0;
  HANDLE f = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
  if (f == INVALID_HANDLE_VALUE) return 0;
  LARGE_INTEGER sz;
  GetFileSizeEx(f, &sz);
  HANDLE mp = CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 0, NULL);
  if (!mp) { CloseHandle(f); return 0; }
  m->p = (uint8_t *)MapViewOfFile(mp, FILE_MAP_READ, 0, 0, 0);
  m->n = (size_t)sz.QuadPart; m->h1 = f; m->h2 = mp;
  return m->p != NULL;
#else
  int fd = open(path, O_RDONLY);
  if (fd < 0) return 0;
  struct stat st;
  if (fstat(fd, &st) != 0 || st.st_size == 0) { close(fd); return 0; }
  void *p = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);
  if (p == MAP_FAILED) return 0;
  m->p = (uint8_t *)p; m->n = (size_t)st.st_size;
  return 1;
#endif
}
static void unmap(map_t *m) {
  if (!m->p) return;
#if defined(_WIN32)
  UnmapViewOfFile(m->p); CloseHandle((HANDLE)m->h2); CloseHandle((HANDLE)m->h1);
#else
  munmap(m->p, m->n);
#endif
  m->p = NULL;
}
static const uint8_t *memfind(const uint8_t *h, size_t hn, const void *nd, size_t nn) {
  if (nn == 0 || hn < nn) return NULL;
  const uint8_t *n = (const uint8_t *)nd;
  for (size_t i = 0; i + nn <= hn; i++) if (h[i] == n[0] && memcmp(h + i, n, nn) == 0) return h + i;
  return NULL;
}

/* ── 路径：进程路径 / 模块自身路径 / 资源目录 ───────────────────── */
static char exe_path[4096], mod_path[4096], res_exe[4096], res_mod[4096];
static void norm(char *p) { for (; *p; p++) if (*p == '\\') *p = '/'; }

/* Windows 上 Node 用 path.toNamespacedPath 加载 .node，模块路径会带 \\?\ 或 \\?\UNC\ 前缀：去掉，否则与 exe 路径对不上 */
static void strip_ns(char *p) {
  if (strncmp(p, "\\\\?\\UNC\\", 8) == 0) memmove(p + 2, p + 8, strlen(p + 8) + 1);
  else if (strncmp(p, "\\\\?\\", 4) == 0 || strncmp(p, "//?/", 4) == 0) memmove(p, p + 4, strlen(p + 4) + 1);
}

/*
 * 由 exe 路径与模块路径推出两份资源目录（平台无关，便于在任何平台上单元测试）。
 * mode 1 = macOS（取第一个 /Contents/ 之前 + /Contents/Resources），0 = Windows / Linux（exe 所在目录 + /resources）
 * fold 1 = 不区分大小写（Windows）
 */
static void res_paths(char *exe, char *mod, int mode, int fold, char *rexe, char *rmod) {
  strip_ns(exe);
  strip_ns(mod);
  norm(exe);
  norm(mod);
  rexe[0] = 0;
  rmod[0] = 0;
  if (mode == 1) {
    const char *c = strstr(exe, S(S_CONTENTS));
    if (c) { size_t k = (size_t)(c - exe); memcpy(rexe, exe, k); rexe[k] = 0; strcat(rexe, S(S_CONTENTS_RES)); }
  } else {
    strcpy(rexe, exe);
    char *slash = strrchr(rexe, '/');
    if (slash) { *slash = 0; strcat(rexe, S(S_RES)); }
  }
  const char *u = strstr(mod, S(S_UNPACKED));
  if (u) { size_t k = (size_t)(u - mod); memcpy(rmod, mod, k); rmod[k] = 0; }
  if (fold) {
    for (char *q = rexe; *q; q++) if (*q >= 'A' && *q <= 'Z') *q += 32;
    for (char *q = rmod; *q; q++) if (*q >= 'A' && *q <= 'Z') *q += 32;
  }
}

static void paths(void) {
#if defined(_WIN32)
  wchar_t w[4096];
  GetModuleFileNameW(NULL, w, 4096);
  WideCharToMultiByte(CP_UTF8, 0, w, -1, exe_path, sizeof(exe_path), NULL, NULL);
  HMODULE self = NULL;
  GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)(void *)&paths, &self);
  GetModuleFileNameW(self, w, 4096);
  WideCharToMultiByte(CP_UTF8, 0, w, -1, mod_path, sizeof(mod_path), NULL, NULL);
  res_paths(exe_path, mod_path, 0, 1, res_exe, res_mod);
#else
#if defined(__APPLE__)
  uint32_t sz = sizeof(exe_path);
  _NSGetExecutablePath(exe_path, &sz);
#else
  ssize_t n = readlink(S(S_PROC_EXE), exe_path, sizeof(exe_path) - 1);
  exe_path[n > 0 ? n : 0] = 0;
#endif
  Dl_info di;
  if (dladdr((void *)&paths, &di) && di.dli_fname) strncpy(mod_path, di.dli_fname, sizeof(mod_path) - 1);
  /* 两条路径都转成真实路径再比较：macOS 的 _NSGetExecutablePath 返回启动时的原样路径（可能经过 /tmp、
     自建软链接等），dladdr 返回的是解析后的真实路径，不统一会导致经软链接启动时派生不出密钥（D06） */
  {
    char rp[4096];
    if (realpath(exe_path, rp)) { strncpy(exe_path, rp, sizeof(exe_path) - 1); exe_path[sizeof(exe_path) - 1] = 0; }
    if (realpath(mod_path, rp)) { strncpy(mod_path, rp, sizeof(mod_path) - 1); mod_path[sizeof(mod_path) - 1] = 0; }
  }
#if defined(__APPLE__)
  res_paths(exe_path, mod_path, 1, 0, res_exe, res_mod);
#else
  res_paths(exe_path, mod_path, 0, 0, res_exe, res_mod);
#endif
#endif
}

/* ── asar：自己解析头部，按文件名取内容 ───────────────────────── */
static int asar_header(map_t *a, const char **json, uint32_t *jlen, size_t *base) {
  if (a->n < 16) return 0;
  uint32_t hsz = le32(a->p + 4), sl = le32(a->p + 12);
  if (16 + (size_t)sl > a->n) return 0;
  *json = (const char *)(a->p + 16); *jlen = sl; *base = 8 + (size_t)hsz;
  return 1;
}
/* 在头部 JSON 里找 "name":{"size":N,...,"offset":"M"}（文件名为随机十六进制，唯一） */
static int asar_entry(map_t *a, const char *name, const uint8_t **data, size_t *len) {
  const char *js; uint32_t jl; size_t base;
  if (!asar_header(a, &js, &jl, &base)) return 0;
  char key[256];
  snprintf(key, sizeof(key), S(S_FKEY), name);
  const uint8_t *p = memfind((const uint8_t *)js, jl, key, strlen(key));
  if (!p) return 0;
  const char *e = (const char *)p + strlen(key);
  const char *end = memchr(e, '}', (size_t)((js + jl) - e));
  if (!end) return 0;
  const char *ksz = S(S_SIZE), *kof = S(S_OFFSET);
  const uint8_t *fsz = memfind((const uint8_t *)e, (size_t)(end - e), ksz, strlen(ksz));
  const uint8_t *fof = memfind((const uint8_t *)e, (size_t)(end - e), kof, strlen(kof));
  const char *sz = fsz ? (const char *)fsz + strlen(ksz) : NULL;
  const char *of = fof ? (const char *)fof + strlen(kof) : NULL;
  if (!sz || !of) return 0;
  size_t s = (size_t)strtoull(sz, NULL, 10), o = (size_t)strtoull(of, NULL, 10);
  if (base + o + s > a->n) return 0;
  *data = a->p + base + o; *len = s;
  return 1;
}

/* ── 自身代码段哈希（从磁盘上的模块文件解析：PE .text / ELF .text / Mach-O __TEXT,__text） ── */
static void code_hash(uint8_t out[32]) {
  memset(out, 0xEE, 32);
  map_t m;
  if (!map_file(mod_path, &m)) return;
  const uint8_t *p = m.p; size_t n = m.n;
  const uint8_t *sec = NULL; size_t sl = 0;
  if (n > 64 && p[0] == 'M' && p[1] == 'Z') {
    uint32_t pe = le32(p + 0x3c);
    if (pe + 24 < n) {
      uint16_t nsec = p[pe + 6] | p[pe + 7] << 8, opt = p[pe + 20] | p[pe + 21] << 8;
      const uint8_t *s = p + pe + 24 + opt;
      for (int i = 0; i < nsec && s + 40 <= p + n; i++, s += 40)
        if (memcmp(s, S(S_DTEXT), 5) == 0) { uint32_t raw = le32(s + 16), ptr = le32(s + 20); if ((size_t)ptr + raw <= n) { sec = p + ptr; sl = raw; } break; }
    }
  } else if (n > 64 && p[0] == 0x7f && p[1] == 'E' && p[2] == 'L' && p[3] == 'F') {
    int is64 = p[4] == 2;
    uint64_t shoff = is64 ? (uint64_t)le32(p + 0x28) | (uint64_t)le32(p + 0x2c) << 32 : le32(p + 0x20);
    uint16_t shentsize = is64 ? (p[0x3a] | p[0x3b] << 8) : (p[0x2e] | p[0x2f] << 8);
    uint16_t shnum = is64 ? (p[0x3c] | p[0x3d] << 8) : (p[0x30] | p[0x31] << 8);
    uint16_t shstr = is64 ? (p[0x3e] | p[0x3f] << 8) : (p[0x32] | p[0x33] << 8);
    if (shoff + (uint64_t)shentsize * shnum <= n && shstr < shnum) {
      const uint8_t *ss = p + shoff + (size_t)shentsize * shstr;
      uint64_t stroff = is64 ? (uint64_t)le32(ss + 0x18) | (uint64_t)le32(ss + 0x1c) << 32 : le32(ss + 0x10);
      for (int i = 0; i < shnum; i++) {
        const uint8_t *sh = p + shoff + (size_t)shentsize * i;
        uint32_t nm = le32(sh);
        if (stroff + nm + 6 <= n && memcmp(p + stroff + nm, S(S_DTEXT), 6) == 0) {
          uint64_t off = is64 ? (uint64_t)le32(sh + 0x18) | (uint64_t)le32(sh + 0x1c) << 32 : le32(sh + 0x10);
          uint64_t sz = is64 ? (uint64_t)le32(sh + 0x20) | (uint64_t)le32(sh + 0x24) << 32 : le32(sh + 0x14);
          if (off + sz <= n) { sec = p + off; sl = (size_t)sz; }
          break;
        }
      }
    }
  } else if (n > 32 && le32(p) == 0xfeedfacf) {
    uint32_t ncmds = le32(p + 16);
    const uint8_t *c = p + 32;
    for (uint32_t i = 0; i < ncmds && c + 8 <= p + n; i++) {
      uint32_t cmd = le32(c), csz = le32(c + 4);
      if (cmd == 0x19 && memcmp(c + 8, S(S_TSEG), 7) == 0) {
        uint32_t ns = le32(c + 64);
        const uint8_t *s = c + 72;
        for (uint32_t j = 0; j < ns && s + 80 <= p + n; j++, s += 80)
          if (memcmp(s, S(S_TSECT), 7) == 0) { uint32_t off = le32(s + 48); uint64_t sz = (uint64_t)le32(s + 40) | (uint64_t)le32(s + 44) << 32; if (off + sz <= n) { sec = p + off; sl = (size_t)sz; } }
      }
      c += csz;
    }
  }
  if (sec) sha256(sec, sl, out);
  unmap(&m);
}

/* ── 反调试（结果混进密钥，同时报给 JS 用于上报） ───────────────────── */
static int dbg_flags(void) {
  int f = 0;
#if defined(_WIN32)
  if (IsDebuggerPresent()) f |= 1;
  BOOL r = FALSE;
  if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &r) && r) f |= 2;
  typedef LONG(WINAPI * NQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
  NQIP q = (NQIP)(void *)GetProcAddress(GetModuleHandleA(S(S_NTDLL)), S(S_NQIP));
  if (q) {
    ULONG_PTR port = 0;
    if (q(GetCurrentProcess(), 7, &port, sizeof(port), NULL) == 0 && port) f |= 4; /* ProcessDebugPort */
    ULONG_PTR obj = 0;
    if (q(GetCurrentProcess(), 0x1e, &obj, sizeof(obj), NULL) == 0 && obj) f |= 8; /* ProcessDebugObjectHandle */
    ULONG flags = 1;
    if (q(GetCurrentProcess(), 0x1f, &flags, sizeof(flags), NULL) == 0 && flags == 0) f |= 32; /* ProcessDebugFlags：被调试时为 0 */
  }
  /* 不用 GetThreadContext(GetCurrentThread()) 查硬件断点：微软文档说明对当前运行线程取到的上下文不可靠，
     而这里的结果会参与密钥派生，误报会让所有正版用户打不开 */
#elif defined(__APPLE__)
  struct kinfo_proc info;
  size_t sz = sizeof(info);
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
  memset(&info, 0, sizeof(info));
  if (sysctl(mib, 4, &info, &sz, NULL, 0) == 0 && (info.kp_proc.p_flag & P_TRACED)) f |= 1;
#else
  map_t m;
  FILE *fp = fopen(S(S_PROC_STATUS), "r");
  if (fp) {
    char line[256];
    while (fgets(line, sizeof(line), fp))
      if (strncmp(line, S(S_TRACER), strlen(S(S_TRACER))) == 0) { if (atoi(line + strlen(S(S_TRACER))) != 0) f |= 1; break; }
    fclose(fp);
  }
  (void)m;
#endif
  return f;
}

/* 原生看门狗：后台线程定时查调试器，发现即结束进程（不经过 JS，JS 层无法拦截）。
   解密完成后再附加调试器去 dump 内存，也会在几秒内被发现。 */
#if defined(_WIN32)
static DWORD WINAPI watchdog(LPVOID arg) {
  (void)arg;
  /* 对调试器隐藏本线程：调试器收不到这个线程的事件，无法在这里断下 / 单步把看门狗停住 */
  typedef LONG(WINAPI * NSIT)(HANDLE, ULONG, PVOID, ULONG);
  NSIT sit = (NSIT)(void *)GetProcAddress(GetModuleHandleA(S(S_NTDLL)), S(S_NSIT));
  if (sit) sit(GetCurrentThread(), 0x11, NULL, 0); /* ThreadHideFromDebugger */
  for (;;) {
    Sleep(2500);
    if (dbg_flags()) TerminateProcess(GetCurrentProcess(), 77);
  }
  return 0;
}
#else
static void *watchdog(void *arg) {
  (void)arg;
  for (;;) {
    sleep(2);
    if (dbg_flags()) _exit(77);
  }
  return NULL;
}
#endif
static void start_watchdog(void) {
  static int started = 0;
  if (started) return;
  started = 1;
#if defined(_WIN32)
  HANDLE h = CreateThread(NULL, 0, watchdog, NULL, 0, NULL);
  if (h) CloseHandle(h);
#else
  pthread_t t;
  pthread_attr_t at;
  pthread_attr_init(&at);
  pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
  pthread_create(&t, &at, watchdog, NULL);
  pthread_attr_destroy(&at);
#endif
}

static void harden_process(void) {
#if defined(_WIN32) && SLB_DENY_ACCESS
  /* 拒绝其他进程读写本进程内存、远程建线程、挂起：普通权限的内存 dump / 注入 / 修改器打不开本进程
     （持有 SeDebugPrivilege 的管理员调试器不受 DACL 限制；本进程崩溃时 Crashpad 也无法抓转储） */
  {
    PSID everyone = NULL;
    SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
    if (AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyone)) {
      PACL old = NULL, acl = NULL;
      PSECURITY_DESCRIPTOR sd = NULL;
      if (GetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &old, NULL, &sd) == ERROR_SUCCESS) {
        EXPLICIT_ACCESSW ea;
        memset(&ea, 0, sizeof(ea));
        ea.grfAccessPermissions = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD | PROCESS_SUSPEND_RESUME;
        ea.grfAccessMode = DENY_ACCESS;
        ea.grfInheritance = NO_INHERITANCE;
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
        ea.Trustee.ptstrName = (LPWSTR)everyone;
        if (SetEntriesInAclW(1, &ea, old, &acl) == ERROR_SUCCESS) {
          SetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, acl, NULL);
          LocalFree(acl);
        }
        if (sd) LocalFree(sd);
      }
      FreeSid(everyone);
    }
  }
#endif
#if defined(__APPLE__)
  /* 拒绝调试器附加（已附加时进程会被终止） */
  ptrace(PT_DENY_ATTACH, 0, 0, 0);
#elif defined(__linux__)
  /* 禁止同用户进程 ptrace 附加、禁止 core dump */
  prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
}

/* ── 平台 asar 完整性记录（Windows exe 资源 / mac Info.plist）；Linux 没有，取实际头部（⊕ 后为 0） ── */
static int unhex(const char *h, uint8_t out[32]) {
  for (int i = 0; i < 32; i++) {
    int v = 0;
    for (int k = 0; k < 2; k++) {
      char c = h[i * 2 + k];
      v = v * 16 + (c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : 0);
    }
    out[i] = (uint8_t)v;
  }
  return 1;
}

/* ── 派生密钥并解密 ─────────────────────────────────── */
static int g_dbg = -1;
static uint8_t g_measure[4][32]; /* 0 加载器 1 asar 头 2 代码段 3 预留 */

static int derive(map_t *asar, const uint8_t wrap[32], uint8_t key[32]) {
  const uint8_t *ld; size_t ll;
  uint8_t loader_h[32], header_h[32], record[32], code_h[32], res_a[32], res_b[32];
  if (!asar_entry(asar, S(S_LOADER), &ld, &ll)) return 0;
  sha256(ld, ll, loader_h);
  const char *js; uint32_t jl; size_t base;
  if (!asar_header(asar, &js, &jl, &base)) return 0;
  sha256(js, jl, header_h);

  /* Fuse：在 Electron 二进制里找哨兵，必须恰好一处 */
  char fusefile[4400];
#if defined(__APPLE__)
  snprintf(fusefile, sizeof(fusefile), "%s%s", res_exe, S(S_FRAMEWORK));
#else
  snprintf(fusefile, sizeof(fusefile), "%s", exe_path);
#endif
  map_t fb;
  char wire[8] = "------";
  int sentinels = 0;
  memcpy(record, header_h, 32);
  if (map_file(fusefile, &fb)) {
    const char *sen = S(S_SENTINEL);
    size_t sl = strlen(sen);
    const uint8_t *at = fb.p, *first = NULL;
    while ((at = memfind(at, (size_t)(fb.p + fb.n - at), sen, sl)) != NULL) { if (!first) first = at; sentinels++; at += sl; }
    if (first && first + sl + 2 + 6 <= fb.p + fb.n) memcpy(wire, first + sl + 2, 6);
#if defined(_WIN32)
    /* exe 资源里的 asar 完整性 JSON：必须恰好一条，且等于实际头部哈希 */
    const char *tag = S(S_WINREC);
    const uint8_t *r = memfind(fb.p, fb.n, tag, strlen(tag));
    if (r && !memfind(r + 1, (size_t)(fb.p + fb.n - r - 1), tag, strlen(tag)) && r + strlen(tag) + 64 <= fb.p + fb.n) unhex((const char *)r + strlen(tag), record);
    else memset(record, 0, 32);
#endif
    unmap(&fb);
  }
#if defined(__APPLE__)
  {
    char pl[4400];
    snprintf(pl, sizeof(pl), "%s%s", res_exe, S(S_PLIST));
    memset(record, 0, 32);
    map_t pm;
    if (map_file(pl, &pm)) {
      const uint8_t *k = memfind(pm.p, pm.n, S(S_PLKEY), strlen(S(S_PLKEY)));
      const uint8_t *h = k ? memfind(k, (size_t)(pm.p + pm.n - k), S(S_PLHASH), strlen(S(S_PLHASH))) : NULL;
      const uint8_t *v = h ? memfind(h, (size_t)(pm.p + pm.n - h), S(S_STR), 8) : NULL;
      if (v && v + 8 + 64 <= pm.p + pm.n) unhex((const char *)v + 8, record);
      unmap(&pm);
    }
  }
#endif
  code_hash(code_h);
  sha256(res_exe, strlen(res_exe), res_a);
  sha256(res_mod, strlen(res_mod), res_b);
  if (g_dbg < 0) g_dbg = dbg_flags();
  memcpy(g_measure[0], loader_h, 32);
  memcpy(g_measure[1], header_h, 32);
  memcpy(g_measure[2], code_h, 32);

  /* info = 前缀 | Fuse | 哨兵数 | (记录⊕头部) | (资源目录⊕) | 代码段 | 调试标志 */
  char info[512];
  size_t n = (size_t)snprintf(info, sizeof(info), "%s%.6s|%d|", S(S_INFO), wire, sentinels);
  for (int i = 0; i < 32; i++) info[n++] = (char)(record[i] ^ header_h[i]);
  for (int i = 0; i < 32; i++) info[n++] = (char)(res_a[i] ^ res_b[i]);
  for (int i = 0; i < 32; i++) info[n++] = (char)code_h[i];
  info[n++] = (char)('0' + (g_dbg ? 1 : 0));

  uint8_t secret[32], d[32];
  for (int i = 0; i < 32; i++) secret[i] = SECRET_A[i] ^ SECRET_B[(i * 5 + 7) % 32];
  hkdf(secret, 32, loader_h, 32, info, n, d);
  memset(secret, 0, 32);
  for (int i = 0; i < 32; i++) key[i] = wrap[i] ^ d[i];
  memset(d, 0, 32);
  return 1;
}

/* 密文布局：nonce(12) | HMAC(32) | ChaCha20 密文；encKey = HKDF(K,"e")，macKey = HKDF(K,"m")，MAC 覆盖 名称|nonce|密文 */
static uint8_t *open_payload(const char *id, const uint8_t wrap[32], size_t *outlen) {
  char asarp[4400];
  snprintf(asarp, sizeof(asarp), "%s%s", res_exe, S(S_ASAR));
  map_t a;
  if (!map_file(asarp, &a)) return NULL;
  uint8_t *res = NULL, key[32], ek[32], mk[32], mac[32];
  char name[96];
  snprintf(name, sizeof(name), S(S_BINFMT), id);
  const uint8_t *blob; size_t bl;
  if (derive(&a, wrap, key) && asar_entry(&a, name, &blob, &bl) && bl > 44) {
    hkdf(key, 32, (const uint8_t *)"", 0, "e", 1, ek);
    hkdf(key, 32, (const uint8_t *)"", 0, "m", 1, mk);
    size_t ctl = bl - 44;
    uint8_t *tmp = (uint8_t *)malloc(strlen(id) + 12 + ctl);
    memcpy(tmp, id, strlen(id)); memcpy(tmp + strlen(id), blob, 12); memcpy(tmp + strlen(id) + 12, blob + 44, ctl);
    hmac(mk, 32, tmp, strlen(id) + 12 + ctl, NULL, 0, mac);
    free(tmp);
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (uint8_t)(mac[i] ^ blob[12 + i]);
    if (!diff) {
      res = (uint8_t *)malloc(ctl);
      memcpy(res, blob + 44, ctl);
      chacha20(ek, blob, res, ctl);
      *outlen = ctl;
    }
  }
  memset(key, 0, 32); memset(ek, 0, 32); memset(mk, 0, 32);
  unmap(&a);
  return res;
}

/* ── Node-API（运行时从宿主进程解析） ───────────────────────────── */
typedef struct napi_env__ *napi_env;
typedef struct napi_value__ *napi_value;
typedef struct napi_callback_info__ *napi_callback_info;
typedef int napi_status;
typedef napi_value (*napi_callback)(napi_env, napi_callback_info);
static napi_status (*p_create_function)(napi_env, const char *, size_t, napi_callback, void *, napi_value *);
static napi_status (*p_set_named_property)(napi_env, napi_value, const char *, napi_value);
static napi_status (*p_get_cb_info)(napi_env, napi_callback_info, size_t *, napi_value *, napi_value *, void **);
static napi_status (*p_get_value_string_utf8)(napi_env, napi_value, char *, size_t, size_t *);
static napi_status (*p_get_buffer_info)(napi_env, napi_value, void **, size_t *);
static napi_status (*p_create_buffer_copy)(napi_env, size_t, const void *, void **, napi_value *);
static napi_status (*p_get_null)(napi_env, napi_value *);
static napi_status (*p_create_int32)(napi_env, int32_t, napi_value *);
static napi_status (*p_create_string_utf8)(napi_env, const char *, size_t, napi_value *);

static void *sym(const char *name) {
#if defined(_WIN32)
  void *p = (void *)GetProcAddress(GetModuleHandleW(NULL), name);
  if (!p) p = (void *)GetProcAddress(GetModuleHandleA(S(S_NODEDLL)), name);
  return p;
#else
  return dlsym(RTLD_DEFAULT, name);
#endif
}

/* o(编号, 包装值Buffer) → 明文 Buffer | null */
static napi_value fn_open(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value argv[2], ret;
  p_get_cb_info(env, info, &argc, argv, NULL, NULL);
  p_get_null(env, &ret);
  if (argc < 2) return ret;
  char id[80];
  size_t idl = 0;
  if (p_get_value_string_utf8(env, argv[0], id, sizeof(id), &idl) != 0) return ret;
  void *w; size_t wl;
  if (p_get_buffer_info(env, argv[1], &w, &wl) != 0 || wl != 32) return ret;
  size_t n = 0;
  uint8_t *plain = open_payload(id, (const uint8_t *)w, &n);
  if (plain) {
    p_create_buffer_copy(env, n, plain, NULL, &ret);
    memset(plain, 0, n);
    free(plain);
  }
  return ret;
}
/* e() → 原生反调试标志（用于上报） */
static napi_value fn_env(napi_env env, napi_callback_info info) {
  (void)info;
  napi_value r;
  if (g_dbg < 0) g_dbg = dbg_flags();
  p_create_int32(env, g_dbg | dbg_flags(), &r);
  return r;
}
/* m() → 原生度量值（加载器 / asar 头 / 代码段，十六进制，供服务端核对） */
static napi_value fn_measure(napi_env env, napi_callback_info info) {
  (void)info;
  char hex[3 * 65 + 1];
  static const char *H = "0123456789abcdef";
  size_t k = 0;
  for (int j = 0; j < 3; j++) {
    for (int i = 0; i < 32; i++) { hex[k++] = H[g_measure[j][i] >> 4]; hex[k++] = H[g_measure[j][i] & 15]; }
    hex[k++] = '|';
  }
  hex[k - 1] = 0;
  napi_value r;
  p_create_string_utf8(env, hex, (size_t)-1, &r);
  return r;
}

EXPORT int32_t node_api_module_get_api_version_v1(void) { return 8; }

EXPORT napi_value napi_register_module_v1(napi_env env, napi_value exports) {
  p_create_function = sym(S(S_N1));
  p_set_named_property = sym(S(S_N2));
  p_get_cb_info = sym(S(S_N3));
  p_get_value_string_utf8 = sym(S(S_N4));
  p_get_buffer_info = sym(S(S_N5));
  p_create_buffer_copy = sym(S(S_N6));
  p_get_null = sym(S(S_N7));
  p_create_int32 = sym(S(S_N8));
  p_create_string_utf8 = sym(S(S_N9));
  if (!p_create_function || !p_set_named_property || !p_get_cb_info || !p_get_value_string_utf8 || !p_get_buffer_info || !p_create_buffer_copy || !p_get_null || !p_create_int32 || !p_create_string_utf8) return exports;
  paths();
  g_dbg = dbg_flags();
  harden_process();
  start_watchdog();
  napi_value f;
  p_create_function(env, "o", 1, fn_open, NULL, &f);
  p_set_named_property(env, exports, "o", f);
  p_create_function(env, "e", 1, fn_env, NULL, &f);
  p_set_named_property(env, exports, "e", f);
  p_create_function(env, "m", 1, fn_measure, NULL, &f);
  p_set_named_property(env, exports, "m", f);
  return exports;
}
