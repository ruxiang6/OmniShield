/*
 * SLB-Shield 安卓原生核心（每次加固重新生成 + 编译；arm64-v8a / armeabi-v7a / x86_64 / x86 同一份源码）。
 *
 * 不链接任何系统库：系统调用用内联汇编直接发起，Frida / Xposed 在 libc 上的 hook 对这里无效。
 * 业务 DEX 的解密密钥在这里派生，环境检查不是 if 分支，而是混进密钥：
 *   D  = HKDF(ikm = sha256(Java 种子) ⊕ 内嵌秘密 ⊕ 自身代码段哈希 ⊕ 环境混入, salt = 签名证书 SHA-256, "slb-android/v2")
 *   DK = W(本 ABI 的包装值，公开) ⊕ D
 * 原生库被打补丁（代码段哈希变）、被调试 / 注入（环境混入非 0）→ 算出的 DK 错误 → 业务 DEX 解不出。
 * 另提供环境检测（TracerPid、Frida 内存映射 / 线程、libc 关键函数 inline hook）给 Java 层按策略上报 / 处置。
 */
#include <stdint.h>
#include <stddef.h>
#include "jni.h"
#include "gen.h" /* 构建时生成：NS_M（掩码后的内嵌秘密）、C_MASK、常量表、加密字符串表、ABI 名、JNI 类名 */
/*@@SHIELD_SUPPORT@@*/

#define HIDDEN __attribute__((visibility("hidden")))
#define EXPORT __attribute__((visibility("default")))

/* ── 编译器可能隐式调用的内存函数（不依赖 libc） ─────────────── */
HIDDEN void *memcpy(void *d, const void *s, size_t n) {
  uint8_t *a = (uint8_t *)d;
  const uint8_t *b = (const uint8_t *)s;
  while (n--) *a++ = *b++;
  return d;
}
HIDDEN void *memset(void *d, int c, size_t n) {
  uint8_t *a = (uint8_t *)d;
  while (n--) *a++ = (uint8_t)c;
  return d;
}
HIDDEN void *memmove(void *d, const void *s, size_t n) {
  uint8_t *a = (uint8_t *)d;
  const uint8_t *b = (const uint8_t *)s;
  if (a < b) while (n--) *a++ = *b++;
  else { a += n; b += n; while (n--) *--a = *--b; }
  return d;
}
#if defined(__arm__)
HIDDEN void __aeabi_memcpy(void *d, const void *s, size_t n) { memcpy(d, s, n); }
HIDDEN void __aeabi_memcpy4(void *d, const void *s, size_t n) { memcpy(d, s, n); }
HIDDEN void __aeabi_memcpy8(void *d, const void *s, size_t n) { memcpy(d, s, n); }
HIDDEN void __aeabi_memset(void *d, size_t n, int c) { memset(d, c, n); }
HIDDEN void __aeabi_memset4(void *d, size_t n, int c) { memset(d, c, n); }
HIDDEN void __aeabi_memset8(void *d, size_t n, int c) { memset(d, c, n); }
HIDDEN void __aeabi_memclr(void *d, size_t n) { memset(d, 0, n); }
HIDDEN void __aeabi_memclr4(void *d, size_t n) { memset(d, 0, n); }
HIDDEN void __aeabi_memclr8(void *d, size_t n) { memset(d, 0, n); }
#endif

/* ── 系统调用（内联汇编） ───────────────────────────────── */
#if defined(__aarch64__)
#define NR_openat 56
#define NR_close 57
#define NR_read 63
#define NR_lseek 62
#define NR_mmap 222
#define NR_munmap 215
#define NR_getdents64 61
#define NR_getpid 172
#define NR_clock_gettime 113
#define NR_write 64
#define NR_fsync 82
#define NR_renameat 38
#define NR_mprotect 226
#define NR_pvr 270
#define NR_pwrite64 68
static long sc(long n, long a, long b, long c, long d, long e, long f) {
  register long x8 __asm__("x8") = n;
  register long x0 __asm__("x0") = a;
  register long x1 __asm__("x1") = b;
  register long x2 __asm__("x2") = c;
  register long x3 __asm__("x3") = d;
  register long x4 __asm__("x4") = e;
  register long x5 __asm__("x5") = f;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
  return x0;
}
#elif defined(__arm__)
#define NR_openat 322
#define NR_close 6
#define NR_read 3
#define NR_lseek 19
#define NR_mmap 192 /* mmap2：偏移以 4096 为单位 */
#define NR_munmap 91
#define NR_getdents64 217
#define NR_getpid 20
#define NR_clock_gettime 263
#define NR_write 4
#define NR_fsync 118
#define NR_renameat 329
#define NR_mprotect 125
#define NR_pvr 376
static long sc(long n, long a, long b, long c, long d, long e, long f) {
  register long r7 __asm__("r7") = n;
  register long r0 __asm__("r0") = a;
  register long r1 __asm__("r1") = b;
  register long r2 __asm__("r2") = c;
  register long r3 __asm__("r3") = d;
  register long r4 __asm__("r4") = e;
  register long r5 __asm__("r5") = f;
  __asm__ volatile("svc #0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5) : "memory", "cc");
  return r0;
}
#elif defined(__x86_64__)
#define NR_openat 257
#define NR_close 3
#define NR_read 0
#define NR_lseek 8
#define NR_mmap 9
#define NR_munmap 11
#define NR_getdents64 217
#define NR_getpid 39
#define NR_clock_gettime 228
#define NR_write 1
#define NR_fsync 74
#define NR_renameat 264
#define NR_mprotect 10
#define NR_pvr 310
static long sc(long n, long a, long b, long c, long d, long e, long f) {
  long ret;
  register long r10 __asm__("r10") = d;
  register long r8 __asm__("r8") = e;
  register long r9 __asm__("r9") = f;
  __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory", "cc");
  return ret;
}
#elif defined(__i386__)
#define NR_openat 295
#define NR_close 6
#define NR_read 3
#define NR_lseek 19
#define NR_mmap 192
#define NR_munmap 91
#define NR_getdents64 220
#define NR_getpid 20
#define NR_clock_gettime 265
#define NR_write 4
#define NR_fsync 118
#define NR_renameat 302
#define NR_mprotect 125
#define NR_pvr 347
static long sc(long n, long a, long b, long c, long d, long e, long f) {
  long args[6] = {a, b, c, d, e, f};
  long *p = args;
  long ret;
  /* ebx 是 PIC 的 GOT 寄存器、ebp 是帧指针：参数放数组，在汇编里自己保存 / 换入 */
  __asm__ volatile("push %%ebx\n push %%ebp\n push %%esi\n push %%edi\n"
                   "mov 0(%%ecx), %%ebx\n mov 8(%%ecx), %%edx\n mov 12(%%ecx), %%esi\n mov 16(%%ecx), %%edi\n mov 20(%%ecx), %%ebp\n mov 4(%%ecx), %%ecx\n"
                   "int $0x80\n pop %%edi\n pop %%esi\n pop %%ebp\n pop %%ebx"
                   : "=a"(ret), "+c"(p) : "a"(n) : "edx", "memory", "cc");
  return ret;
}
#endif
#define AT_FDCWD (-100)
static int sys_open(const char *p) { return (int)sc(NR_openat, AT_FDCWD, (long)p, 0 /* O_RDONLY */, 0, 0, 0); }
static long sys_read(int fd, void *b, size_t n) { return sc(NR_read, fd, (long)b, (long)n, 0, 0, 0); }
static void sys_close(int fd) { sc(NR_close, fd, 0, 0, 0, 0, 0); }
static long sys_size(int fd) { return sc(NR_lseek, fd, 0, 2 /* SEEK_END */, 0, 0, 0); }
static void *sys_map(int fd, size_t n) {
  long r = sc(NR_mmap, 0, (long)n, 1 /* PROT_READ */, 2 /* MAP_PRIVATE */, fd, 0);
  return (r < 0 && r > -4096) ? 0 : (void *)r;
}
static void sys_unmap(void *p, size_t n) { sc(NR_munmap, (long)p, (long)n, 0, 0, 0, 0); }
/* 安全读内存（process_vm_readv 读自身）：地址失效时返回错误而不是崩溃，用于读别的线程可能正在释放的映射 */
static int safe_read(uintptr_t addr, void *buf, size_t n) {
  struct { void *base; size_t len; } local = {buf, n}, remote = {(void *)addr, n};
  return sc(NR_pvr, sc(NR_getpid, 0, 0, 0, 0, 0, 0), (long)&local, 1, (long)&remote, 1, 0) == (long)n;
}

/* ── 字符串 / 小工具 ────────────────────────────────────── */
static char sbuf[S_COUNT][96];
static int sdone[S_COUNT];
static const char *S(int i) {
  if (!sdone[i]) {
    const volatile unsigned char *p = (const volatile unsigned char *)S_DATA + S_OFF[i];
    const volatile unsigned char *kk = (const volatile unsigned char *)S_KEY;
    int n = S_LEN[i];
    for (int k = 0; k < n; k++) sbuf[i][k] = (char)(p[k] ^ kk[(k * 13 + i) % sizeof(S_KEY)]);
    sbuf[i][n] = 0;
    sdone[i] = 1;
  }
  return sbuf[i];
}
static size_t slen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static int sfind(const char *h, size_t hn, const char *nd) {
  size_t nn = slen(nd);
  for (size_t i = 0; i + nn <= hn; i++) {
    size_t k = 0;
    while (k < nn && (h[i + k] | 0x20) == (nd[k] | 0x20)) k++;
    if (k == nn) return 1;
  }
  return 0;
}
static int seq(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }

/* ── SHA-256 / HMAC / HKDF（常量以掩码存放，运行时还原） ───────── */
typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t n; } sha256_ctx;
static uint32_t K256[64], SHA_IV[8];
static void crypto_init(void) {
  static int done = 0;
  if (done) return;
  const volatile uint32_t *m = (const volatile uint32_t *)&C_MASK;
  for (int i = 0; i < 64; i++) K256[i] = K256_M[i] ^ *m;
  for (int i = 0; i < 8; i++) SHA_IV[i] = IV_M[i] ^ *m;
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
static void sha_init(sha256_ctx *c) { crypto_init(); memcpy(c->h, SHA_IV, 32); c->len = 0; c->n = 0; }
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
static void hmac(const uint8_t *key, size_t kl, const void *a, size_t al, uint8_t out[32]) {
  uint8_t k[64], ip[64], op[64], ih[32];
  memset(k, 0, 64);
  memcpy(k, key, kl > 64 ? 64 : kl);
  for (int i = 0; i < 64; i++) { ip[i] = k[i] ^ 0x36; op[i] = k[i] ^ 0x5c; }
  sha256_ctx c; sha_init(&c); sha_update(&c, ip, 64); sha_update(&c, a, al); sha_final(&c, ih);
  sha_init(&c); sha_update(&c, op, 64); sha_update(&c, ih, 32); sha_final(&c, out);
}
static void hkdf(const uint8_t ikm[32], const uint8_t *salt, size_t sl, const char *info, uint8_t out[32]) {
  uint8_t prk[32], tmp[64];
  size_t il = slen(info);
  hmac(salt, sl, ikm, 32, prk);
  memcpy(tmp, info, il);
  tmp[il] = 1;
  hmac(prk, 32, tmp, il + 1, out);
}

/* ── 内存映射表扫描（/proc/self/maps 按行回调） ──────────────── */
typedef int (*line_cb)(const char *line, size_t n, void *ctx);
static void each_line(const char *path, line_cb cb, void *ctx) {
  int fd = sys_open(path);
  if (fd < 0) return;
  char buf[4096], line[512];
  size_t ln = 0;
  long n;
  while ((n = sys_read(fd, buf, sizeof(buf))) > 0) {
    for (long i = 0; i < n; i++) {
      if (buf[i] == '\n' || ln == sizeof(line) - 1) {
        line[ln] = 0;
        if (cb(line, ln, ctx)) { sys_close(fd); return; }
        ln = 0;
      } else line[ln++] = buf[i];
    }
  }
  sys_close(fd);
}
static uintptr_t hexnum(const char **p) {
  uintptr_t v = 0;
  for (;; (*p)++) {
    char c = **p;
    if (c >= '0' && c <= '9') v = v * 16 + (uintptr_t)(c - '0');
    else if (c >= 'a' && c <= 'f') v = v * 16 + (uintptr_t)(c - 'a' + 10);
    else break;
  }
  return v;
}

/* 1. 调试器：TracerPid 非 0 */
static int tracer_cb(const char *l, size_t n, void *ctx) {
  const char *k = S(SI_TRACER);
  size_t kl = slen(k);
  for (size_t i = 0; i < kl; i++) if (l[i] != k[i]) return 0;
  const char *p = l + kl;
  while (*p == ' ' || *p == '\t') p++;
  *(int *)ctx = !(p[0] == '0' && (p[1] == 0 || p[1] == ' '));
  return 1;
}
static int traced(void) { int t = 0; each_line(S(SI_STATUS), tracer_cb, &t); return t; }

/* 2. Frida / 注入框架：内存映射特征 */
static int inj_cb(const char *l, size_t n, void *ctx) {
  for (int i = SI_INJ0; i <= SI_INJ_LAST; i++) if (sfind(l, n, S(i))) { *(int *)ctx = 1; return 1; }
  return 0;
}
static int injected(void) { int t = 0; each_line(S(SI_MAPS), inj_cb, &t); return t; }

/* 3. Frida 线程名（/proc/self/task/<tid>/comm） */
static int frida_threads(void) {
  int fd = sys_open(S(SI_TASK));
  if (fd < 0) return 0;
  char buf[2048];
  long n;
  int hit = 0;
  while (!hit && (n = sc(NR_getdents64, fd, (long)buf, sizeof(buf), 0, 0, 0)) > 0) {
    for (long off = 0; off < n;) {
      unsigned short reclen = *(unsigned short *)(buf + off + 16);
      const char *name = buf + off + 19;
      if (name[0] >= '0' && name[0] <= '9') {
        char path[64], comm[32];
        const char *t = S(SI_TASK);
        size_t a = slen(t), b = slen(name);
        if (a + b + 7 < sizeof(path)) {
          memcpy(path, t, a); path[a] = '/'; memcpy(path + a + 1, name, b); memcpy(path + a + 1 + b, "/comm", 6);
          int cf = sys_open(path);
          if (cf >= 0) {
            long cn = sys_read(cf, comm, sizeof(comm) - 1);
            sys_close(cf);
            if (cn > 0) {
              comm[cn] = 0;
              for (int i = SI_THR0; i <= SI_THR_LAST; i++) if (sfind(comm, (size_t)cn, S(i))) hit = 1;
            }
          }
        }
      }
      off += reclen;
    }
  }
  sys_close(fd);
  return hit;
}

/* 4. libc 关键函数 inline hook：内存里的函数头 ≠ 磁盘上 libc 文件里的原始字节 */
typedef struct { uintptr_t base; char path[256]; } libmap_t;
static int libc_cb(const char *l, size_t n, void *ctx) {
  libmap_t *m = (libmap_t *)ctx;
  const char *p = l;
  uintptr_t start = hexnum(&p);
  /* 只取文件偏移为 0 的那段映射（ELF 头所在，即加载基址） */
  const char *q = p;
  while (*q && *q != ' ') q++;
  while (*q == ' ') q++;
  while (*q && *q != ' ') q++; /* 权限 */
  while (*q == ' ') q++;
  const char *offp = q;
  uintptr_t off = hexnum(&offp);
  const char *path = l + n;
  while (path > l && path[-1] != ' ') path--;
  size_t pl = slen(path);
  const char *suffix = S(SI_LIBC);
  size_t sl = slen(suffix);
  if (off == 0 && pl > sl && seq(path + pl - sl, suffix) && pl < sizeof(m->path)) {
    m->base = start;
    memcpy(m->path, path, pl + 1);
    return 1;
  }
  return 0;
}
#if defined(__LP64__)
typedef struct { unsigned char e_ident[16]; uint16_t e_type, e_machine; uint32_t e_version; uint64_t e_entry, e_phoff, e_shoff; uint32_t e_flags; uint16_t e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx; } Ehdr;
typedef struct { uint32_t p_type, p_flags; uint64_t p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align; } Phdr;
typedef struct { uint32_t sh_name, sh_type; uint64_t sh_flags, sh_addr, sh_offset, sh_size; uint32_t sh_link, sh_info; uint64_t sh_addralign, sh_entsize; } Shdr;
typedef struct { uint32_t st_name; unsigned char st_info, st_other; uint16_t st_shndx; uint64_t st_value, st_size; } Sym;
#else
typedef struct { unsigned char e_ident[16]; uint16_t e_type, e_machine; uint32_t e_version, e_entry, e_phoff, e_shoff, e_flags; uint16_t e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx; } Ehdr;
typedef struct { uint32_t p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align; } Phdr;
typedef struct { uint32_t sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize; } Shdr;
typedef struct { uint32_t st_name, st_value, st_size; unsigned char st_info, st_other; uint16_t st_shndx; } Sym;
#endif
static int libc_hooked(void) {
  libmap_t m;
  memset(&m, 0, sizeof(m));
  each_line(S(SI_MAPS), libc_cb, &m);
  if (!m.base) return 0;
  int fd = sys_open(m.path);
  if (fd < 0) return 0;
  long size = sys_size(fd);
  const uint8_t *f = size > 0 ? (const uint8_t *)sys_map(fd, (size_t)size) : 0;
  sys_close(fd);
  if (!f) return 0;
  int hooked = 0;
  const Ehdr *eh = (const Ehdr *)f;
  if ((size_t)size > sizeof(Ehdr) && eh->e_ident[0] == 0x7f && eh->e_shoff && eh->e_shoff + (uint64_t)eh->e_shnum * sizeof(Shdr) <= (uint64_t)size) {
    const Shdr *sh = (const Shdr *)(f + eh->e_shoff);
    const Phdr *ph = (const Phdr *)(f + eh->e_phoff);
    uintptr_t first = (uintptr_t)-1;
    for (int i = 0; i < eh->e_phnum; i++) if (ph[i].p_type == 1 && ph[i].p_vaddr < first) first = (uintptr_t)ph[i].p_vaddr;
    first &= ~(uintptr_t)4095;
    for (int i = 0; i < eh->e_shnum && !hooked; i++) {
      if (sh[i].sh_type != 11 /* SHT_DYNSYM */ || sh[i].sh_link >= eh->e_shnum) continue;
      const Sym *sym = (const Sym *)(f + sh[i].sh_offset);
      const char *str = (const char *)(f + sh[sh[i].sh_link].sh_offset);
      size_t cnt = (size_t)(sh[i].sh_size / sizeof(Sym));
      for (size_t k = 0; k < cnt && !hooked; k++) {
        if (!sym[k].st_value || (sym[k].st_info & 0xf) != 2 /* STT_FUNC */) continue;
        const char *nm = str + sym[k].st_name;
        int want = 0;
        for (int j = SI_FN0; j <= SI_FN_LAST; j++) if (seq(nm, S(j))) want = 1;
        if (!want) continue;
        uintptr_t va = (uintptr_t)sym[k].st_value & ~(uintptr_t)1; /* Thumb 函数地址最低位为 1 */
        /* 虚拟地址 → 文件偏移 */
        for (int j = 0; j < eh->e_phnum; j++) {
          if (ph[j].p_type != 1 || va < ph[j].p_vaddr || va + 16 > ph[j].p_vaddr + ph[j].p_filesz) continue;
          const uint8_t *disk = f + (va - ph[j].p_vaddr + ph[j].p_offset);
          const volatile uint8_t *mem = (const volatile uint8_t *)(m.base + va - first);
          for (int b = 0; b < 16; b++) if (mem[b] != disk[b]) { hooked = 1; break; }
          break;
        }
      }
    }
  }
  sys_unmap((void *)f, (size_t)size);
  return hooked;
}

/* 5. 自身代码段哈希：找到本库的加载基址，按内存里的程序头哈希可执行段 */
typedef struct { uintptr_t addr, base; } self_t;
static int self_cb(const char *l, size_t n, void *ctx) {
  self_t *s = (self_t *)ctx;
  const char *p = l;
  uintptr_t a = hexnum(&p);
  p++;
  uintptr_t b = hexnum(&p);
  while (*p == ' ') p++;
  /* 本函数所在映射之前、最近一个以 ELF 头开头的可读映射就是本库基址
     （库直接从 APK 里映射时，maps 里的路径是 APK、偏移不为 0，不能按偏移判断） */
  /* 只看文件映射（.so / .apk，不会被 GC 释放）；读 ELF 魔数走 safe_read */
  const char *path = p;
  for (int f = 0; f < 4 && *path; f++) { while (*path && *path != ' ') path++; while (*path == ' ') path++; }
  uint32_t mg = 0;
  if (p[0] == 'r' && a <= s->addr && path[0] == '/' && safe_read(a, &mg, 4) && mg == 0x464c457fu) s->base = a;
  if (s->addr >= a && s->addr < b) return 1;
  return 0;
}
static void self_hash(uint8_t out[32]) {
  self_t s;
  s.addr = (uintptr_t)&self_hash;
  s.base = 0;
  each_line(S(SI_MAPS), self_cb, &s);
  sha256_ctx c;
  sha_init(&c);
  if (s.base) {
    const Ehdr *eh = (const Ehdr *)s.base;
    const Phdr *ph = (const Phdr *)(s.base + eh->e_phoff);
    for (int i = 0; i < eh->e_phnum; i++)
      if (ph[i].p_type == 1 && (ph[i].p_flags & 1 /* PF_X */)) sha_update(&c, (const void *)(s.base + ph[i].p_vaddr), (size_t)ph[i].p_filesz);
  }
  sha_final(&c, out);
}


/* ── 在进程内存里按 ELF 导出表找系统库函数（不经 dlopen，绕开命名空间限制） ── */
typedef struct { uintptr_t base; char path[256]; const char *suffix; } libfind_t;
static int libfind_cb(const char *l, size_t n, void *ctx) {
  libfind_t *m = (libfind_t *)ctx;
  const char *p = l;
  uintptr_t start = hexnum(&p);
  const char *q = p;
  while (*q && *q != ' ') q++;
  while (*q == ' ') q++;
  while (*q && *q != ' ') q++;
  while (*q == ' ') q++;
  const char *offp = q;
  uintptr_t off = hexnum(&offp);
  const char *path = l + n;
  while (path > l && path[-1] != ' ') path--;
  size_t pl = slen(path), sl = slen(m->suffix);
  if (off == 0 && pl > sl && seq(path + pl - sl, m->suffix) && pl < sizeof(m->path)) {
    m->base = start;
    memcpy(m->path, path, pl + 1);
    return 1;
  }
  return 0;
}
static int sprefix(const char *s, const char *p) { while (*p && *s == *p) { s++; p++; } return *p == 0; }
static void *lib_sym_ex(const char *suffix, const char *name, int prefix);
static void *lib_sym(const char *suffix, const char *name) { return lib_sym_ex(suffix, name, 0); }
static void *lib_sym_prefix(const char *suffix, const char *name) { return lib_sym_ex(suffix, name, 1); }
static void *lib_sym_ex(const char *suffix, const char *name, int prefix) {
  libfind_t m;
  memset(&m, 0, sizeof(m));
  m.suffix = suffix;
  each_line(S(SI_MAPS), libfind_cb, &m);
  if (!m.base) return 0;
  int fd = sys_open(m.path);
  if (fd < 0) return 0;
  long size = sys_size(fd);
  const uint8_t *f = size > 0 ? (const uint8_t *)sys_map(fd, (size_t)size) : 0;
  sys_close(fd);
  if (!f) return 0;
  void *res = 0;
  const Ehdr *eh = (const Ehdr *)f;
  if (eh->e_ident[0] == 0x7f && eh->e_shoff && eh->e_shoff + (uint64_t)eh->e_shnum * sizeof(Shdr) <= (uint64_t)size) {
    const Shdr *sh = (const Shdr *)(f + eh->e_shoff);
    const Phdr *ph = (const Phdr *)(f + eh->e_phoff);
    uintptr_t first = (uintptr_t)-1;
    for (int i = 0; i < eh->e_phnum; i++) if (ph[i].p_type == 1 && ph[i].p_vaddr < first) first = (uintptr_t)ph[i].p_vaddr;
    first &= ~(uintptr_t)4095;
    for (int i = 0; i < eh->e_shnum && !res; i++) {
      if (sh[i].sh_type != 11 || sh[i].sh_link >= eh->e_shnum) continue;
      const Sym *sym = (const Sym *)(f + sh[i].sh_offset);
      const char *str = (const char *)(f + sh[sh[i].sh_link].sh_offset);
      size_t cnt = (size_t)(sh[i].sh_size / sizeof(Sym));
      for (size_t k = 0; k < cnt; k++)
        if (sym[k].st_value && sym[k].st_shndx && (prefix ? sprefix(str + sym[k].st_name, name) : seq(str + sym[k].st_name, name))) { res = (void *)(m.base + (uintptr_t)sym[k].st_value - first); break; }
    }
  }
  sys_unmap((void *)f, (size_t)size);
  return res;
}

/* ── ChaCha20（常量掩码存放）：按文件偏移生成密钥流，任意位置读写都能对齐 ── */
static uint32_t SIGMA[4];
static void chacha_init(void) {
  static int done = 0;
  if (done) return;
  const volatile uint32_t *m = (const volatile uint32_t *)&C_MASK;
  for (int i = 0; i < 4; i++) SIGMA[i] = SIGMA_M[i] ^ *m;
  done = 1;
}
#define ROTL(a, b) (((a) << (b)) | ((a) >> (32 - (b))))
#define QR(a, b, c, d) a += b; d ^= a; d = ROTL(d, 16); c += d; b ^= c; b = ROTL(b, 12); a += b; d ^= a; d = ROTL(d, 8); c += d; b ^= c; b = ROTL(b, 7);
static void chacha_block(const uint8_t key[32], uint32_t ctr, uint32_t n0, uint32_t n1, uint8_t out[64]) {
  uint32_t x[16], j[16];
  chacha_init();
  for (int i = 0; i < 4; i++) j[i] = SIGMA[i];
  for (int i = 0; i < 8; i++) j[4 + i] = (uint32_t)key[i * 4] | (uint32_t)key[i * 4 + 1] << 8 | (uint32_t)key[i * 4 + 2] << 16 | (uint32_t)key[i * 4 + 3] << 24;
  j[12] = ctr; j[13] = n0; j[14] = n1; j[15] = 0x534c4230u;
  for (int i = 0; i < 16; i++) x[i] = j[i];
  for (int r = 0; r < 10; r++) {
    QR(x[0], x[4], x[8], x[12]) QR(x[1], x[5], x[9], x[13]) QR(x[2], x[6], x[10], x[14]) QR(x[3], x[7], x[11], x[15])
    QR(x[0], x[5], x[10], x[15]) QR(x[1], x[6], x[11], x[12]) QR(x[2], x[7], x[8], x[13]) QR(x[3], x[4], x[9], x[14])
  }
  for (int i = 0; i < 16; i++) { uint32_t v = x[i] + j[i]; out[i * 4] = v; out[i * 4 + 1] = v >> 8; out[i * 4 + 2] = v >> 16; out[i * 4 + 3] = v >> 24; }
}
/* type：1 主库 2 WAL 3 日志 4 临时；偏移的高 32 位放进 nonce，单文件可到 2^64 字节 */
static void ks_xor(const uint8_t key[32], uint32_t type, uint64_t off, uint8_t *buf, size_t len) {
  uint8_t blk[64];
  while (len) {
    uint64_t bn = off >> 6;
    size_t skip = (size_t)(off & 63), take = 64 - skip < len ? 64 - skip : len;
    chacha_block(key, (uint32_t)bn, type, (uint32_t)(bn >> 32), blk);
    for (size_t i = 0; i < take; i++) buf[i] ^= blk[skip + i];
    buf += take; off += take; len -= take;
  }
}

/* ── SQLite VFS 结构（与 sqlite3.h 一致） ─────────────── */
typedef long long sq_i64;
typedef struct sq_file { const struct sq_io *pMethods; } sq_file;
typedef struct sq_io {
  int iVersion;
  int (*xClose)(sq_file *);
  int (*xRead)(sq_file *, void *, int, sq_i64);
  int (*xWrite)(sq_file *, const void *, int, sq_i64);
  int (*xTruncate)(sq_file *, sq_i64);
  int (*xSync)(sq_file *, int);
  int (*xFileSize)(sq_file *, sq_i64 *);
  int (*xLock)(sq_file *, int);
  int (*xUnlock)(sq_file *, int);
  int (*xCheckReservedLock)(sq_file *, int *);
  int (*xFileControl)(sq_file *, int, void *);
  int (*xSectorSize)(sq_file *);
  int (*xDeviceCharacteristics)(sq_file *);
  int (*xShmMap)(sq_file *, int, int, int, void volatile **);
  int (*xShmLock)(sq_file *, int, int, int);
  void (*xShmBarrier)(sq_file *);
  int (*xShmUnmap)(sq_file *, int);
  int (*xFetch)(sq_file *, sq_i64, int, void **);
  int (*xUnfetch)(sq_file *, sq_i64, void *);
} sq_io;
typedef struct sq_vfs {
  int iVersion, szOsFile, mxPathname;
  struct sq_vfs *pNext;
  const char *zName;
  void *pAppData;
  int (*xOpen)(struct sq_vfs *, const char *, sq_file *, int, int *);
  void *rest[15]; /* xDelete … xNextSystemCall：原样沿用默认 VFS 的实现 */
} sq_vfs;
typedef struct { sq_file base; sq_file *real; int mode; uint32_t type; } efile;
static sq_vfs *g_base;
static sq_vfs g_vfs;
static uint8_t g_dbkey[32];
/* 延迟取密钥（Android 10 等：壳初始化时 Keystore 还拿不到应用 Context）：第一次打开数据库时经 JNI 回调 Java 取密钥并迁移明文库 */
static volatile int g_key_state; /* 0 未就绪（延迟） 1 就绪 2 不可用（保持明文） */
static volatile int g_key_lock;
static JavaVM *g_vm;
static jclass g_ncls;
static jmethodID g_dk;
static char g_dbdir[200];
static int migrate(const char *dir);
static void key_ready(void) {
  if (g_key_state) return;
  while (__atomic_exchange_n(&g_key_lock, 1, __ATOMIC_ACQUIRE)) { }
  if (!g_key_state) {
    int st = 2;
    JNIEnv *env = 0;
    int attached = 0;
    if (g_vm && (*g_vm)->GetEnv(g_vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
      if ((*g_vm)->AttachCurrentThread(g_vm, &env, 0) == JNI_OK) attached = 1; else env = 0;
    }
    if (env && g_ncls && g_dk) {
      jbyteArray k = (jbyteArray)(*env)->CallStaticObjectMethod(env, g_ncls, g_dk);
      if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
      else if (k && (*env)->GetArrayLength(env, k) == 32) {
        (*env)->GetByteArrayRegion(env, k, 0, 32, (jbyte *)g_dbkey);
        st = 1;
      }
    }
    if (attached) (*g_vm)->DetachCurrentThread(g_vm);
    if (st == 1 && g_dbdir[0]) migrate(g_dbdir);
    g_key_state = st;
  }
  __atomic_store_n(&g_key_lock, 0, __ATOMIC_RELEASE);
}
static char g_pre[4][160];
static int g_npre;

static sq_file *R(sq_file *f) { return ((efile *)f)->real; }
static int e_close(sq_file *f) { sq_file *r = R(f); return r->pMethods ? r->pMethods->xClose(r) : 0; }
static int e_read(sq_file *f, void *buf, int amt, sq_i64 off) {
  efile *e = (efile *)f;
  int rc = e->real->pMethods->xRead(e->real, buf, amt, off);
  if (e->mode && (rc == 0 || rc == 522 /* SQLITE_IOERR_SHORT_READ */)) {
    size_t n = (size_t)amt;
    if (rc == 522) {
      sq_i64 sz = 0;
      e->real->pMethods->xFileSize(e->real, &sz);
      n = sz > off ? (size_t)(sz - off) : 0;
      if (n > (size_t)amt) n = (size_t)amt;
    }
    ks_xor(g_dbkey, e->type, (uint64_t)off, (uint8_t *)buf, n);
  }
  return rc;
}
static int e_write(sq_file *f, const void *buf, int amt, sq_i64 off) {
  efile *e = (efile *)f;
  if (!e->mode) return e->real->pMethods->xWrite(e->real, buf, amt, off);
  uint8_t tmp[4096];
  int done = 0;
  while (done < amt) {
    int c = amt - done < (int)sizeof(tmp) ? amt - done : (int)sizeof(tmp);
    memcpy(tmp, (const uint8_t *)buf + done, (size_t)c);
    ks_xor(g_dbkey, e->type, (uint64_t)(off + done), tmp, (size_t)c);
    int rc = e->real->pMethods->xWrite(e->real, tmp, c, off + done);
    if (rc) return rc;
    done += c;
  }
  return 0;
}
static int e_trunc(sq_file *f, sq_i64 n) { return R(f)->pMethods->xTruncate(R(f), n); }
static int e_sync(sq_file *f, int fl) { return R(f)->pMethods->xSync(R(f), fl); }
static int e_size(sq_file *f, sq_i64 *p) { return R(f)->pMethods->xFileSize(R(f), p); }
static int e_lock(sq_file *f, int l) { return R(f)->pMethods->xLock(R(f), l); }
static int e_unlock(sq_file *f, int l) { return R(f)->pMethods->xUnlock(R(f), l); }
static int e_crl(sq_file *f, int *p) { return R(f)->pMethods->xCheckReservedLock(R(f), p); }
static int e_fc(sq_file *f, int op, void *a) { return R(f)->pMethods->xFileControl(R(f), op, a); }
static int e_ss(sq_file *f) { return R(f)->pMethods->xSectorSize(R(f)); }
static int e_dc(sq_file *f) { return R(f)->pMethods->xDeviceCharacteristics(R(f)); }
static int e_shmmap(sq_file *f, int i, int s, int b, void volatile **p) { return R(f)->pMethods->xShmMap(R(f), i, s, b, p); }
static int e_shmlock(sq_file *f, int o, int n, int fl) { return R(f)->pMethods->xShmLock(R(f), o, n, fl); }
static void e_shmbar(sq_file *f) { R(f)->pMethods->xShmBarrier(R(f)); }
static int e_shmunmap(sq_file *f, int d) { return R(f)->pMethods->xShmUnmap(R(f), d); }
/* 版本 2：不提供 xFetch（内存映射读写会绕开加解密），SQLite 自动退回普通读写 */
static const sq_io g_io = {2, e_close, e_read, e_write, e_trunc, e_sync, e_size, e_lock, e_unlock, e_crl, e_fc, e_ss, e_dc, e_shmmap, e_shmlock, e_shmbar, e_shmunmap, 0, 0};

static const uint8_t DB_MAGIC[16] = {'S', 'Q', 'L', 'i', 't', 'e', ' ', 'f', 'o', 'r', 'm', 'a', 't', ' ', '3', 0};
static const uint8_t JR_MAGIC[8] = {0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7};
static int bytes_eq(const uint8_t *a, const uint8_t *b, size_t n) { for (size_t i = 0; i < n; i++) if (a[i] != b[i]) return 0; return 1; }
/* 文件头是否为明文（旧版本留下的 / 外部拷进来的明文库照常可读） */
static int plain_header(uint32_t type, const uint8_t *h, long n) {
  if (type == 1) return n >= 16 && bytes_eq(h, DB_MAGIC, 16);
  if (type == 2) return n >= 4 && h[0] == 0x37 && h[1] == 0x7f && h[2] == 0x06 && (h[3] == 0x82 || h[3] == 0x83);
  if (type == 3) { uint8_t z[8] = {0}; return n >= 8 && (bytes_eq(h, JR_MAGIC, 8) || bytes_eq(h, z, 8)); }
  return 1;
}
static int under_prefix(const char *p) {
  for (int i = 0; i < g_npre; i++) {
    const char *a = g_pre[i], *b = p;
    while (*a && *a == *b) { a++; b++; }
    if (!*a) return 1;
  }
  return 0;
}
static int e_open(sq_vfs *v, const char *name, sq_file *f, int flags, int *out) {
  efile *e = (efile *)f;
  e->real = (sq_file *)(e + 1);
  e->real->pMethods = 0;
  e->mode = 0;
  e->type = (flags & 0x100) ? 1 : (flags & 0x80000) ? 2 : (flags & 0x800) ? 3 : (flags & (0x200 | 0x1000 | 0x2000 | 0x4000)) ? 4 : 0;
  /* 延迟模式：第一次打开本应用数据库之前取密钥并迁移明文库（必须在打开文件之前，否则迁移的改名会让 SQLite 判定「数据库被移动」） */
  if (e->type && name && under_prefix(name)) key_ready();
  int rc = g_base->xOpen(g_base, name, e->real, flags, out);
  if (rc) { f->pMethods = 0; return rc; }
  if (e->type && name && under_prefix(name) && g_key_state == 1) {
    sq_i64 sz = 0;
    e->real->pMethods->xFileSize(e->real, &sz);
    if (sz == 0) e->mode = 1;
    else {
      uint8_t h[16];
      memset(h, 0, sizeof(h));
      int r = e->real->pMethods->xRead(e->real, h, sz < 16 ? (int)sz : 16, 0);
      e->mode = (r == 0 || r == 522) && !plain_header(e->type, h, sz < 16 ? (long)sz : 16);
    }
  }
  f->pMethods = &g_io;
  return 0;
}

/* 首次启动：把数据库目录里已有的明文库 / WAL 转成密文（写临时文件 → fsync → 原子改名，中途断电不损坏原文件） */
static int convert_file(const char *path, uint32_t type) {
  int fd = sys_open(path);
  if (fd < 0) return 0;
  uint8_t buf[4096];
  long n = sys_read(fd, buf, 16);
  if (n <= 0 || !plain_header(type, buf, n) || (type == 3)) { sys_close(fd); return 0; }
  sc(NR_lseek, fd, 0, 0, 0, 0, 0);
  char tmp[300];
  size_t pl = slen(path);
  if (pl + 8 >= sizeof(tmp)) { sys_close(fd); return 0; }
  memcpy(tmp, path, pl);
  memcpy(tmp + pl, ".slbtmp", 8);
  int out = (int)sc(NR_openat, AT_FDCWD, (long)tmp, 0x241 /* O_WRONLY|O_CREAT|O_TRUNC */, 0600, 0, 0);
  if (out < 0) { sys_close(fd); return 0; }
  uint64_t off = 0;
  int ok = 1;
  while ((n = sys_read(fd, buf, sizeof(buf))) > 0) {
    ks_xor(g_dbkey, type, off, buf, (size_t)n);
    if (sc(NR_write, out, (long)buf, n, 0, 0, 0) != n) { ok = 0; break; }
    off += (uint64_t)n;
  }
  if (n < 0) ok = 0;
  sys_close(fd);
  if (ok && sc(NR_fsync, out, 0, 0, 0, 0, 0) != 0) ok = 0;
  sys_close(out);
  if (!ok || sc(NR_renameat, AT_FDCWD, (long)tmp, AT_FDCWD, (long)path, 0, 0) != 0) return -1;
  return 1;
}
static int migrate(const char *dir) {
  int fd = sys_open(dir);
  if (fd < 0) return 0;
  char buf[2048];
  long n;
  int count = 0;
  size_t dl = slen(dir);
  while ((n = sc(NR_getdents64, fd, (long)buf, sizeof(buf), 0, 0, 0)) > 0) {
    for (long off = 0; off < n;) {
      unsigned short reclen = *(unsigned short *)(buf + off + 16);
      unsigned char dtype = *(unsigned char *)(buf + off + 18);
      const char *name = buf + off + 19;
      size_t nl = slen(name);
      off += reclen;
      if (dtype != 8 /* DT_REG */ || name[0] == '.' || dl + nl + 2 > 290) continue;
      uint32_t type = 1;
      if (nl > 4 && seq(name + nl - 4, "-wal")) type = 2;
      else if ((nl > 4 && seq(name + nl - 4, "-shm")) || (nl > 8 && seq(name + nl - 8, "-journal")) || (nl > 7 && seq(name + nl - 7, ".slbtmp"))) continue;
      char path[300];
      memcpy(path, dir, dl); path[dl] = '/'; memcpy(path + dl + 1, name, nl + 1);
      if (convert_file(path, type) > 0) count++;
    }
  }
  sys_close(fd);
  return count;
}

/* d(数据库密钥, 应用数据目录前缀（\n 分隔）, 数据库目录) → 已转换的明文文件数；负数表示没能接管 SQLite */
static jint JNICALL n_d(JNIEnv *env, jclass cls, jbyteArray key, jstring prefixes, jstring dbdir) {
  int lazy = key == 0;
  if (!lazy) {
    if ((*env)->GetArrayLength(env, key) != 32) return -1;
    (*env)->GetByteArrayRegion(env, key, 0, 32, (jbyte *)g_dbkey);
  } else {
    (*env)->GetJavaVM(env, &g_vm);
    g_ncls = (jclass)(*env)->NewGlobalRef(env, cls);
    g_dk = (*env)->GetStaticMethodID(env, cls, S(SI_MDK), S(SI_SDK));
    if (!g_dk) { (*env)->ExceptionClear(env); return -5; }
  }
  const char *ps = (*env)->GetStringUTFChars(env, prefixes, 0);
  g_npre = 0;
  for (const char *p = ps; *p && g_npre < 4;) {
    size_t k = 0;
    while (p[k] && p[k] != '\n') k++;
    if (k && k < sizeof(g_pre[0]) - 1) { memcpy(g_pre[g_npre], p, k); g_pre[g_npre][k] = 0; g_npre++; }
    p += k + (p[k] ? 1 : 0);
  }
  (*env)->ReleaseStringUTFChars(env, prefixes, ps);
  typedef sq_vfs *(*find_t)(const char *);
  typedef int (*reg_t)(sq_vfs *, int);
  find_t find = (find_t)lib_sym(S(SI_SQLITE), S(SI_VFSFIND));
  reg_t reg = (reg_t)lib_sym(S(SI_SQLITE), S(SI_VFSREG));
  if (!find || !reg) return -2;
  sq_vfs *base = find(0);
  if (!base) return -3;
  if (base->xOpen == e_open) return 0; /* 已接管 */
  const char *dd = (*env)->GetStringUTFChars(env, dbdir, 0);
  g_base = base;
  int migrated = 0;
  if (!lazy) {
    migrated = migrate(dd); /* 先迁移、再接管：迁移时还没有任何数据库被打开 */
    g_key_state = 1;
  } else {
    size_t dl = slen(dd);
    if (dl < sizeof(g_dbdir)) memcpy(g_dbdir, dd, dl + 1);
  }
  (*env)->ReleaseStringUTFChars(env, dbdir, dd);
  size_t sz = base->iVersion >= 3 ? sizeof(sq_vfs) : base->iVersion == 2 ? sizeof(sq_vfs) - 3 * sizeof(void *) : sizeof(sq_vfs) - 4 * sizeof(void *);
  memcpy(&g_vfs, base, sz);
  g_vfs.zName = S(SI_VFSNAME);
  g_vfs.pNext = 0;
  g_vfs.szOsFile = (int)((sizeof(efile) + 7) & ~(size_t)7) + base->szOsFile;
  g_vfs.xOpen = e_open;
  if (reg(&g_vfs, 1) != 0) return -4;
  return migrated;
}


/* ── 防内存 dump：业务 DEX 加载后，抹掉 ART 内存副本里的魔数 / 校验和 / 签名（ART 打开后不再使用这些字段），
      按 DEX 头特征搜索的一键脱壳工具找不到它。只处理校验和与本次加固业务 DEX 一致的副本 ── */
typedef struct { const uint32_t *sums; int n; int wiped; } wipe_t;
static void wipe_range(uintptr_t a, uintptr_t b, int prot, wipe_t *w) {
  int opened = 0;
  for (uintptr_t p = a; p + 0x70 <= b; p += 4) {
    const volatile uint8_t *h = (const volatile uint8_t *)p;
    if (h[0] != 'd' || h[1] != 'e' || h[2] != 'x' || h[3] != '\n' || h[7] != 0) continue;
    uint32_t sum = (uint32_t)h[8] | (uint32_t)h[9] << 8 | (uint32_t)h[10] << 16 | (uint32_t)h[11] << 24;
    int ours = 0;
    for (int i = 0; i < w->n; i++) if (w->sums[i] == sum) ours = 1;
    if (!ours) continue;
    /* 只读打开的文件以共享方式映射时（Android 8.x 从 vdex 映射的 dex）不能加写权限：mprotect 失败就跳过整段，不能硬写 */
    if (!opened) {
      if (!(prot & 2) && sc(NR_mprotect, (long)a, (long)(b - a), 3 /* RW */, 0, 0, 0) != 0) return;
      opened = 1;
    }
    volatile uint8_t *m = (volatile uint8_t *)p;
    /* map_list（DEX 末尾的段目录）：深度搜索型脱壳工具靠它反推 DEX 起点并重建各表；ART 打开 DEX 后不再读它。
       在本段范围内才抹（file_size 与 map_off 字段本身保留：ART 与函数抽取回填用来识别 DEX） */
    uint32_t mo = (uint32_t)m[52] | (uint32_t)m[53] << 8 | (uint32_t)m[54] << 16 | (uint32_t)m[55] << 24;
    if (mo >= 0x70 && p + mo + 4 <= b) {
      volatile uint8_t *ml = m + mo;
      uint32_t cnt = (uint32_t)ml[0] | (uint32_t)ml[1] << 8 | (uint32_t)ml[2] << 16 | (uint32_t)ml[3] << 24;
      if (cnt > 0 && cnt < 64 && p + mo + 4 + cnt * 12 <= b)
        for (uint32_t i = 0; i < 4 + cnt * 12; i++) ml[i] = (uint8_t)(ml[i] * 13u + i * 29u + 0xa5);
    }
    for (int i = 0; i < 32; i++) m[i] = (uint8_t)(m[i + 64] * 31u + (uint8_t)i * 7u + 0x5a);
    /* header_size / endian_tag / link：魔数抹掉后，工具会改用「0x70 + 0x12345678」重新定位文件头；ART 打开后不再读这几个字段 */
    for (int i = 36; i < 52; i++) m[i] = (uint8_t)(m[i + 24] * 17u + (uint8_t)i * 3u + 0x3c);
    w->wiped++;
  }
  if (opened && !(prot & 2)) sc(NR_mprotect, (long)a, (long)(b - a), prot, 0, 0, 0);
}
static int wipe_cb(const char *l, size_t n, void *ctx) {
  const char *p = l;
  uintptr_t a = hexnum(&p);
  p++;
  uintptr_t b = hexnum(&p);
  while (*p == ' ') p++;
  if (p[0] != 'r') return 0;
  int prot = 1 | (p[1] == 'w' ? 2 : 0) | (p[2] == 'x' ? 4 : 0);
  /* 路径 = 第 6 个字段起的整段（映射名里可能有空格，如 [anon:dalvik-DEX data]） */
  const char *path = p;
  for (int f = 0; f < 4 && *path; f++) { while (*path && *path != ' ') path++; while (*path == ' ') path++; }
  /* 只看 ART 存放内存 DEX 的区域（[anon:dalvik-DEX data]）与已删除文件的映射（低版本落盘加载后删除的 DEX）。
     已删除文件只认应用数据目录（/data/…）下的真实文件：/memfd:jit-cache (deleted) 等 JIT 代码缓存（各 64 MB）也带 (deleted)，
     扫它们会把从未用过的页全部读进内存（实测 PSS 多出约 118 MB）；原生库（.so）不会是 DEX */
  size_t pl = slen(path);
  int dexdata = sfind(path, pl, "dex data") != 0;
  int deleted = sfind(path, pl, "(deleted)") != 0 && path[0] == '/' && path[1] == 'd' && path[2] == 'a' && path[3] == 't' && path[4] == 'a' && path[5] == '/' && !sfind(path, pl, ".so ");
  if (!dexdata && !deleted) return 0;
  if (b - a > (64u << 20)) return 0;
  wipe_range(a, b, prot, (wipe_t *)ctx);
  return 0;
}
static jint JNICALL n_w(JNIEnv *env, jclass cls, jintArray sums) {
  jint n = (*env)->GetArrayLength(env, sums);
  if (n <= 0 || n > 64) return 0;
  uint32_t buf[64];
  (*env)->GetIntArrayRegion(env, sums, 0, n, (jint *)buf);
  wipe_t w;
  w.sums = buf; w.n = n; w.wiped = 0;
  each_line(S(SI_MAPS), wipe_cb, &w);
  return w.wiped;
}


/* ── DEX 函数抽取的运行时回填：hook ART 的 ClassLinker::LoadMethod，类被加载时才把方法指令写回 ART 内存里的 DEX ── */
typedef struct { uint32_t midx, code_off, len, data; } fx_entry;
typedef struct { uint32_t file_size, map_off, n; fx_entry *e; int32_t *by_midx; uint32_t nmidx; uint8_t *begin; int opened, all; } fx_dex;
static fx_dex g_fx[16];
static int g_nfx, g_fx_bad, g_fx_ok, g_fx_put, g_off_pos;
static uint32_t g_fx_dbg[4]; /* 诊断：第一次不匹配时的 midx / off / 按 midx 查到的 code_off / 按 off 是否命中 */
static uint8_t *g_fx_blob;
static uint8_t g_fx_key[32];
static void (*g_orig_lm)(void *, void *, void *, void *, void *);

static void *anon_map(size_t n) {
  long r = sc(NR_mmap, 0, (long)n, 3, 0x22 /* MAP_PRIVATE|MAP_ANONYMOUS */, -1, 0);
  return (r < 0 && r > -4096) ? 0 : (void *)r;
}
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* 写回一个条目：指令在内存里也只以密文保存（ChaCha20），写回时才解密 */
static int g_memfd = -2;
static void fx_put(fx_dex *d, fx_entry *x) {
  g_fx_put++;
  uint8_t *dst = d->begin + x->code_off + 16;
#if defined(NR_pwrite64)
  /* 经 /proc/self/mem 写回（内核按调试器写入处理，无视页面只读属性）：ART 会把 DEX 内存反复设回只读，不与它抢 mprotect */
  if (g_memfd == -2) g_memfd = sys_open(S(SI_PROCMEM)) >= 0 ? (int)sc(NR_openat, AT_FDCWD, (long)S(SI_PROCMEM), 2 /* O_RDWR */, 0, 0, 0) : -1;
  if (g_memfd >= 0) {
    uint8_t buf[2048];
    uint32_t done = 0;
    int ok = 1;
    while (done < x->len) {
      uint32_t c = x->len - done < sizeof(buf) ? x->len - done : (uint32_t)sizeof(buf);
      memcpy(buf, g_fx_blob + x->data + done, c);
      ks_xor(g_fx_key, 7, x->data + done, buf, c);
      if (sc(NR_pwrite64, g_memfd, (long)buf, (long)c, (long)(uintptr_t)(dst + done), 0, 0) != (long)c) { ok = 0; break; }
      done += c;
    }
    if (ok) return;
  }
#endif
  uintptr_t a = (uintptr_t)dst & ~(uintptr_t)4095;
  sc(NR_mprotect, (long)a, (long)(((uintptr_t)dst + x->len + 4095 - a) & ~(uintptr_t)4095), 3, 0, 0, 0);
  memcpy(dst, g_fx_blob + x->data, x->len);
  ks_xor(g_fx_key, 7, x->data, dst, x->len);
}
static void fx_all(fx_dex *d) {
  if (d->all) return;
  for (uint32_t i = 0; i < d->n; i++) fx_put(d, &d->e[i]);
  d->all = 1;
}
static fx_dex *fx_find(const uint8_t *begin) {
  uint32_t fs = rd32(begin + 32), mo = rd32(begin + 52);
  for (int i = 0; i < g_nfx; i++)
    if (g_fx[i].file_size == fs && g_fx[i].map_off == mo) {
      if (!g_fx[i].begin) g_fx[i].begin = (uint8_t *)begin;
      return g_fx[i].begin == begin ? &g_fx[i] : 0;
    }
  return 0;
}
static fx_entry *fx_by_off(fx_dex *d, uint32_t off) {
  uint32_t lo = 0, hi = d->n;
  while (lo < hi) {
    uint32_t mid = (lo + hi) / 2;
    if (d->e[mid].code_off < off) lo = mid + 1; else hi = mid;
  }
  return lo < d->n && d->e[lo].code_off == off ? &d->e[lo] : 0;
}
/* LoadMethod(this, const DexFile&, const ClassAccessor::Method&, klass, ArtMethod*)：Method 里 +0x18 方法序号、+0x24 code_off（64 位） */
static void hook_lm(void *self, void *dexfile, void *method, void *klass, void *art) {
  const uint8_t *begin = *(const uint8_t **)((uint8_t *)dexfile + sizeof(void *));
  fx_dex *d = begin ? fx_find(begin) : 0;
  if (d && !d->all) {
    if (g_fx_bad) fx_all(d);
    else {
      uint32_t midx = *(uint32_t *)((uint8_t *)method + 0x18);
      fx_entry *a = midx < d->nmidx && d->by_midx[midx] >= 0 ? &d->e[d->by_midx[midx]] : 0;
      /* 结构体布局因系统版本而异：方法序号默认在 +0x18，code_off 的位置运行时学习。
         未学到前，在 +0x10..+0x3c 里独立找「命中某条抽取记录」的字段：命中了却与按序号查到的不一致 → 布局不符，整体写回。
         这样序号偏移、code_off 偏移任一不对都会被发现，不会出现「抽掉的方法没写回」 */
      fx_entry *b = 0;
      int bad = 0;
      if (!g_off_pos) {
        int kb = 0;
        for (int k = 0x10; k <= 0x3c && !kb; k += 4) { uint32_t v = *(uint32_t *)((uint8_t *)method + k); if (v && fx_by_off(d, v)) kb = k; }
        if (a) {
          for (int k = 0x10; k <= 0x3c; k += 4) if (*(uint32_t *)((uint8_t *)method + k) == a->code_off) { g_off_pos = k; break; }
          if (!g_off_pos) bad = 1;
          else b = a;
        } else if (kb) bad = 1;
      } else {
        uint32_t off = *(uint32_t *)((uint8_t *)method + g_off_pos);
        b = off ? fx_by_off(d, off) : 0;
        if (a != b) bad = 1;
      }
      if (!bad) { if (a) fx_put(d, a); }
      else {
        uint32_t off = g_off_pos > 0 ? *(uint32_t *)((uint8_t *)method + g_off_pos) : 0;
        g_fx_dbg[0] = midx; g_fx_dbg[1] = off; g_fx_dbg[2] = a ? a->code_off : 0xffffffffu; g_fx_dbg[3] = b ? b->midx : 0xffffffffu;
        g_fx_bad = 1;
        fx_all(d); /* 结构与预期不符（其他系统版本）：整个 DEX 一次写回，安全退回 */
      }
    }
  }
  g_orig_lm(self, dexfile, method, klass, art);
}

/* 在 maps 的相邻映射之间找离 target 最近、且在 ±120MB 内的空闲页 */
typedef struct { uintptr_t target, prev, best; } gap_t;
static int gap_cb(const char *l, size_t n, void *ctx) {
  gap_t *g = (gap_t *)ctx;
  const char *p = l;
  uintptr_t a = hexnum(&p);
  p++;
  uintptr_t b = hexnum(&p);
  if (g->prev && a >= g->prev + 4096) {
    /* 间隙 [prev, a)：取离 target 最近的一页（单页间隙也可用；MAP_FIXED_NOREPLACE / 分配后校验保证不覆盖已有映射） */
    uintptr_t lo = g->prev, hi = a - 4096;
    uintptr_t c = g->target < lo ? lo : g->target > hi ? hi : g->target;
    c &= ~(uintptr_t)4095;
    long d = (long)c - (long)g->target;
    long bd = g->best ? (long)g->best - (long)g->target : (1L << 40);
    if (d < 0) d = -d;
    if (bd < 0) bd = -bd;
    if (d < (127L << 20) && d < bd) g->best = c;
  }
  g->prev = b;
  return 0;
}
#if defined(__aarch64__)
static void flush_icache(uintptr_t a, size_t n) {
  uint64_t ctr;
  __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
  uintptr_t dl = (uintptr_t)4 << ((ctr >> 16) & 15), il = (uintptr_t)4 << (ctr & 15);
  for (uintptr_t p = a & ~(dl - 1); p < a + n; p += dl) __asm__ volatile("dc cvau, %0" ::"r"(p) : "memory");
  __asm__ volatile("dsb ish" ::: "memory");
  for (uintptr_t p = a & ~(il - 1); p < a + n; p += il) __asm__ volatile("ic ivau, %0" ::"r"(p) : "memory");
  __asm__ volatile("dsb ish\n isb" ::: "memory");
}
static int pc_relative(uint32_t i) {
  return (i & 0x1f000000) == 0x10000000 || (i & 0x7c000000) == 0x14000000 || (i & 0xff000010) == 0x54000000 ||
         (i & 0x7e000000) == 0x34000000 || (i & 0x7e000000) == 0x36000000 || (i & 0x3b000000) == 0x18000000;
}
/* 单指令 hook：只把函数第一条指令原子替换为 b 近跳板（±128MB），并发执行的线程要么看到旧指令要么看到新指令 */
static int install_lm_hook(void) {
  void *t = lib_sym_prefix(S(SI_LIBART), S(SI_LMSYM));
  if (!t) return -1;
  uintptr_t T = (uintptr_t)t;
  uint32_t first = *(volatile uint32_t *)T;
  if (pc_relative(first)) return -2;
  /* 跳板必须在 T 的 ±128MB 内（b 指令范围）：从 maps 里找 T 附近的空闲间隙，MAP_FIXED_NOREPLACE 精确分配 */
  gap_t g;
  g.target = T; g.prev = 0; g.best = 0;
  each_line(S(SI_MAPS), gap_cb, &g);
  uint8_t *isl = 0;
  if (g.best) {
    long r = sc(NR_mmap, (long)g.best, 4096, 3, 0x22 | 0x100000 /* MAP_FIXED_NOREPLACE */, -1, 0);
    if (!(r < 0 && r > -4096)) {
      long dist = (long)r - (long)T;
      if (dist > -(127L << 20) && dist < (127L << 20)) isl = (uint8_t *)r;
      else sys_unmap((void *)r, 4096);
    }
  }
  if (!isl) return -3;
  uint32_t *w = (uint32_t *)isl;
  w[0] = 0x58000050; w[1] = 0xd61f0200; *(uint64_t *)(isl + 8) = (uint64_t)(uintptr_t)hook_lm;  /* 入口：跳到 hook */
  w[4] = first; w[5] = 0x58000050; w[6] = 0xd61f0200; *(uint64_t *)(isl + 28) = (uint64_t)(T + 4); /* 原函数：首条指令 + 跳回 T+4 */
  if (sc(NR_mprotect, (long)isl, 4096, 5, 0, 0, 0) != 0) return -4;
  flush_icache((uintptr_t)isl, 64);
  g_orig_lm = (void (*)(void *, void *, void *, void *, void *))(isl + 16);
  uintptr_t pg = T & ~(uintptr_t)4095;
  if (sc(NR_mprotect, (long)pg, 8192, 7, 0, 0, 0) != 0) return -5;
  *(volatile uint32_t *)T = 0x14000000u | (uint32_t)((((intptr_t)isl - (intptr_t)T) >> 2) & 0x3ffffff);
  flush_icache(T, 4);
  sc(NR_mprotect, (long)pg, 8192, 5, 0, 0, 0);
  /* Android 11+ 的后台校验会在创建加载器后把整个 DEX 的类全部加载一遍（只是为下次启动缓存校验结果），
     会让按需回填失效：把它的第一条指令换成 ret（单条指令原子写入），功能不受影响 */
  void *bv = lib_sym_prefix(S(SI_LIBART), S(SI_BVSYM));
  if (bv) {
    uintptr_t B = (uintptr_t)bv, bp = B & ~(uintptr_t)4095;
    if (sc(NR_mprotect, (long)bp, 8192, 7, 0, 0, 0) == 0) {
      *(volatile uint32_t *)B = 0xd65f03c0u; /* ret */
      flush_icache(B, 4);
      sc(NR_mprotect, (long)bp, 8192, 5, 0, 0, 0);
    }
  }
  return 1;
}
#else
static int install_lm_hook(void) { return 0; }
#endif

/* x(抽取表（明文，已解压）, 表密钥) → 1 已接管（运行时按需回填）；≤0 未接管（由 Java 在加载前全部写回） */
static jint JNICALL n_x(JNIEnv *env, jclass cls, jbyteArray table) {
  jint n = (*env)->GetArrayLength(env, table);
  if (n == 16) { (*env)->SetByteArrayRegion(env, table, 0, 16, (const jbyte *)g_fx_dbg); return g_fx_bad ? -100 : g_fx_put; } /* 诊断查询 */
  if (n < 4 || g_fx_ok) return 0;
  uint8_t *t = (uint8_t *)anon_map((size_t)n);
  if (!t) return -10;
  (*env)->GetByteArrayRegion(env, table, 0, n, (jbyte *)t);
  uint32_t nd = rd32(t), off = 4;
  if (nd > 16) return -11;
  uint32_t total = 0;
  for (uint32_t i = 0; i < nd; i++) { total += rd32(t + off + 8); off += 12 + rd32(t + off + 8) * 12; }
  fx_entry *ents = (fx_entry *)anon_map(sizeof(fx_entry) * (total + 1));
  if (!ents) return -12;
  /* 指令区就地用随机密钥加密，只在写回时解密 */
  for (int i = 0; i < 32; i++) g_fx_key[i] = (uint8_t)(t[i & 3] ^ (uint8_t)((uintptr_t)ents >> (i & 7)) ^ (uint8_t)(uintptr_t)ents ^ (uint8_t)i ^ NS_X[i]);
  g_fx_blob = t + off;
  uint32_t data = 0, e = 0;
  off = 4;
  for (uint32_t i = 0; i < nd; i++) {
    fx_dex *d = &g_fx[i];
    d->file_size = rd32(t + off); d->map_off = rd32(t + off + 4); d->n = rd32(t + off + 8);
    off += 12;
    d->e = ents + e;
    uint32_t maxm = 0;
    for (uint32_t k = 0; k < d->n; k++, off += 12) {
      fx_entry *x = &ents[e++];
      x->midx = rd32(t + off); x->code_off = rd32(t + off + 4); x->len = rd32(t + off + 8); x->data = data;
      ks_xor(g_fx_key, 7, data, g_fx_blob + data, x->len);
      data += x->len;
      if (x->midx + 1 > maxm) maxm = x->midx + 1;
    }
    d->nmidx = maxm;
    d->by_midx = (int32_t *)anon_map(sizeof(int32_t) * (maxm + 1));
    if (!d->by_midx) return -13;
    for (uint32_t k = 0; k < maxm; k++) d->by_midx[k] = -1;
    for (uint32_t k = 0; k < d->n; k++) d->by_midx[d->e[k].midx] = (int32_t)k;
  }
  g_nfx = (int)nd;
  int r = install_lm_hook();
  if (r == 1) g_fx_ok = 1;
  return r;
}

/* ── 对外（JNI） ──────────────────────────────────────── */
static int env_flags(void) {
  int f = 0;
  if (traced()) f |= 1;
  if (injected()) f |= 2;
  if (frida_threads()) f |= 4;
  if (libc_hooked()) f |= 8;
  return f;
}

/* k(sha256(种子), 证书哈希, 本 ABI 包装值, 混入模式) → 业务 DEX 密钥 */
static jbyteArray JNICALL n_k(JNIEnv *env, jclass cls, jbyteArray seedHash, jbyteArray cert, jbyteArray wrap, jint mode) {
  uint8_t sh[32], ch[32], w[32], t[32], ikm[32], d[32];
  if ((*env)->GetArrayLength(env, seedHash) != 32 || (*env)->GetArrayLength(env, cert) != 32 || (*env)->GetArrayLength(env, wrap) != 32) return 0;
  (*env)->GetByteArrayRegion(env, seedHash, 0, 32, (jbyte *)sh);
  (*env)->GetByteArrayRegion(env, cert, 0, 32, (jbyte *)ch);
  (*env)->GetByteArrayRegion(env, wrap, 0, 32, (jbyte *)w);
  self_hash(t);
  int f = env_flags() & mode;
  const volatile uint8_t *ns = (const volatile uint8_t *)NS_M;
  for (int i = 0; i < 32; i++) ikm[i] = (uint8_t)(sh[i] ^ ns[i] ^ NS_X[i] ^ t[i] ^ (uint8_t)(f * 0x9d));
  hkdf(ikm, ch, 32, S(SI_INFO), d);
  for (int i = 0; i < 32; i++) d[i] ^= w[i];
  jbyteArray r = (*env)->NewByteArray(env, 32);
  if (r) (*env)->SetByteArrayRegion(env, r, 0, 32, (const jbyte *)d);
  return r;
}
static jint JNICALL n_e(JNIEnv *env, jclass cls) { return env_flags(); }
static jstring JNICALL n_a(JNIEnv *env, jclass cls) { return (*env)->NewStringUTF(env, S(SI_ABI)); }

/* 7. 防变速（GM-092）：同一时刻读三种内核时钟（REALTIME / MONOTONIC / BOOTTIME），
 * 一份经系统调用直接读（变速器 hook libc / vDSO 管不到），一份经 libc 的 clock_gettime（游戏引擎走的路径）。
 * out[0..2] 系统调用，out[3..5] libc（取不到填 -1），单位纳秒；Java 层再取自己的时钟，隔一段时间比速率 */
typedef struct { long s, ns; } kts_t;
typedef int (*cgt_t)(int, kts_t *);
static cgt_t g_cgt;
static int g_cgt_done;
static jint JNICALL n_c(JNIEnv *env, jclass cls, jlongArray o) {
  static const int ids[3] = {0 /* REALTIME */, 1 /* MONOTONIC */, 7 /* BOOTTIME */};
  jlong v[6];
  if (!g_cgt_done) { g_cgt = (cgt_t)lib_sym(S(SI_LIBC), S(SI_CGT)); g_cgt_done = 1; }
  for (int i = 0; i < 3; i++) {
    kts_t a, b;
    v[i] = sc(NR_clock_gettime, ids[i], (long)&a, 0, 0, 0, 0) == 0 ? (jlong)a.s * 1000000000LL + a.ns : -1;
    v[3 + i] = g_cgt && g_cgt(ids[i], &b) == 0 ? (jlong)b.s * 1000000000LL + b.ns : -1;
  }
  if ((*env)->GetArrayLength(env, o) < 6) return -1;
  (*env)->SetLongArrayRegion(env, o, 0, 6, v);
  return 0;
}

/* 6. 应用 SO 防 Hook（BK-013）：加壳时记录的「解密后 .text 哈希」与内存里实际代码比对
 * spec 重复 [u8 名字长度][名字][u32 .text 相对库基址偏移][u32 长度][32 字节 SHA-256]；返回第一个不符的序号（1 起），全部一致或未加载返回 0 */
typedef struct { const char *name; size_t nl; uintptr_t base; } sobase_t;
static int sobase_cb(const char *l, size_t n, void *ctx) {
  sobase_t *s = (sobase_t *)ctx;
  const char *p = l;
  uintptr_t a = hexnum(&p);
  const char *q = p;
  for (int f = 0; f < 2 && *q; f++) { while (*q && *q != ' ') q++; while (*q == ' ') q++; }
  const char *offp = q;
  uintptr_t off = hexnum(&offp);
  const char *path = q;
  for (int f = 0; f < 3 && *path; f++) { while (*path && *path != ' ') path++; while (*path == ' ') path++; }
  size_t pl = slen(path);
  /* 路径可能带「 (deleted)」后缀（落地即删） */
  const char *del = " (deleted)";
  if (pl > 10 && seq(path + pl - 10, del)) pl -= 10;
  if (off != 0 || pl <= s->nl || path[pl - s->nl - 1] != '/') return 0;
  for (size_t i = 0; i < s->nl; i++) if (path[pl - s->nl + i] != s->name[i]) return 0;
  s->base = a;
  return 1;
}
static jint JNICALL n_t(JNIEnv *env, jclass cls, jbyteArray spec) {
  jsize n = (*env)->GetArrayLength(env, spec);
  if (n <= 0 || n > 65536) return 0;
  uint8_t *b = (uint8_t *)anon_map((size_t)n);
  if (!b) return 0;
  (*env)->GetByteArrayRegion(env, spec, 0, n, (jbyte *)b);
  jint bad = 0, idx = 0;
  for (jsize p = 0; p < n && !bad;) {
    idx++;
    size_t nl = b[p++];
    if (p + nl + 8 + 32 > (size_t)n) break;
    char name[256];
    memcpy(name, b + p, nl);
    name[nl] = 0;
    p += nl;
    uint32_t off = rd32(b + p), size = rd32(b + p + 4);
    p += 8;
    const uint8_t *want = b + p;
    p += 32;
    sobase_t sb;
    sb.name = name;
    sb.nl = nl;
    sb.base = 0;
    each_line(S(SI_MAPS), sobase_cb, &sb);
    if (!sb.base || !size) continue;
    sha256_ctx c;
    sha_init(&c);
    uint8_t chunk[1024], got[32];
    for (uint32_t o = 0; o < size; o += sizeof(chunk)) {
      size_t t = size - o < sizeof(chunk) ? size - o : sizeof(chunk);
      if (!safe_read(sb.base + off + o, chunk, t)) { t = 0; break; }
      sha_update(&c, chunk, t);
    }
    sha_final(&c, got);
    uint8_t d = 0;
    for (int i = 0; i < 32; i++) d |= got[i] ^ want[i];
    if (d) bad = idx;
  }
  sys_unmap(b, (size_t)n);
  return bad;
}

#include "vm.inc"

EXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
  JNIEnv *env = 0;
  if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return -1;
  jclass c = (*env)->FindClass(env, S(SI_CLASS));
  if (!c) { (*env)->ExceptionClear(env); return -1; }
  JNINativeMethod m[10];
  m[0].name = (char *)S(SI_MK); m[0].signature = (char *)S(SI_SK); m[0].fnPtr = (void *)n_k;
  m[1].name = (char *)S(SI_ME); m[1].signature = (char *)S(SI_SE); m[1].fnPtr = (void *)n_e;
  m[2].name = (char *)S(SI_MA); m[2].signature = (char *)S(SI_SA); m[2].fnPtr = (void *)n_a;
  m[3].name = (char *)S(SI_MD); m[3].signature = (char *)S(SI_SD); m[3].fnPtr = (void *)n_d;
  m[4].name = (char *)S(SI_MW); m[4].signature = (char *)S(SI_SW); m[4].fnPtr = (void *)n_w;
  m[5].name = (char *)S(SI_MX); m[5].signature = (char *)S(SI_SX); m[5].fnPtr = (void *)n_x;
  m[6].name = (char *)S(SI_MY); m[6].signature = (char *)S(SI_SY); m[6].fnPtr = (void *)n_y;
  m[7].name = (char *)S(SI_MR); m[7].signature = (char *)S(SI_SR); m[7].fnPtr = (void *)n_r;
  m[8].name = (char *)S(SI_MT); m[8].signature = (char *)S(SI_ST); m[8].fnPtr = (void *)n_t;
  m[9].name = (char *)S(SI_MC); m[9].signature = (char *)S(SI_SC); m[9].fnPtr = (void *)n_c;
  if ((*env)->RegisterNatives(env, c, m, 10) != 0) { (*env)->ExceptionClear(env); return -1; }
  return JNI_VERSION_1_6;
}
