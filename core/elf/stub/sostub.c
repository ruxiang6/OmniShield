/* SLB-Shield SO 加壳加载桩（注入到应用自带的 .so 里，作为 DT_INIT 最先执行；独立环境、位置无关、只用系统调用）：
 *   1. 读 /proc/self/cmdline，进程名必须是本应用包名（或 包名:子进程）——库被拷到别的应用里加载即终止（防盗用）
 *   2. 密钥 = SHA-256(内嵌掩码材料 ‖ 包名)：即使去掉第 1 步的判断，在别的包里也解不出正确代码
 *   3. 把加密的代码段（.text / .rodata）用 ChaCha20 解密，经 /proc/self/mem 写回（不改内存保护属性，不触发 SELinux execmod）
 *   4. 调用原来的 DT_INIT（如有），之后由动态链接器照常执行 INIT_ARRAY（C++ 静态初始化等）
 */
#include <stdint.h>
#include <stddef.h>

#define HIDDEN __attribute__((visibility("hidden")))

struct slb_range { uint64_t vaddr, size; };
struct slb_params {
  uint32_t magic;
  uint32_t nrange;
  uint64_t entry_vaddr;
  uint64_t orig_init;
  struct slb_range r[8];
  uint8_t keymat[32];
  uint8_t pkg[128];
  uint32_t pkglen;
  uint32_t flags; /* 1 = 进程名不符时终止；2 = 被调试（TracerPid）即终止；4 = 可执行程序入口模式；8 = 代码哈希不符即终止 */
  uint64_t orig_entry; /* 可执行程序模式：原入口（链接地址） */
  uint8_t text_hash[32]; /* 解密后第一段（.text）的 SHA-256 */
};
HIDDEN volatile struct slb_params slb_params __attribute__((section(".data.params"))) = {0x534c4250u};

#if defined(__aarch64__)
#define NR_openat 56
#define NR_close 57
#define NR_read 63
#define NR_pwrite64 68
#define NR_exit_group 94
static long sc(long n, long a, long b, long c, long d, long e) {
  register long x8 __asm__("x8") = n, x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c, x3 __asm__("x3") = d, x4 __asm__("x4") = e;
  __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory", "cc");
  return x0;
}
#elif defined(__x86_64__)
#define NR_openat 257
#define NR_close 3
#define NR_read 0
#define NR_pwrite64 18
#define NR_exit_group 231
static long sc(long n, long a, long b, long c, long d, long e) {
  long r;
  register long r10 __asm__("r10") = d, r8 __asm__("r8") = e;
  __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8) : "rcx", "r11", "memory");
  return r;
}
#elif defined(__arm__)
#define NR_openat 322
#define NR_close 6
#define NR_read 3
#define NR_pwrite64 181
#define NR_exit_group 248
static long sc6(long n, long a, long b, long c, long d, long e, long f) {
  register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b, r2 __asm__("r2") = c, r3 __asm__("r3") = d, r4 __asm__("r4") = e, r5 __asm__("r5") = f;
  __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5) : "memory", "cc");
  return r0;
}
static long sc(long n, long a, long b, long c, long d, long e) { return sc6(n, a, b, c, d, e, 0); }
#elif defined(__i386__)
#define NR_openat 295
#define NR_close 6
#define NR_read 3
#define NR_pwrite64 181
#define NR_exit_group 252
static long sc(long n, long a, long b, long c, long d, long e) {
  long r;
  __asm__ volatile("push %%ebx\n mov %2, %%ebx\n int $0x80\n pop %%ebx" : "=a"(r) : "a"(n), "r"(a), "c"(b), "d"(c), "S"(d), "D"(e) : "memory");
  return r;
}
#endif

#include "../../native/crypto.h"

typedef void (*init_fn)(int, char **, char **);

static void die(void) { sc(NR_exit_group, 134, 0, 0, 0, 0); }

/* 被调试：/proc/self/status 里 TracerPid 不为 0 */
static int traced(void) {
  char b[1024];
  long fd = sc(NR_openat, -100, (long)"/proc/self/status", 0, 0, 0);
  if (fd < 0) return 0;
  long n = sc(NR_read, fd, (long)b, sizeof(b) - 1, 0, 0);
  sc(NR_close, fd, 0, 0, 0, 0);
  if (n <= 0) return 0;
  b[n] = 0;
  static const char T[] = "TracerPid:";
  for (long i = 0; i + 10 < n; i++) {
    int m = 1;
    for (int k = 0; k < 10; k++) if (b[i + k] != T[k]) { m = 0; break; }
    if (!m) continue;
    long j = i + 10;
    while (j < n && (b[j] == ' ' || b[j] == '\t')) j++;
    return j < n && b[j] != '0';
  }
  return 0;
}

HIDDEN __attribute__((used, section(".text.entry"))) void slb_entry(int argc, char **argv, char **envp) {
  uintptr_t base = (uintptr_t)&slb_entry - (uintptr_t)slb_params.entry_vaddr;
  /* 1. 进程名（/proc/self/cmdline 第一段） */
  char cmd[256];
  long n = 0;
  long fd = sc(NR_openat, -100, (long)"/proc/self/cmdline", 0, 0, 0);
  if (fd >= 0) {
    n = sc(NR_read, fd, (long)cmd, sizeof(cmd) - 1, 0, 0);
    sc(NR_close, fd, 0, 0, 0, 0);
  }
  if (n < 0) n = 0;
  cmd[n] = 0;
  uint32_t pl = slb_params.pkglen;
  int ok = pl > 0 && pl < 128 && (uint32_t)n >= pl;
  for (uint32_t i = 0; ok && i < pl; i++) if ((uint8_t)cmd[i] != slb_params.pkg[i]) ok = 0;
  if (ok && (uint32_t)n > pl && cmd[pl] != 0 && cmd[pl] != ':') ok = 0;
  if (!ok && (slb_params.flags & 1)) die();
  if ((slb_params.flags & 2) && traced()) die();
  /* 2. 密钥 = SHA-256(掩码材料 ‖ 实际进程的包名部分) */
  uint32_t m = 0;
  while (m < (uint32_t)n && cmd[m] && cmd[m] != ':') m++;
  if (pl == 0) m = 0; /* 不绑定包名（SDK 里的 SO，宿主未知）：密钥只由内嵌材料决定 */
  sha_t s;
  sha_init(&s);
  sha_up(&s, slb_params.keymat, 32);
  sha_up(&s, (const uint8_t *)cmd, m);
  uint8_t key[32];
  sha_fin(&s, key);
  /* 3. 解密各区段，经 /proc/self/mem 写回 */
  /* 没有要解密的区段（鸿蒙：只做虚拟化）就不打开 /proc/self/mem */
  long mem = slb_params.nrange ? sc(NR_openat, -100, (long)"/proc/self/mem", 2 /* O_RDWR */, 0, 0) : -1;
  if (mem >= 0) {
    uint8_t buf[1024], ks[64];
    for (uint32_t r = 0; r < slb_params.nrange && r < 8; r++) {
      uint64_t va = slb_params.r[r].vaddr, sz = slb_params.r[r].size;
      for (uint64_t off = 0; off < sz; off += sizeof(buf)) {
        uint64_t take = sz - off < sizeof(buf) ? sz - off : sizeof(buf);
        const volatile uint8_t *src = (const volatile uint8_t *)(base + va + off);
        for (uint64_t k = 0; k < take; k++) {
          uint64_t pos = off + k;
          if (k == 0 || (pos & 63) == 0) chacha(key, (uint32_t)(pos >> 6) + r * 0x01000000u, ks);
          buf[k] = src[k] ^ ks[pos & 63];
        }
#if defined(__i386__) || defined(__arm__)
        /* 32 位：pwrite64 的 64 位偏移按寄存器对传递（arm 需 8 字节对齐，第 4、5 个参数） */
        uint64_t addr = (uint64_t)(base + va + off);
  #if defined(__arm__)
        sc6(NR_pwrite64, mem, (long)buf, (long)take, 0, (long)(uint32_t)addr, (long)(uint32_t)(addr >> 32));
  #else
        sc(NR_pwrite64, mem, (long)buf, (long)take, (long)(uint32_t)addr, (long)(uint32_t)(addr >> 32));
  #endif
#else
        sc(NR_pwrite64, mem, (long)buf, (long)take, (long)(base + va + off), 0);
#endif
      }
    }
    sc(NR_close, mem, 0, 0, 0, 0);
    for (int i = 0; i < 32; i++) ((volatile uint8_t *)key)[i] = 0;
  } else if (slb_params.nrange) die(); /* 解不了密：继续执行就是跑密文 */
  /* 完整性：解密后的代码哈希必须与加固时一致（文件被改 / 被替换即终止） */
  if ((slb_params.flags & 8) && slb_params.nrange) {
    sha_t h;
    sha_init(&h);
    sha_up(&h, (const volatile uint8_t *)(base + slb_params.r[0].vaddr), (size_t)slb_params.r[0].size);
    uint8_t d[32];
    sha_fin(&h, d);
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= d[i] ^ slb_params.text_hash[i];
    if (diff) die();
  }
  /* 4. 原来的 DT_INIT */
  if (slb_params.orig_init) ((init_fn)(base + (uintptr_t)slb_params.orig_init))(argc, argv, envp);
}

/* 可执行程序入口模式：内核 / 动态链接器跳到这里 → 解密等 → 返回原入口的实际地址 */
HIDDEN __attribute__((used)) uintptr_t slb_exec_c(void) {
  slb_entry(0, 0, 0);
  uintptr_t base = (uintptr_t)&slb_entry - (uintptr_t)slb_params.entry_vaddr;
  return base + (uintptr_t)slb_params.orig_entry;
}
/* 跳板：保留进程启动时的寄存器（x86_64 的 rdx / arm64 的 x0 是动态链接器传来的退出回调）与栈，解密后跳到原入口 */
#if defined(__x86_64__)
__attribute__((naked, used)) void slb_exec(void) {
  __asm__ volatile("endbr64\n push %rdx\n sub $8, %rsp\n call slb_exec_c\n add $8, %rsp\n pop %rdx\n jmp *%rax\n");
}
#elif defined(__aarch64__)
__attribute__((naked, used)) void slb_exec(void) {
  __asm__ volatile("stp x0, x30, [sp, #-16]!\n bl slb_exec_c\n mov x16, x0\n ldp x0, x30, [sp], #16\n br x16\n");
}
#endif
