/* SLB-Shield Windows PE（x64）加载桩：作为新节 .slb 注入，入口点（及 TLS 回调）先到这里。
 * 独立环境、位置无关（用 ELF 目标编译成平坦映像，调用 Windows API 一律按 ms_abi），只靠 PEB 找 kernel32 导出。
 *   1. 反调试：PEB->BeingDebugged、NtGlobalFlag（堆调试标志），命中即 ExitProcess
 *   2. 解密 .text / .rdata（ChaCha20），跳过加载器已经改写过的重定位位置与加载阶段要读的结构（由加壳器给出跳过表）
 *   3. 完整性：解密后 .text（跳过表处按 0）的 SHA-256 与加固时一致，否则终止
 *   4. 跳回原入口（EXE / DLL 的 DllMain，寄存器与栈原样）
 * 重复进入（TLS 回调先解密、入口再进来）用「已知密文片段」判断是否已解密，不需要可写内存。 */
#include "../../../core/native/crypto.h"

struct pe_range { uint32_t rva, size; };
struct pe_params {
  uint32_t magic;      /* 'SLBW' */
  uint32_t nrange;
  uint32_t entry_rva;  /* slb_pe_entry 的 RVA（算装载基址） */
  uint32_t oep_rva;    /* 原入口 */
  uint32_t is_dll;
  uint32_t flags;      /* 2 反调试；8 完整性 */
  struct pe_range r[8];
  uint32_t skip_rva;   /* 跳过表（[rva, len] 对，按 rva 升序）所在 RVA */
  uint32_t nskip;
  uint32_t canary_rva; /* 已知密文片段位置（16 字节，不与跳过表重叠） */
  uint32_t pad;
  uint8_t keymat[32];
  uint8_t canary[16];
  uint8_t text_hash[32];
};
__attribute__((visibility("hidden"), used)) volatile struct pe_params slb_pe_params __attribute__((section(".data.params"))) = {0x57424c53u};

#if defined(__x86_64__)
#define WINAPI __attribute__((ms_abi))
#define PEB_LDR 0x18
#define LDR_LIST 0x20
#define ENT_BASE 0x20
#define ENT_NAMELEN 0x48
#define ENT_NAMEBUF 0x50
#define NT_EXPORT 0x88
#else
/* 32 位：Windows API 为 stdcall；PEB / LDR 结构字段为 32 位 */
#define WINAPI __attribute__((stdcall))
#define PEB_LDR 0x0c
#define LDR_LIST 0x14
#define ENT_BASE 0x10
#define ENT_NAMELEN 0x24
#define ENT_NAMEBUF 0x28
#define NT_EXPORT 0x78
#endif
typedef int (WINAPI *vp_fn)(void *, size_t, uint32_t, uint32_t *);
typedef void (WINAPI *ep_fn)(uint32_t);

extern char slb_pe_entry[];
extern char slb_ret_true[];

static uint8_t *peb(void) {
  uint8_t *p;
#if defined(__x86_64__)
  __asm__ volatile("mov %%gs:0x60, %0" : "=r"(p));
#else
  __asm__ volatile("mov %%fs:0x30, %0" : "=r"(p));
#endif
  return p;
}

static int name_eq(const uint16_t *w, uint32_t wlen, const char *a) {
  uint32_t i = 0;
  for (; a[i]; i++) {
    if (i >= wlen) return 0;
    uint16_t c = w[i];
    if (c >= 'A' && c <= 'Z') c += 32;
    if (c != (uint8_t)a[i]) return 0;
  }
  return i == wlen;
}

/* 按模块名在 PEB 的已加载模块链表里找基址 */
static uint8_t *module(const char *name) {
  uint8_t *ldr = *(uint8_t **)(peb() + PEB_LDR);
  uint8_t *head = ldr + LDR_LIST; /* InMemoryOrderModuleList */
  for (uint8_t *e = *(uint8_t **)head; e && e != head; e = *(uint8_t **)e) {
    uint16_t len = *(uint16_t *)(e + ENT_NAMELEN);
    const uint16_t *buf = *(const uint16_t **)(e + ENT_NAMEBUF);
    if (buf && name_eq(buf, len / 2, name)) return *(uint8_t **)(e + ENT_BASE);
  }
  return 0;
}

static void *export_of(uint8_t *m, const char *fn) {
  if (!m) return 0;
  uint8_t *nt = m + *(uint32_t *)(m + 0x3c);
  uint32_t erva = *(uint32_t *)(nt + NT_EXPORT), esz = *(uint32_t *)(nt + NT_EXPORT + 4);
  if (!erva) return 0;
  uint8_t *ed = m + erva;
  uint32_t n = *(uint32_t *)(ed + 0x18);
  uint32_t *funcs = (uint32_t *)(m + *(uint32_t *)(ed + 0x1c));
  uint32_t *names = (uint32_t *)(m + *(uint32_t *)(ed + 0x20));
  uint16_t *ords = (uint16_t *)(m + *(uint32_t *)(ed + 0x24));
  for (uint32_t i = 0; i < n; i++) {
    const char *s = (const char *)(m + names[i]);
    uint32_t k = 0;
    while (fn[k] && s[k] == fn[k]) k++;
    if (fn[k] || s[k]) continue;
    uint32_t rva = funcs[ords[i]];
    if (rva >= erva && rva < erva + esz) return 0; /* 转发导出：交给调用方换模块 */
    return m + rva;
  }
  return 0;
}

static void *api(const char *fn) {
  void *p = export_of(module("kernel32.dll"), fn);
  return p ? p : export_of(module("kernelbase.dll"), fn);
}

/* 给函数虚拟化解释器用（VirtualAlloc / VirtualFree） */
__attribute__((visibility("hidden"), used)) void *slb_pe_api(const char *fn) { return api(fn); }

static void die(void) {
  ep_fn ex = (ep_fn)api("ExitProcess");
  if (ex) ex(0xC0000409u);
  __builtin_trap();
}

/* ChaCha20 异或一个区段（跳过表里的位置保持原样） */
static void xor_range(uint8_t *base, uint32_t ri, const uint8_t key[32]) {
  uint32_t rva = slb_pe_params.r[ri].rva, size = slb_pe_params.r[ri].size;
  const volatile uint32_t *sk = (const volatile uint32_t *)(base + slb_pe_params.skip_rva);
  uint32_t ns = slb_pe_params.nskip, si = 0;
  uint8_t ks[64];
  uint8_t *p = base + rva;
  for (uint32_t pos = 0; pos < size; pos++) {
    if (pos == 0 || (pos & 63) == 0) chacha(key, (pos >> 6) + ri * 0x01000000u, ks);
    uint32_t a = rva + pos;
    while (si < ns && sk[si * 2] + sk[si * 2 + 1] <= a) si++;
    if (si < ns && a >= sk[si * 2]) continue;
    p[pos] ^= ks[pos & 63];
  }
}

static void unpack(uint8_t *base) {
  /* 已解密（TLS 回调先进来过）：已知密文片段已经变了 */
  const volatile uint8_t *cv = base + slb_pe_params.canary_rva;
  uint8_t same = 0;
  for (int i = 0; i < 16; i++) same |= cv[i] ^ slb_pe_params.canary[i];
  if (same) return;
  uint8_t *pb = peb();
#if defined(__x86_64__)
  const uint32_t ngf = *(volatile uint32_t *)(pb + 0xbc);
#else
  const uint32_t ngf = *(volatile uint32_t *)(pb + 0x68);
#endif
  if ((slb_pe_params.flags & 2) && (pb[2] || (ngf & 0x70))) die();
  vp_fn vp = (vp_fn)api("VirtualProtect");
  if (!vp) die();
  sha_t s;
  sha_init(&s);
  sha_up(&s, slb_pe_params.keymat, 32);
  uint8_t key[32];
  sha_fin(&s, key);
  for (uint32_t i = 0; i < slb_pe_params.nrange && i < 8; i++) {
    uint32_t old = 0, tmp;
    uint8_t *p = base + slb_pe_params.r[i].rva;
    if (!vp(p, slb_pe_params.r[i].size, 0x04 /* PAGE_READWRITE */, &old)) die();
    xor_range(base, i, key);
    vp(p, slb_pe_params.r[i].size, old, &tmp);
  }
  for (int i = 0; i < 32; i++) ((volatile uint8_t *)key)[i] = 0;
  if (slb_pe_params.flags & 8) {
    /* .text 哈希：跳过表处按 0 计（重定位后的值随装载地址变化） */
    const volatile uint32_t *sk = (const volatile uint32_t *)(base + slb_pe_params.skip_rva);
    uint32_t rva = slb_pe_params.r[0].rva, size = slb_pe_params.r[0].size, ns = slb_pe_params.nskip, si = 0;
    sha_init(&s);
    for (uint32_t pos = 0; pos < size; pos++) {
      uint32_t a = rva + pos;
      while (si < ns && sk[si * 2] + sk[si * 2 + 1] <= a) si++;
      uint8_t b = (si < ns && a >= sk[si * 2]) ? 0 : base[a];
      sha_up(&s, &b, 1);
    }
    uint8_t d[32], diff = 0;
    sha_fin(&s, d);
    for (int i = 0; i < 32; i++) diff |= d[i] ^ slb_pe_params.text_hash[i];
    if (diff) die();
  }
}

static uint8_t *image_base(void) { return (uint8_t *)slb_pe_entry - slb_pe_params.entry_rva; }

/* 入口：reason 只对 DLL 有意义（1 = DLL_PROCESS_ATTACH）；返回原入口地址 */
#if defined(__x86_64__)
#define ENTRY_CC __attribute__((ms_abi, used))
#else
#define ENTRY_CC __attribute__((cdecl, used))
#endif
ENTRY_CC uintptr_t slb_pe_c(uint32_t reason) {
  uint8_t *base = image_base();
  if (!slb_pe_params.is_dll || reason == 1) unpack(base);
  if (!slb_pe_params.oep_rva) return (uintptr_t)slb_ret_true; /* 原 DLL 没有 DllMain：返回 TRUE */
  return (uintptr_t)(base + slb_pe_params.oep_rva);
}

/* TLS 回调（排在原有回调之前）：进程附加时先解密 */
WINAPI __attribute__((used)) void slb_pe_tls(void *h, uint32_t reason, void *r) {
  (void)h;
  (void)r;
  if (reason == 1) unpack(image_base());
}

/* 入口跳板：保存寄存器，调 slb_pe_c，恢复后跳回原入口（栈与返回地址不变） */
#if defined(__x86_64__)
__attribute__((naked, used, section(".text.entry"))) void slb_pe_entry_fn(void) {
  __asm__ volatile(
      ".globl slb_pe_entry\n"
      "slb_pe_entry:\n"
      "push %rcx\n push %rdx\n push %r8\n push %r9\n"
      "sub $40, %rsp\n"
      "mov %edx, %ecx\n"
      "call slb_pe_c\n"
      "add $40, %rsp\n"
      "pop %r9\n pop %r8\n pop %rdx\n pop %rcx\n"
      "jmp *%rax\n"
      ".globl slb_ret_true\n"
      "slb_ret_true:\n"
      "mov $1, %eax\n ret\n");
}
#else
/* 32 位：EXE 入口无参数；DllMain(hinst, reason, reserved) 为 stdcall，reason 在 [esp+8] */
__attribute__((naked, used, section(".text.entry"))) void slb_pe_entry_fn(void) {
  __asm__ volatile(
      ".globl slb_pe_entry\n"
      "slb_pe_entry:\n"
      "pushal\n"
      "mov 40(%esp), %eax\n"
      "push %eax\n"
      "call slb_pe_c\n"
      "add $4, %esp\n"
      "mov %eax, 28(%esp)\n"
      "popal\n"
      "jmp *%eax\n"
      ".globl slb_ret_true\n"
      "slb_ret_true:\n"
      "mov $1, %eax\n ret $12\n");
}
#endif
