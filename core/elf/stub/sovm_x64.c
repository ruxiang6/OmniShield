/* OmniShield 函数虚拟化解释器（x86_64）：Linux ELF（编进注入段）、Windows PE（编进 .slb 段）、macOS（编进防护库）共用。
 *   · 加固时把选中函数的 x86_64 机器码逐条预解码成本次加固随机编码的 32 字节虚拟指令（一条机器码 = 一条虚拟指令），
 *     函数入口改成「push 编号; jmp slb_vm_entry」，其余字节填随机数
 *   · 进入 / 外部调用 / 退出时整份交换 16 个通用寄存器、xmm0-15 与标志位：与调用约定无关（SysV / Win64 共用），
 *     不占用任何寄存器（编译器跨函数寄存器分配的假设不受影响）
 *   · 运算语义由宿主 CPU 的同一条指令完成（标志位经 popfq / pushfq 进出，lock 前缀直接在真实地址上执行原子指令），
 *     结果与硬件逐位一致（含未定义标志位、NaN、舍入、MXCSR）
 *   · 函数返回 / 跳出函数：把最终状态整份装回真实寄存器后直接跳到目标（变回原生执行），解释器栈先释放
 *   · 外部调用：真实 rsp = 虚拟 rsp，返回地址指回解释器；rbx 临时存状态指针（被调用者按约定保存 rbx，虚拟 rbx 不变）
 *   · 指令数据用 ChaCha20 加密存放，进入函数时解密到解释器栈
 * 编译要求：x86_64、-mno-red-zone（解释器内部用 pushfq / popfq）
 */
#include <stdint.h>
#include <stddef.h>

/* 虚拟指令（加固器 x64vm.mjs 从这里读取顺序；实际编码每次加固随机置换） */
enum {
  X_NOP, X_ALU, X_MOVX, X_LEA, X_SHIFT, X_SHD, X_UNARY, X_MULDIV, X_IMUL, X_PUSH, X_POP, X_JMP, X_JCC, X_CALL, X_JMPI, X_CALLI, X_RET,
  X_SETCC, X_CMOV, X_CONV, X_BT, X_BITS, X_BSWAP, X_XADD, X_CMPXCHG, X_LEAVE, X_TRAP, X_STR, X_FLAG, X_FENCE, X_SSE, X__COUNT
};

/* SSE：寄存器-寄存器形式直接用宿主同名指令执行（G ← G op E）。加固器从这里读取顺序 */
#define SSE_RR(X) \
  X(addps) X(addpd) X(addss) X(addsd) X(subps) X(subpd) X(subss) X(subsd) X(mulps) X(mulpd) X(mulss) X(mulsd) \
  X(divps) X(divpd) X(divss) X(divsd) X(minps) X(minpd) X(minss) X(minsd) X(maxps) X(maxpd) X(maxss) X(maxsd) \
  X(sqrtps) X(sqrtpd) X(sqrtss) X(sqrtsd) X(rcpps) X(rcpss) X(rsqrtps) X(rsqrtss) \
  X(andps) X(andpd) X(andnps) X(andnpd) X(orps) X(orpd) X(xorps) X(xorpd) X(unpcklps) X(unpcklpd) X(unpckhps) X(unpckhpd) \
  X(cvtps2pd) X(cvtss2sd) X(cvtdq2ps) X(cvtpd2ps) X(cvtsd2ss) X(cvtps2dq) X(cvttps2dq) X(cvttpd2dq) X(cvtdq2pd) X(cvtpd2dq) \
  X(cmpeqps) X(cmpltps) X(cmpleps) X(cmpunordps) X(cmpneqps) X(cmpnltps) X(cmpnleps) X(cmpordps) \
  X(cmpeqpd) X(cmpltpd) X(cmplepd) X(cmpunordpd) X(cmpneqpd) X(cmpnltpd) X(cmpnlepd) X(cmpordpd) \
  X(cmpeqss) X(cmpltss) X(cmpless) X(cmpunordss) X(cmpneqss) X(cmpnltss) X(cmpnless) X(cmpordss) \
  X(cmpeqsd) X(cmpltsd) X(cmplesd) X(cmpunordsd) X(cmpneqsd) X(cmpnltsd) X(cmpnlesd) X(cmpordsd) \
  X(punpcklbw) X(punpcklwd) X(punpckldq) X(punpckhbw) X(punpckhwd) X(punpckhdq) X(punpcklqdq) X(punpckhqdq) \
  X(packsswb) X(packuswb) X(packssdw) X(pcmpgtb) X(pcmpgtw) X(pcmpgtd) X(pcmpeqb) X(pcmpeqw) X(pcmpeqd) \
  X(psrlw) X(psrld) X(psrlq) X(psraw) X(psrad) X(psllw) X(pslld) X(psllq) \
  X(paddb) X(paddw) X(paddd) X(paddq) X(psubb) X(psubw) X(psubd) X(psubq) X(pmullw) X(pmulhw) X(pmulhuw) X(pmuludq) X(pmaddwd) \
  X(psubusb) X(psubusw) X(paddusb) X(paddusw) X(psubsb) X(psubsw) X(paddsb) X(paddsw) X(pminub) X(pmaxub) X(pminsw) X(pmaxsw) \
  X(pand) X(pandn) X(por) X(pxor) X(pavgb) X(pavgw) X(psadbw) \
  X(haddps) X(haddpd) X(hsubps) X(hsubpd) X(addsubps) X(addsubpd) X(movddup) X(movshdup) X(movsldup) \
  X(pshufb) X(phaddw) X(phaddd) X(phsubw) X(phsubd) X(pmaddubsw) X(pmulhrsw) X(psignb) X(psignw) X(psignd) X(pabsb) X(pabsw) X(pabsd) \
  X(pmovsxbw) X(pmovsxbd) X(pmovsxbq) X(pmovsxwd) X(pmovsxwq) X(pmovsxdq) X(pmovzxbw) X(pmovzxbd) X(pmovzxbq) X(pmovzxwd) X(pmovzxwq) X(pmovzxdq) \
  X(pminsb) X(pminsd) X(pminuw) X(pminud) X(pmaxsb) X(pmaxsd) X(pmaxuw) X(pmaxud) X(pmulld) X(pmuldq) X(pcmpeqq) X(packusdw) X(phminposuw) X(pcmpgtq)

/* 非寄存器-寄存器形式（读写通用寄存器 / 内存、带立即数、改标志位） */
#define SSE_SP(X) \
  X(MOV128) X(ST128) X(MOVS) X(MOVS_ST) X(MOVQ_LD) X(MOVQ_ST) X(MOVD_TOX) X(MOVD_FROMX) X(MOVLP_LD) X(MOVHP_LD) X(MOVLP_ST) X(MOVHP_ST) \
  X(MOVHLPS) X(MOVLHPS) X(MOVMSKPS) X(MOVMSKPD) X(PMOVMSKB) X(PEXTRW) X(PINSRW) X(PEXTR) X(PINSR) X(EXTRACTPS) X(INSERTPS) \
  X(PSHUFD) X(PSHUFLW) X(PSHUFHW) X(SHUFPS) X(SHUFPD) X(PSRLDQ) X(PSLLDQ) X(PALIGNR) X(BLENDPS) X(BLENDPD) X(PBLENDW) \
  X(UCOMISS) X(UCOMISD) X(COMISS) X(COMISD) X(CVTSI2SS) X(CVTSI2SD) X(CVTTSS2SI) X(CVTTSD2SI) X(CVTSS2SI) X(CVTSD2SI) X(PTEST) \
  X(ROUNDPS) X(ROUNDPD) X(ROUNDSS) X(ROUNDSD) X(LDMXCSR) X(STMXCSR) X(PBLENDVB) X(BLENDVPS) X(BLENDVPD) X(DPPS) X(DPPD)

enum {
#define SE(n) S_##n,
  SSE_RR(SE) SSE_SP(SE)
#undef SE
  S__COUNT
};

/* 操作数形式 mode 位 */
#define M_MEM 1   /* E 是内存（否则 E 是寄存器 base） */
#define M_DIR 2   /* G 是目的（否则 E 是目的） */
#define M_IMM 4   /* 源操作数是立即数 */
#define M_LOCK 8
#define M_SEGSH 4 /* 位 4-5：段前缀 0 无 1 fs 2 gs */
#define M_REP 64
#define M_REPNE 128

#define B_NONE 16
#define B_RIP 17
#define R_HI8 20 /* 20-23 = ah ch dh bh */

#define RSP 4
#define TAG 0xbeef000000000000ull
#define TAG_MASK 0xffff000000000000ull

typedef struct {
  uint8_t op, sz, r, base, idx, sc, mode, c, x, y;
  uint16_t sub;
  int32_t disp; /* 内存位移；RIP 相对时 = 目标 − 函数起点 */
  int64_t imm;  /* 立即数 / 函数内跳转目标（虚拟指令序号）/ 外部目标（相对函数起点） */
  uint32_t off; /* 原机器码在函数内的偏移（函数内间接跳转按它二分查找） */
  uint32_t rsv;
} xins_t;
_Static_assert(sizeof(xins_t) == 32, "xins_t");

typedef struct { uint64_t fvaddr, code_vaddr; uint32_t n, fsize; } vfunc_t;
struct slb_vmp {
  uint32_t magic, nfunc;
  uint64_t self_vaddr;
  uint64_t tab_vaddr;
  uint8_t key[32];
  uint8_t dec[256];
};

typedef struct {
  uint64_t g[16];       /* 0 */
  uint64_t xmm[16][2];  /* 128 */
  uint64_t fl;          /* 384 */
  uint64_t isp;         /* 392：外部调用时解释器栈 rsp */
} xstate;
_Static_assert(__builtin_offsetof(xstate, xmm) == 128 && __builtin_offsetof(xstate, fl) == 384 && __builtin_offsetof(xstate, isp) == 392, "xstate");

#if defined(__APPLE__)
#define SYM(x) "_" x
#include <sys/mman.h>
#include <string.h>
#include <crt_externs.h>
__attribute__((visibility("hidden"))) extern const vfunc_t SLB_TAB[];
__attribute__((visibility("hidden"))) extern const struct slb_vmp slb_vmp;
#else
#define SYM(x) x
__attribute__((visibility("hidden"))) volatile struct slb_vmp slb_vmp __attribute__((section(".data.vmp"))) = {0x564d5053u};
#endif

/* 解释器栈：256 KB + 解密后的指令（大函数可达数 MB）；大小写在栈顶 −8，释放时读回 */
#define STK_SZ (256 * 1024)
static size_t stk_size(const uint8_t *f) {
  uint64_t id;
  __builtin_memcpy(&id, f + 512, 8);
#if defined(__APPLE__)
  uint64_t n = SLB_TAB[(uint32_t)id].n;
#else
  uintptr_t base = (uintptr_t)&slb_vmp - (uintptr_t)slb_vmp.self_vaddr;
  uint64_t n = ((const vfunc_t *)(base + slb_vmp.tab_vaddr))[(uint32_t)id].n;
#endif
  return (STK_SZ + n * 32 + 0xffff) & ~(size_t)0xffff;
}
static size_t stk_of(uint8_t *top) { size_t n; __builtin_memcpy(&n, top - 8, 8); return n; }
#if defined(__APPLE__)
__attribute__((used, visibility("hidden"))) uint8_t *slb_istack_get(const uint8_t *f) {
  size_t sz = stk_size(f);
  void *p = mmap(0, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  if (p == MAP_FAILED) return 0;
  __builtin_memcpy((uint8_t *)p + sz - 8, &sz, 8);
  return (uint8_t *)p + sz;
}
__attribute__((used, visibility("hidden"))) void slb_istack_put(uint8_t *top) { size_t sz = stk_of(top); munmap(top - sz, sz); }
#elif defined(SLB_PE)
/* Windows：VirtualAlloc / VirtualFree 经加载桩的 PEB 导出查找（ms_abi） */
extern void *slb_pe_api(const char *fn);
typedef void *(__attribute__((ms_abi)) * va_fn)(void *, size_t, uint32_t, uint32_t);
typedef int(__attribute__((ms_abi)) * vf_fn)(void *, size_t, uint32_t);
__attribute__((used, visibility("hidden"))) uint8_t *slb_istack_get(const uint8_t *f) {
  static const char n[] = "VirtualAlloc";
  size_t sz = stk_size(f);
  uint8_t *p = (uint8_t *)((va_fn)slb_pe_api(n))(0, sz, 0x3000 /* COMMIT|RESERVE */, 0x04 /* READWRITE */);
  if (!p) return 0;
  __builtin_memcpy(p + sz - 8, &sz, 8);
  return p + sz;
}
__attribute__((used, visibility("hidden"))) void slb_istack_put(uint8_t *top) {
  static const char n[] = "VirtualFree";
  ((vf_fn)slb_pe_api(n))(top - stk_of(top), 0, 0x8000 /* RELEASE */);
}
#else
static long vsc(long n, long a, long b, long c, long d, long e, long f) {
  long r;
  register long r10 __asm__("r10") = d, r8 __asm__("r8") = e, r9 __asm__("r9") = f;
  __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory", "cc");
  return r;
}
__attribute__((used, visibility("hidden"))) uint8_t *slb_istack_get(const uint8_t *f) {
  size_t sz = stk_size(f);
  long p = vsc(9 /* mmap */, 0, (long)sz, 3, 0x22 /* PRIVATE|ANON */, -1, 0);
  if (p < 0 && p > -4096) return 0;
  __builtin_memcpy((uint8_t *)p + sz - 8, &sz, 8);
  return (uint8_t *)p + sz;
}
__attribute__((used, visibility("hidden"))) void slb_istack_put(uint8_t *top) { size_t sz = stk_of(top); vsc(11 /* munmap */, (long)(top - sz), (long)sz, 0, 0, 0, 0); }
#endif

#if !defined(__APPLE__) && !defined(SLB_HAVE_MEMCPY)
__attribute__((used, visibility("hidden"))) void *memcpy(void *d, const void *s, size_t n) {
  volatile uint8_t *dd = (volatile uint8_t *)d;
  const volatile uint8_t *ss = (const volatile uint8_t *)s;
  while (n--) *dd++ = *ss++;
  return d;
}
__attribute__((used, visibility("hidden"))) void *memset(void *d, int c, size_t n) {
  volatile uint8_t *dd = (volatile uint8_t *)d;
  while (n--) *dd++ = (uint8_t)c;
  return d;
}
#endif

/* ── 汇编胶水 ──
 * 进入：[rsp] = 函数编号（入口改写 push 的），[rsp+8] = 返回地址。在调用者栈上存一帧 F（512 字节）：
 *   F+0 通用寄存器 ×16，F+128 xmm0-15，F+504 rflags，F+512 编号，F+520 = 函数看到的 rsp
 * 退出：xrun 返回块 B（在最终虚拟 rsp 下方）：B+0 通用寄存器，B+128 xmm，B+384 rflags，B+392 跳转目标，B+400 = 最终 rsp */
#define SAVE_GPR(base) \
  "movq %%rax, 0(" base ")\n movq %%rcx, 8(" base ")\n movq %%rdx, 16(" base ")\n movq %%rbx, 24(" base ")\n" \
  "movq %%rbp, 40(" base ")\n movq %%rsi, 48(" base ")\n movq %%rdi, 56(" base ")\n movq %%r8, 64(" base ")\n" \
  "movq %%r9, 72(" base ")\n movq %%r10, 80(" base ")\n movq %%r11, 88(" base ")\n movq %%r12, 96(" base ")\n" \
  "movq %%r13, 104(" base ")\n movq %%r14, 112(" base ")\n movq %%r15, 120(" base ")\n"
#define SAVE_GPR_NOBX(base) \
  "movq %%rax, 0(" base ")\n movq %%rcx, 8(" base ")\n movq %%rdx, 16(" base ")\n" \
  "movq %%rbp, 40(" base ")\n movq %%rsi, 48(" base ")\n movq %%rdi, 56(" base ")\n movq %%r8, 64(" base ")\n" \
  "movq %%r9, 72(" base ")\n movq %%r10, 80(" base ")\n movq %%r11, 88(" base ")\n movq %%r12, 96(" base ")\n" \
  "movq %%r13, 104(" base ")\n movq %%r14, 112(" base ")\n movq %%r15, 120(" base ")\n"
#define SAVE_XMM(base) \
  "movdqu %%xmm0, 128(" base ")\n movdqu %%xmm1, 144(" base ")\n movdqu %%xmm2, 160(" base ")\n movdqu %%xmm3, 176(" base ")\n" \
  "movdqu %%xmm4, 192(" base ")\n movdqu %%xmm5, 208(" base ")\n movdqu %%xmm6, 224(" base ")\n movdqu %%xmm7, 240(" base ")\n" \
  "movdqu %%xmm8, 256(" base ")\n movdqu %%xmm9, 272(" base ")\n movdqu %%xmm10, 288(" base ")\n movdqu %%xmm11, 304(" base ")\n" \
  "movdqu %%xmm12, 320(" base ")\n movdqu %%xmm13, 336(" base ")\n movdqu %%xmm14, 352(" base ")\n movdqu %%xmm15, 368(" base ")\n"
#define LOAD_XMM(base) \
  "movdqu 128(" base "), %%xmm0\n movdqu 144(" base "), %%xmm1\n movdqu 160(" base "), %%xmm2\n movdqu 176(" base "), %%xmm3\n" \
  "movdqu 192(" base "), %%xmm4\n movdqu 208(" base "), %%xmm5\n movdqu 224(" base "), %%xmm6\n movdqu 240(" base "), %%xmm7\n" \
  "movdqu 256(" base "), %%xmm8\n movdqu 272(" base "), %%xmm9\n movdqu 288(" base "), %%xmm10\n movdqu 304(" base "), %%xmm11\n" \
  "movdqu 320(" base "), %%xmm12\n movdqu 336(" base "), %%xmm13\n movdqu 352(" base "), %%xmm14\n movdqu 368(" base "), %%xmm15\n"
#define LOAD_GPR_NOBX(base) \
  "movq 0(" base "), %%rax\n movq 8(" base "), %%rcx\n movq 16(" base "), %%rdx\n" \
  "movq 40(" base "), %%rbp\n movq 48(" base "), %%rsi\n movq 56(" base "), %%rdi\n movq 64(" base "), %%r8\n" \
  "movq 72(" base "), %%r9\n movq 80(" base "), %%r10\n movq 88(" base "), %%r11\n movq 96(" base "), %%r12\n" \
  "movq 104(" base "), %%r13\n movq 112(" base "), %%r14\n movq 120(" base "), %%r15\n"

__attribute__((used, visibility("hidden"))) uint8_t *slb_xrun(uint8_t *f, uint8_t *top);

__attribute__((naked, used, visibility("hidden"))) void slb_vm_entry(void) {
  __asm__ volatile(
      "endbr64\n"
      "pushfq\n"
      "leaq -504(%%rsp), %%rsp\n" /* rsp = F（16 字节对齐） */
      SAVE_GPR("%%rsp")
      "leaq 520(%%rsp), %%rax\n"
      "movq %%rax, 32(%%rsp)\n"
      SAVE_XMM("%%rsp")
      "cld\n"
      "movq %%rsp, %%rbx\n"
      "movq %%rsp, %%rdi\n"
      "call " SYM("slb_istack_get") "\n"
      "testq %%rax, %%rax\n"
      "jz 9f\n"
      "leaq -16(%%rax), %%rsp\n" /* [栈顶−8] = 大小（已写），[栈顶−16] = 栈顶 */
      "movq %%rax, (%%rsp)\n"
      "movq %%rbx, %%rdi\n"
      "movq %%rax, %%rsi\n"
      "call " SYM("slb_xrun") "\n"
      "movq %%rax, %%rbx\n"   /* B */
      "movq (%%rsp), %%rdi\n" /* 解释器栈顶 */
      "leaq -64(%%rbx), %%rsp\n"
      "andq $-16, %%rsp\n"
      "call " SYM("slb_istack_put") "\n"
      "movq %%rbx, %%rsp\n"
      LOAD_XMM("%%rsp")
      LOAD_GPR_NOBX("%%rsp")
      "movq 24(%%rsp), %%rbx\n"
      "leaq 384(%%rsp), %%rsp\n"
      "popfq\n"
      "ret\n"
      "9: ud2\n" ::: "memory");
}

/* 外部调用：st->g[RSP] 是虚拟 rsp；真实 rsp 切过去，[rsp-8] = 返回点，被调用者返回后整份取回 */
__attribute__((naked, used, visibility("hidden"))) void slb_xcall(xstate *st, uint64_t target) {
  __asm__ volatile(
      "pushq %%rbp\n pushq %%rbx\n pushq %%r12\n pushq %%r13\n pushq %%r14\n pushq %%r15\n pushq %%rdi\n pushq %%rsi\n"
      "subq $168, %%rsp\n"
      "movdqu %%xmm6, 0(%%rsp)\n movdqu %%xmm7, 16(%%rsp)\n movdqu %%xmm8, 32(%%rsp)\n movdqu %%xmm9, 48(%%rsp)\n movdqu %%xmm10, 64(%%rsp)\n"
      "movdqu %%xmm11, 80(%%rsp)\n movdqu %%xmm12, 96(%%rsp)\n movdqu %%xmm13, 112(%%rsp)\n movdqu %%xmm14, 128(%%rsp)\n movdqu %%xmm15, 144(%%rsp)\n"
      "movq %%rdi, %%rbx\n"
      "movq %%rsp, 392(%%rbx)\n"
      "movq 32(%%rbx), %%rax\n" /* 虚拟 rsp */
      "leaq 1f(%%rip), %%rcx\n"
      "movq %%rcx, -8(%%rax)\n"
      "movq %%rsi, -16(%%rax)\n"
      "movq 384(%%rbx), %%rcx\n"
      "movq %%rcx, -24(%%rax)\n"
      "leaq -24(%%rax), %%rsp\n"
      LOAD_XMM("%%rbx")
      LOAD_GPR_NOBX("%%rbx")
      "popfq\n"
      "ret\n" /* → target，rsp = 虚拟 rsp − 8，[rsp] = 返回点 */
      "1:\n"
      "pushfq\n"
      SAVE_GPR_NOBX("%%rbx") /* rbx 是状态指针，虚拟 rbx 由被调用者按约定保持不变 */
      SAVE_XMM("%%rbx")
      "popq %%rax\n"
      "movq %%rax, 384(%%rbx)\n"
      "cld\n"
      "movq 392(%%rbx), %%rsp\n"
      "movdqu 0(%%rsp), %%xmm6\n movdqu 16(%%rsp), %%xmm7\n movdqu 32(%%rsp), %%xmm8\n movdqu 48(%%rsp), %%xmm9\n movdqu 64(%%rsp), %%xmm10\n"
      "movdqu 80(%%rsp), %%xmm11\n movdqu 96(%%rsp), %%xmm12\n movdqu 112(%%rsp), %%xmm13\n movdqu 128(%%rsp), %%xmm14\n movdqu 144(%%rsp), %%xmm15\n"
      "addq $168, %%rsp\n"
      "popq %%rsi\n popq %%rdi\n popq %%r15\n popq %%r14\n popq %%r13\n popq %%r12\n popq %%rbx\n popq %%rbp\n"
      "ret\n" ::: "memory");
}

/* ── ChaCha20 ── */
#define RL(v, c) (((v) << (c)) | ((v) >> (32 - (c))))
#define QR(a, b, c, d) a += b; d = RL(d ^ a, 16); c += d; b = RL(b ^ c, 12); a += b; d = RL(d ^ a, 8); c += d; b = RL(b ^ c, 7);
static void vchacha(const volatile uint8_t *key, uint32_t ctr, uint8_t out[64]) {
  uint32_t s[16] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
  for (int i = 0; i < 8; i++) s[4 + i] = key[i * 4] | key[i * 4 + 1] << 8 | key[i * 4 + 2] << 16 | (uint32_t)key[i * 4 + 3] << 24;
  s[12] = ctr; s[13] = s[14] = s[15] = 0;
  uint32_t x[16];
  for (int i = 0; i < 16; i++) x[i] = s[i];
  for (int i = 0; i < 10; i++) { QR(x[0], x[4], x[8], x[12]) QR(x[1], x[5], x[9], x[13]) QR(x[2], x[6], x[10], x[14]) QR(x[3], x[7], x[11], x[15]) QR(x[0], x[5], x[10], x[15]) QR(x[1], x[6], x[11], x[12]) QR(x[2], x[7], x[8], x[13]) QR(x[3], x[4], x[9], x[14]) }
  for (int i = 0; i < 16; i++) { uint32_t v = x[i] + s[i]; out[i * 4] = v; out[i * 4 + 1] = v >> 8; out[i * 4 + 2] = v >> 16; out[i * 4 + 3] = v >> 24; }
}

/* ── 操作数 ── */
static inline uint64_t ld(uint64_t a, unsigned sz) {
  switch (sz) {
    case 1: return *(volatile uint8_t *)a;
    case 2: { uint16_t v; __builtin_memcpy(&v, (void *)a, 2); return v; }
    case 4: { uint32_t v; __builtin_memcpy(&v, (void *)a, 4); return v; }
    default: { uint64_t v; __builtin_memcpy(&v, (void *)a, 8); return v; }
  }
}
static inline void st(uint64_t a, unsigned sz, uint64_t v) {
  switch (sz) {
    case 1: *(volatile uint8_t *)a = (uint8_t)v; break;
    case 2: { uint16_t x = (uint16_t)v; __builtin_memcpy((void *)a, &x, 2); break; }
    case 4: { uint32_t x = (uint32_t)v; __builtin_memcpy((void *)a, &x, 4); break; }
    default: __builtin_memcpy((void *)a, &v, 8);
  }
}
static uint64_t segld(uint64_t a, unsigned sz, unsigned seg) {
  uint64_t v = 0;
  if (seg == 1) switch (sz) {
      case 1: __asm__ volatile("movzbq %%fs:(%1), %0" : "=r"(v) : "r"(a)); break;
      case 2: __asm__ volatile("movzwq %%fs:(%1), %0" : "=r"(v) : "r"(a)); break;
      case 4: __asm__ volatile("movl %%fs:(%1), %k0" : "=r"(v) : "r"(a)); break;
      default: __asm__ volatile("movq %%fs:(%1), %0" : "=r"(v) : "r"(a));
    }
  else switch (sz) {
      case 1: __asm__ volatile("movzbq %%gs:(%1), %0" : "=r"(v) : "r"(a)); break;
      case 2: __asm__ volatile("movzwq %%gs:(%1), %0" : "=r"(v) : "r"(a)); break;
      case 4: __asm__ volatile("movl %%gs:(%1), %k0" : "=r"(v) : "r"(a)); break;
      default: __asm__ volatile("movq %%gs:(%1), %0" : "=r"(v) : "r"(a));
    }
  return v;
}
static void segst(uint64_t a, unsigned sz, unsigned seg, uint64_t v) {
  if (seg == 1) switch (sz) {
      case 1: __asm__ volatile("movb %b1, %%fs:(%0)" ::"r"(a), "r"(v) : "memory"); break;
      case 2: __asm__ volatile("movw %w1, %%fs:(%0)" ::"r"(a), "r"(v) : "memory"); break;
      case 4: __asm__ volatile("movl %k1, %%fs:(%0)" ::"r"(a), "r"(v) : "memory"); break;
      default: __asm__ volatile("movq %1, %%fs:(%0)" ::"r"(a), "r"(v) : "memory");
    }
  else switch (sz) {
      case 1: __asm__ volatile("movb %b1, %%gs:(%0)" ::"r"(a), "r"(v) : "memory"); break;
      case 2: __asm__ volatile("movw %w1, %%gs:(%0)" ::"r"(a), "r"(v) : "memory"); break;
      case 4: __asm__ volatile("movl %k1, %%gs:(%0)" ::"r"(a), "r"(v) : "memory"); break;
      default: __asm__ volatile("movq %1, %%gs:(%0)" ::"r"(a), "r"(v) : "memory");
    }
}
static inline uint64_t msk(unsigned sz) { return sz >= 8 ? ~0ull : (1ull << (sz * 8)) - 1; }
static inline int64_t sxt(uint64_t v, unsigned sz) { return sz >= 8 ? (int64_t)v : (int64_t)(v << (64 - sz * 8)) >> (64 - sz * 8); }

/* 位置：寄存器（整 64 位读写，宿主指令自然完成 32 位清高位 / 8、16 位保留）、高字节寄存器、内存 */
typedef struct { int k; unsigned reg, seg; uint64_t a; } loc_t;
static uint64_t lget(xstate *s, const loc_t *l, unsigned sz) {
  if (l->k == 0) return s->g[l->reg];
  if (l->k == 1) return (s->g[l->reg] >> 8) & 0xff;
  return l->seg ? segld(l->a, sz, l->seg) : ld(l->a, sz);
}
/* 写整值（宿主指令的 64 位结果） */
static void lput(xstate *s, const loc_t *l, unsigned sz, uint64_t v) {
  if (l->k == 0) s->g[l->reg] = v;
  else if (l->k == 1) s->g[l->reg] = (s->g[l->reg] & ~0xff00ull) | ((v & 0xff) << 8);
  else if (l->seg) segst(l->a, sz, l->seg, v);
  else st(l->a, sz, v);
}
/* 按操作数宽度写（mov 语义：32 位清高位，8 / 16 位合并） */
static void lputw(xstate *s, const loc_t *l, unsigned sz, uint64_t v) {
  if (l->k == 0) {
    uint64_t *p = &s->g[l->reg];
    if (sz == 8) *p = v;
    else if (sz == 4) *p = (uint32_t)v;
    else *p = (*p & ~msk(sz)) | (v & msk(sz));
  } else lput(s, l, sz, v);
}
static loc_t regloc(unsigned r) {
  loc_t l = {0, r, 0, 0};
  if (r >= R_HI8) { l.k = 1; l.reg = r - R_HI8; }
  return l;
}

/* ── 宿主指令执行（标志位进出） ── */
#define FL_IN "pushq %1\n\tpopfq\n\t"
#define FL_OUT "\n\tpushfq\n\tpopq %1"
#define OP2(mn, a, b, f, sz) switch (sz) { \
    case 1: __asm__ volatile(FL_IN mn "b %b2, %b0" FL_OUT : "+r"(a), "+r"(f) : "r"(b) : "cc"); break; \
    case 2: __asm__ volatile(FL_IN mn "w %w2, %w0" FL_OUT : "+r"(a), "+r"(f) : "r"(b) : "cc"); break; \
    case 4: __asm__ volatile(FL_IN mn "l %k2, %k0" FL_OUT : "+r"(a), "+r"(f) : "r"(b) : "cc"); break; \
    default: __asm__ volatile(FL_IN mn "q %2, %0" FL_OUT : "+r"(a), "+r"(f) : "r"(b) : "cc"); }
#define OP2W(mn, a, b, f, sz) switch (sz) { /* 无 8 位形式 */ \
    case 2: __asm__ volatile(FL_IN mn "w %w2, %w0" FL_OUT : "+r"(a), "+r"(f) : "r"(b) : "cc"); break; \
    case 4: __asm__ volatile(FL_IN mn "l %k2, %k0" FL_OUT : "+r"(a), "+r"(f) : "r"(b) : "cc"); break; \
    default: __asm__ volatile(FL_IN mn "q %2, %0" FL_OUT : "+r"(a), "+r"(f) : "r"(b) : "cc"); }
#define OP1(mn, a, f, sz) switch (sz) { \
    case 1: __asm__ volatile(FL_IN mn "b %b0" FL_OUT : "+r"(a), "+r"(f) :: "cc"); break; \
    case 2: __asm__ volatile(FL_IN mn "w %w0" FL_OUT : "+r"(a), "+r"(f) :: "cc"); break; \
    case 4: __asm__ volatile(FL_IN mn "l %k0" FL_OUT : "+r"(a), "+r"(f) :: "cc"); break; \
    default: __asm__ volatile(FL_IN mn "q %0" FL_OUT : "+r"(a), "+r"(f) :: "cc"); }
#define OPCL(mn, a, n, f, sz) switch (sz) { \
    case 1: __asm__ volatile(FL_IN mn "b %%cl, %b0" FL_OUT : "+r"(a), "+r"(f) : "c"(n) : "cc"); break; \
    case 2: __asm__ volatile(FL_IN mn "w %%cl, %w0" FL_OUT : "+r"(a), "+r"(f) : "c"(n) : "cc"); break; \
    case 4: __asm__ volatile(FL_IN mn "l %%cl, %k0" FL_OUT : "+r"(a), "+r"(f) : "c"(n) : "cc"); break; \
    default: __asm__ volatile(FL_IN mn "q %%cl, %0" FL_OUT : "+r"(a), "+r"(f) : "c"(n) : "cc"); }
#define OPSHD(mn, a, b, n, f, sz) switch (sz) { \
    case 2: __asm__ volatile(FL_IN mn "w %%cl, %w2, %w0" FL_OUT : "+r"(a), "+r"(f) : "r"(b), "c"(n) : "cc"); break; \
    case 4: __asm__ volatile(FL_IN mn "l %%cl, %k2, %k0" FL_OUT : "+r"(a), "+r"(f) : "r"(b), "c"(n) : "cc"); break; \
    default: __asm__ volatile(FL_IN mn "q %%cl, %2, %0" FL_OUT : "+r"(a), "+r"(f) : "r"(b), "c"(n) : "cc"); }
/* lock 前缀：直接在真实地址上 */
#define LOCK2(mn, p, b, f, sz) switch (sz) { \
    case 1: __asm__ volatile(FL_IN "lock " mn "b %b2, (%0)" FL_OUT : "+r"(p), "+r"(f) : "r"(b) : "cc", "memory"); break; \
    case 2: __asm__ volatile(FL_IN "lock " mn "w %w2, (%0)" FL_OUT : "+r"(p), "+r"(f) : "r"(b) : "cc", "memory"); break; \
    case 4: __asm__ volatile(FL_IN "lock " mn "l %k2, (%0)" FL_OUT : "+r"(p), "+r"(f) : "r"(b) : "cc", "memory"); break; \
    default: __asm__ volatile(FL_IN "lock " mn "q %2, (%0)" FL_OUT : "+r"(p), "+r"(f) : "r"(b) : "cc", "memory"); }
#define LOCK1(mn, p, f, sz) switch (sz) { \
    case 1: __asm__ volatile(FL_IN "lock " mn "b (%0)" FL_OUT : "+r"(p), "+r"(f) :: "cc", "memory"); break; \
    case 2: __asm__ volatile(FL_IN "lock " mn "w (%0)" FL_OUT : "+r"(p), "+r"(f) :: "cc", "memory"); break; \
    case 4: __asm__ volatile(FL_IN "lock " mn "l (%0)" FL_OUT : "+r"(p), "+r"(f) :: "cc", "memory"); break; \
    default: __asm__ volatile(FL_IN "lock " mn "q (%0)" FL_OUT : "+r"(p), "+r"(f) :: "cc", "memory"); }

static uint64_t alu2(unsigned c, uint64_t a, uint64_t b, unsigned sz, uint64_t *fl) {
  uint64_t f = *fl;
  switch (c) {
    case 0: OP2("add", a, b, f, sz); break;
    case 1: OP2("or", a, b, f, sz); break;
    case 2: OP2("adc", a, b, f, sz); break;
    case 3: OP2("sbb", a, b, f, sz); break;
    case 4: OP2("and", a, b, f, sz); break;
    case 5: OP2("sub", a, b, f, sz); break;
    case 6: OP2("xor", a, b, f, sz); break;
    case 7: OP2("cmp", a, b, f, sz); break;
    default: OP2("test", a, b, f, sz); break;
  }
  *fl = f;
  return a;
}
static void alu2_lock(unsigned c, uint64_t p, uint64_t b, unsigned sz, uint64_t *fl) {
  uint64_t f = *fl;
  switch (c) {
    case 0: LOCK2("add", p, b, f, sz); break;
    case 1: LOCK2("or", p, b, f, sz); break;
    case 2: LOCK2("adc", p, b, f, sz); break;
    case 3: LOCK2("sbb", p, b, f, sz); break;
    case 4: LOCK2("and", p, b, f, sz); break;
    case 5: LOCK2("sub", p, b, f, sz); break;
    default: LOCK2("xor", p, b, f, sz); break;
  }
  *fl = f;
}
static int cond(uint64_t f, unsigned c) {
  int cf = f & 1, pf = (f >> 2) & 1, zf = (f >> 6) & 1, sf = (f >> 7) & 1, of = (f >> 11) & 1, r;
  switch (c >> 1) {
    case 0: r = of; break;
    case 1: r = cf; break;
    case 2: r = zf; break;
    case 3: r = cf | zf; break;
    case 4: r = sf; break;
    case 5: r = pf; break;
    case 6: r = sf != of; break;
    default: r = zf | (sf != of); break;
  }
  return (c & 1) ? !r : r;
}

/* ── SSE ── */
typedef long long V2 __attribute__((vector_size(16), aligned(16)));
static V2 xget(xstate *s, unsigned r) { V2 v; __builtin_memcpy(&v, s->xmm[r], 16); return v; }
static void xput(xstate *s, unsigned r, V2 v) { __builtin_memcpy(s->xmm[r], &v, 16); }
static uint8_t *xb(xstate *s, unsigned r) { return (uint8_t *)s->xmm[r]; }

#define RCASE(n) case S_##n: __asm__ volatile(#n " %1, %0" : "+x"(d) : "x"(src)); break;
#define ROUND16(mn) switch (imm & 15) { \
    case 0: __asm__ volatile(mn " $0, %1, %0" : "+x"(d) : "x"(src)); break; case 1: __asm__ volatile(mn " $1, %1, %0" : "+x"(d) : "x"(src)); break; \
    case 2: __asm__ volatile(mn " $2, %1, %0" : "+x"(d) : "x"(src)); break; case 3: __asm__ volatile(mn " $3, %1, %0" : "+x"(d) : "x"(src)); break; \
    case 4: __asm__ volatile(mn " $4, %1, %0" : "+x"(d) : "x"(src)); break; case 5: __asm__ volatile(mn " $5, %1, %0" : "+x"(d) : "x"(src)); break; \
    case 6: __asm__ volatile(mn " $6, %1, %0" : "+x"(d) : "x"(src)); break; case 7: __asm__ volatile(mn " $7, %1, %0" : "+x"(d) : "x"(src)); break; \
    case 8: __asm__ volatile(mn " $8, %1, %0" : "+x"(d) : "x"(src)); break; case 9: __asm__ volatile(mn " $9, %1, %0" : "+x"(d) : "x"(src)); break; \
    case 10: __asm__ volatile(mn " $10, %1, %0" : "+x"(d) : "x"(src)); break; case 11: __asm__ volatile(mn " $11, %1, %0" : "+x"(d) : "x"(src)); break; \
    case 12: __asm__ volatile(mn " $12, %1, %0" : "+x"(d) : "x"(src)); break; case 13: __asm__ volatile(mn " $13, %1, %0" : "+x"(d) : "x"(src)); break; \
    case 14: __asm__ volatile(mn " $14, %1, %0" : "+x"(d) : "x"(src)); break; default: __asm__ volatile(mn " $15, %1, %0" : "+x"(d) : "x"(src)); break; }

/* E 是 xmm 寄存器 base，或内存 addr（读 in->sz 字节，其余补 0）；G = in->r */
static void sse_exec(xstate *s, const xins_t *in, uint64_t addr) {
  const int mem = in->mode & M_MEM;
  const unsigned g = in->r, e = in->base, sz = in->sz;
  const unsigned imm = (unsigned)in->imm & 0xff;
  V2 d = xget(s, g), src = {0, 0};
  if (in->mode & M_IMM) src[0] = in->imm;
  else if (mem) {
    switch (in->sub) {
      case S_ST128: case S_MOVS_ST: case S_MOVQ_ST: case S_MOVLP_ST: case S_MOVHP_ST: case S_MOVD_FROMX: case S_PEXTR: case S_PEXTRW: case S_EXTRACTPS:
      case S_STMXCSR: case S_LDMXCSR: case S_CVTSI2SS: case S_CVTSI2SD: case S_MOVD_TOX: case S_PINSR: case S_PINSRW: break;
      default: __builtin_memcpy(&src, (void *)addr, sz);
    }
  } else if (e < 16) src = xget(s, e);
  uint64_t f;
  switch (in->sub) {
    SSE_RR(RCASE)
    case S_MOV128: d = src; break;
    case S_ST128: if (mem) __builtin_memcpy((void *)addr, &s->xmm[g], 16); else xput(s, e, d); return;
    case S_MOVS: /* movss / movsd：读内存清高位，寄存器间只换低位 */
      if (mem) d = src;
      else __builtin_memcpy(&d, &src, in->x);
      break;
    case S_MOVS_ST:
      if (mem) __builtin_memcpy((void *)addr, &s->xmm[g], in->x);
      else __builtin_memcpy(s->xmm[e], s->xmm[g], in->x);
      return;
    case S_MOVQ_LD: d[0] = src[0]; d[1] = 0; break;
    case S_MOVQ_ST: if (mem) __builtin_memcpy((void *)addr, &s->xmm[g][0], 8); else { s->xmm[e][0] = s->xmm[g][0]; s->xmm[e][1] = 0; } return;
    case S_MOVD_TOX: { uint64_t v = mem ? ld(addr, sz) : (sz == 8 ? s->g[e] : (uint32_t)s->g[e]); d[0] = (long long)v; d[1] = 0; break; }
    case S_MOVD_FROMX: { uint64_t v = sz == 8 ? s->xmm[g][0] : (uint32_t)s->xmm[g][0]; if (mem) st(addr, sz, v); else s->g[e] = v; return; }
    case S_MOVLP_LD: d[0] = src[0]; break;
    case S_MOVHP_LD: d[1] = src[0]; break;
    case S_MOVLP_ST: __builtin_memcpy((void *)addr, &s->xmm[g][0], 8); return;
    case S_MOVHP_ST: __builtin_memcpy((void *)addr, &s->xmm[g][1], 8); return;
    case S_MOVHLPS: d[0] = src[1]; break;
    case S_MOVLHPS: d[1] = src[0]; break;
    case S_MOVMSKPS: { uint32_t r; __asm__("movmskps %1, %0" : "=r"(r) : "x"(src)); s->g[g] = r; return; }
    case S_MOVMSKPD: { uint32_t r; __asm__("movmskpd %1, %0" : "=r"(r) : "x"(src)); s->g[g] = r; return; }
    case S_PMOVMSKB: { uint32_t r; __asm__("pmovmskb %1, %0" : "=r"(r) : "x"(src)); s->g[g] = r; return; }
    case S_PEXTRW: { uint16_t w; __builtin_memcpy(&w, (uint8_t *)&src + (imm & 7) * 2, 2); s->g[g] = w; return; }
    case S_PINSRW: { uint16_t w = (uint16_t)(mem ? ld(addr, 2) : s->g[e]); __builtin_memcpy((uint8_t *)&d + (imm & 7) * 2, &w, 2); break; }
    case S_PEXTR: { /* pextrb / d / q：E ← G 的第 imm 个元素，in->x = 元素宽度 */
      unsigned w = in->x, n = 16 / w;
      uint64_t v = 0;
      __builtin_memcpy(&v, xb(s, g) + (imm % n) * w, w);
      if (mem) st(addr, w, v); else s->g[e] = v;
      return;
    }
    case S_PINSR: { unsigned w = in->x, n = 16 / w; uint64_t v = mem ? ld(addr, w) : s->g[e]; __builtin_memcpy((uint8_t *)&d + (imm % n) * w, &v, w); break; }
    case S_EXTRACTPS: { uint32_t v; __builtin_memcpy(&v, xb(s, g) + (imm & 3) * 4, 4); if (mem) st(addr, 4, v); else s->g[e] = v; return; }
    case S_INSERTPS: {
      uint32_t v, l[4];
      if (mem) __builtin_memcpy(&v, &src, 4); else __builtin_memcpy(&v, (uint8_t *)&src + ((imm >> 6) & 3) * 4, 4);
      __builtin_memcpy(l, &d, 16);
      l[(imm >> 4) & 3] = v;
      for (int i = 0; i < 4; i++) if ((imm >> i) & 1) l[i] = 0;
      __builtin_memcpy(&d, l, 16);
      break;
    }
    case S_PSHUFD: { uint32_t a[4], r[4]; __builtin_memcpy(a, &src, 16); for (int i = 0; i < 4; i++) r[i] = a[(imm >> (2 * i)) & 3]; __builtin_memcpy(&d, r, 16); break; }
    case S_PSHUFLW: { uint16_t a[8], r[8]; __builtin_memcpy(a, &src, 16); __builtin_memcpy(r, a, 16); for (int i = 0; i < 4; i++) r[i] = a[(imm >> (2 * i)) & 3]; __builtin_memcpy(&d, r, 16); break; }
    case S_PSHUFHW: { uint16_t a[8], r[8]; __builtin_memcpy(a, &src, 16); __builtin_memcpy(r, a, 16); for (int i = 0; i < 4; i++) r[4 + i] = a[4 + ((imm >> (2 * i)) & 3)]; __builtin_memcpy(&d, r, 16); break; }
    case S_SHUFPS: { uint32_t a[4], b[4], r[4]; __builtin_memcpy(a, &d, 16); __builtin_memcpy(b, &src, 16); r[0] = a[imm & 3]; r[1] = a[(imm >> 2) & 3]; r[2] = b[(imm >> 4) & 3]; r[3] = b[(imm >> 6) & 3]; __builtin_memcpy(&d, r, 16); break; }
    case S_SHUFPD: { long long a0 = d[imm & 1], b0 = src[(imm >> 1) & 1]; d[0] = a0; d[1] = b0; break; }
    case S_PSRLDQ: { uint8_t a[16], r[16] = {0}; __builtin_memcpy(a, &d, 16); for (unsigned i = 0; i + imm < 16 && imm < 16; i++) r[i] = a[i + imm]; __builtin_memcpy(&d, r, 16); break; }
    case S_PSLLDQ: { uint8_t a[16], r[16] = {0}; __builtin_memcpy(a, &d, 16); for (unsigned i = imm; i < 16; i++) r[i] = a[i - imm]; __builtin_memcpy(&d, r, 16); break; }
    case S_PALIGNR: { uint8_t t[32], r[16] = {0}; __builtin_memcpy(t, &src, 16); __builtin_memcpy(t + 16, &d, 16); for (unsigned i = 0; i < 16; i++) if (imm + i < 32) r[i] = t[imm + i]; __builtin_memcpy(&d, r, 16); break; }
    case S_BLENDPS: { uint32_t a[4], b[4]; __builtin_memcpy(a, &d, 16); __builtin_memcpy(b, &src, 16); for (int i = 0; i < 4; i++) if ((imm >> i) & 1) a[i] = b[i]; __builtin_memcpy(&d, a, 16); break; }
    case S_BLENDPD: { if (imm & 1) d[0] = src[0]; if (imm & 2) d[1] = src[1]; break; }
    case S_PBLENDW: { uint16_t a[8], b[8]; __builtin_memcpy(a, &d, 16); __builtin_memcpy(b, &src, 16); for (int i = 0; i < 8; i++) if ((imm >> i) & 1) a[i] = b[i]; __builtin_memcpy(&d, a, 16); break; }
    case S_UCOMISS: __asm__("ucomiss %2, %1\n\tpushfq\n\tpopq %0" : "=r"(f) : "x"(d), "x"(src) : "cc"); goto setfl;
    case S_UCOMISD: __asm__("ucomisd %2, %1\n\tpushfq\n\tpopq %0" : "=r"(f) : "x"(d), "x"(src) : "cc"); goto setfl;
    case S_COMISS: __asm__("comiss %2, %1\n\tpushfq\n\tpopq %0" : "=r"(f) : "x"(d), "x"(src) : "cc"); goto setfl;
    case S_COMISD: __asm__("comisd %2, %1\n\tpushfq\n\tpopq %0" : "=r"(f) : "x"(d), "x"(src) : "cc"); goto setfl;
    case S_PTEST: __asm__("ptest %2, %1\n\tpushfq\n\tpopq %0" : "=r"(f) : "x"(d), "x"(src) : "cc"); goto setfl;
    case S_CVTSI2SS: case S_CVTSI2SD: {
      uint64_t v = mem ? ld(addr, sz) : s->g[e];
      if (in->sub == S_CVTSI2SS) { if (sz == 8) __asm__("cvtsi2ssq %1, %0" : "+x"(d) : "r"(v)); else __asm__("cvtsi2ssl %k1, %0" : "+x"(d) : "r"(v)); }
      else { if (sz == 8) __asm__("cvtsi2sdq %1, %0" : "+x"(d) : "r"(v)); else __asm__("cvtsi2sdl %k1, %0" : "+x"(d) : "r"(v)); }
      break;
    }
    case S_CVTTSS2SI: case S_CVTTSD2SI: case S_CVTSS2SI: case S_CVTSD2SI: {
      uint64_t r = 0;
      const unsigned w = in->x; /* 目的宽度 4 / 8 */
      switch (in->sub) {
        case S_CVTTSS2SI: if (w == 8) __asm__("cvttss2si %1, %q0" : "=r"(r) : "x"(src)); else __asm__("cvttss2si %1, %k0" : "=r"(r) : "x"(src)); break;
        case S_CVTTSD2SI: if (w == 8) __asm__("cvttsd2si %1, %q0" : "=r"(r) : "x"(src)); else __asm__("cvttsd2si %1, %k0" : "=r"(r) : "x"(src)); break;
        case S_CVTSS2SI: if (w == 8) __asm__("cvtss2si %1, %q0" : "=r"(r) : "x"(src)); else __asm__("cvtss2si %1, %k0" : "=r"(r) : "x"(src)); break;
        default: if (w == 8) __asm__("cvtsd2si %1, %q0" : "=r"(r) : "x"(src)); else __asm__("cvtsd2si %1, %k0" : "=r"(r) : "x"(src)); break;
      }
      s->g[g] = w == 8 ? r : (uint32_t)r;
      return;
    }
    case S_ROUNDPS: ROUND16("roundps"); break;
    case S_ROUNDPD: ROUND16("roundpd"); break;
    case S_ROUNDSS: ROUND16("roundss"); break;
    case S_ROUNDSD: ROUND16("roundsd"); break;
    case S_PBLENDVB: case S_BLENDVPS: case S_BLENDVPD: { /* 隐含掩码 xmm0 */
      V2 m = xget(s, 0);
      if (in->sub == S_PBLENDVB) __asm__("movdqa %2, %%xmm0\n\tpblendvb %%xmm0, %1, %0" : "+x"(d) : "x"(src), "x"(m) : "xmm0");
      else if (in->sub == S_BLENDVPS) __asm__("movdqa %2, %%xmm0\n\tblendvps %%xmm0, %1, %0" : "+x"(d) : "x"(src), "x"(m) : "xmm0");
      else __asm__("movdqa %2, %%xmm0\n\tblendvpd %%xmm0, %1, %0" : "+x"(d) : "x"(src), "x"(m) : "xmm0");
      break;
    }
    case S_DPPS: { /* 按 Intel 定义的顺序：(t0 + t1) + (t2 + t3) */
      float a[4], b[4], t[4], r[4];
      __builtin_memcpy(a, &d, 16); __builtin_memcpy(b, &src, 16);
      for (int i = 0; i < 4; i++) t[i] = ((imm >> (4 + i)) & 1) ? a[i] * b[i] : 0.0f;
      float sum = (t[0] + t[1]) + (t[2] + t[3]);
      for (int i = 0; i < 4; i++) r[i] = ((imm >> i) & 1) ? sum : 0.0f;
      __builtin_memcpy(&d, r, 16);
      break;
    }
    case S_DPPD: {
      double a[2], b[2], t[2], r[2];
      __builtin_memcpy(a, &d, 16); __builtin_memcpy(b, &src, 16);
      for (int i = 0; i < 2; i++) t[i] = ((imm >> (4 + i)) & 1) ? a[i] * b[i] : 0.0;
      double sum = t[0] + t[1];
      for (int i = 0; i < 2; i++) r[i] = ((imm >> i) & 1) ? sum : 0.0;
      __builtin_memcpy(&d, r, 16);
      break;
    }
    case S_LDMXCSR: __asm__ volatile("ldmxcsr (%0)" ::"r"(addr) : "memory"); return;
    case S_STMXCSR: __asm__ volatile("stmxcsr (%0)" ::"r"(addr) : "memory"); return;
    default: __builtin_trap();
  }
  xput(s, g, d);
  return;
setfl:
  s->fl = (s->fl & ~0x8d5ull) | (f & 0x8d5ull);
}

/* 退出：最终状态写到虚拟 rsp 下方的块，返回给胶水 */
static uint8_t *xexit(xstate *s, uint64_t target) {
  uint8_t *b = (uint8_t *)(uintptr_t)(s->g[RSP] - 400);
  __builtin_memcpy(b, s->g, 128);
  __builtin_memcpy(b + 128, s->xmm, 256);
  __builtin_memcpy(b + 384, &s->fl, 8);
  __builtin_memcpy(b + 392, &target, 8);
  return b;
}

static uint32_t lookup(const xins_t *code, uint32_t n, uint32_t off) {
  uint32_t lo = 0, hi = n;
  while (lo < hi) {
    uint32_t m = (lo + hi) / 2;
    if (code[m].off < off) lo = m + 1;
    else hi = m;
  }
  if (lo >= n || code[lo].off != off) __builtin_trap();
  return lo;
}

__attribute__((used, visibility("hidden"))) uint8_t *slb_xrun(uint8_t *tf, uint8_t *top) {
  xstate s;
  __builtin_memcpy(s.g, tf, 128);
  __builtin_memcpy(s.xmm, tf + 128, 256);
  __builtin_memcpy(&s.fl, tf + 504, 8);
  uint64_t id64;
  __builtin_memcpy(&id64, tf + 512, 8);
  const uint32_t id = (uint32_t)id64;
#if defined(__APPLE__)
  uintptr_t base = (uintptr_t)_NSGetMachExecuteHeader() - (uintptr_t)SLB_TEXT_VMADDR;
  const vfunc_t *fn = SLB_TAB + id;
  const uint8_t *src = (const uint8_t *)(uintptr_t)fn->code_vaddr;
#else
  uintptr_t base = (uintptr_t)&slb_vmp - (uintptr_t)slb_vmp.self_vaddr;
  const vfunc_t *fn = (const vfunc_t *)(base + slb_vmp.tab_vaddr) + id;
  const uint8_t *src = (const uint8_t *)(base + fn->code_vaddr);
#endif
  const uint32_t n = fn->n;
  const uint64_t fstart = base + fn->fvaddr, fend = fstart + fn->fsize;
  /* 解密到解释器栈映射的底部（为指令单独多申请的部分，栈从顶部向下用 256 KB） */
  xins_t *code = (xins_t *)(top - stk_of(top));
  uint8_t ks[64];
  for (uint32_t off = 0; off < n * 32; off++) {
    if ((off & 63) == 0) vchacha(slb_vmp.key, (off >> 6) + id * 0x01000000u, ks);
    ((uint8_t *)code)[off] = src[off] ^ ks[off & 63];
  }
  uint32_t pc = 0;
  for (;;) {
    if (pc >= n) __builtin_trap();
    const xins_t in = code[pc++];
    const unsigned op = slb_vmp.dec[in.op];
    const unsigned sz = in.sz, mode = in.mode;
    loc_t E;
    if (mode & M_MEM) {
      uint64_t a = (uint64_t)(int64_t)in.disp;
      if (in.base == B_RIP) a += fstart;
      else if (in.base < 16) a += s.g[in.base];
      if (in.idx < 16) a += s.g[in.idx] << in.sc;
      E.k = 2; E.a = a; E.reg = 0; E.seg = (mode >> M_SEGSH) & 3;
    } else E = regloc(in.base);
    const loc_t G = regloc(in.r);
    switch (op) {
      case X_NOP: break;
      case X_ALU: {
        const unsigned c = in.c;
        if (c == 9) { /* mov */
          uint64_t v = (mode & M_IMM) ? (uint64_t)in.imm : (mode & M_DIR) ? lget(&s, &E, sz) : lget(&s, &G, sz);
          if (mode & M_DIR) lputw(&s, &G, sz, v); else lputw(&s, &E, sz, v);
          break;
        }
        if (c == 10) { /* xchg（内存形式隐含 lock） */
          uint64_t gv = lget(&s, &G, sz);
          if (E.k == 2 && !E.seg) {
            uint64_t p = E.a;
            switch (sz) {
              case 1: __asm__ volatile("xchgb %b0, (%1)" : "+r"(gv) : "r"(p) : "memory"); break;
              case 2: __asm__ volatile("xchgw %w0, (%1)" : "+r"(gv) : "r"(p) : "memory"); break;
              case 4: __asm__ volatile("xchgl %k0, (%1)" : "+r"(gv) : "r"(p) : "memory"); break;
              default: __asm__ volatile("xchgq %0, (%1)" : "+r"(gv) : "r"(p) : "memory");
            }
            lputw(&s, &G, sz, gv);
          } else {
            uint64_t ev = lget(&s, &E, sz);
            lputw(&s, &E, sz, gv);
            lputw(&s, &G, sz, ev);
          }
          break;
        }
        if ((mode & M_LOCK) && E.k == 2 && !(mode & M_DIR)) {
          alu2_lock(c, E.a, (mode & M_IMM) ? (uint64_t)in.imm : lget(&s, &G, sz), sz, &s.fl);
          break;
        }
        if (mode & M_IMM) { uint64_t r = alu2(c, lget(&s, &E, sz), (uint64_t)in.imm, sz, &s.fl); if (c < 7) lput(&s, &E, sz, r); }
        else if (mode & M_DIR) { uint64_t r = alu2(c, lget(&s, &G, sz), lget(&s, &E, sz), sz, &s.fl); if (c < 7) lput(&s, &G, sz, r); }
        else { uint64_t r = alu2(c, lget(&s, &E, sz), lget(&s, &G, sz), sz, &s.fl); if (c < 7) lput(&s, &E, sz, r); }
        break;
      }
      case X_MOVX: { /* x = 源宽度，c: 0 零扩展 1 符号扩展 */
        uint64_t v = lget(&s, &E, in.x) & msk(in.x);
        if (in.c) v = (uint64_t)sxt(v, in.x);
        lputw(&s, &G, sz, v);
        break;
      }
      case X_LEA: lputw(&s, &G, sz, E.a); break;
      case X_SHIFT: { /* c = /r：rol ror rcl rcr shl shr sal sar；计数 = 立即数或 cl */
        uint64_t a = lget(&s, &E, sz), n = (mode & M_IMM) ? (uint64_t)in.imm : s.g[1], f = s.fl;
        switch (in.c) {
          case 0: OPCL("rol", a, n, f, sz); break;
          case 1: OPCL("ror", a, n, f, sz); break;
          case 2: OPCL("rcl", a, n, f, sz); break;
          case 3: OPCL("rcr", a, n, f, sz); break;
          case 4: case 6: OPCL("shl", a, n, f, sz); break;
          case 5: OPCL("shr", a, n, f, sz); break;
          default: OPCL("sar", a, n, f, sz); break;
        }
        s.fl = f;
        lput(&s, &E, sz, a);
        break;
      }
      case X_SHD: {
        uint64_t a = lget(&s, &E, sz), b = lget(&s, &G, sz), n = (mode & M_IMM) ? (uint64_t)in.imm : s.g[1], f = s.fl;
        if (in.c) { OPSHD("shrd", a, b, n, f, sz); } else { OPSHD("shld", a, b, n, f, sz); }
        s.fl = f;
        lput(&s, &E, sz, a);
        break;
      }
      case X_UNARY: { /* c: 0 not 1 neg 2 inc 3 dec */
        uint64_t f = s.fl;
        if ((mode & M_LOCK) && E.k == 2) {
          uint64_t p = E.a;
          if (in.c == 0) { LOCK1("not", p, f, sz); } else if (in.c == 1) { LOCK1("neg", p, f, sz); } else if (in.c == 2) { LOCK1("inc", p, f, sz); } else { LOCK1("dec", p, f, sz); }
          s.fl = f;
          break;
        }
        uint64_t a = lget(&s, &E, sz);
        if (in.c == 0) { OP1("not", a, f, sz); } else if (in.c == 1) { OP1("neg", a, f, sz); } else if (in.c == 2) { OP1("inc", a, f, sz); } else { OP1("dec", a, f, sz); }
        s.fl = f;
        lput(&s, &E, sz, a);
        break;
      }
      case X_MULDIV: { /* c: 4 mul 5 imul 6 div 7 idiv（单操作数，rdx:rax） */
        uint64_t v = lget(&s, &E, sz), rax = s.g[0], rdx = s.g[2], f = s.fl;
#define MD(mn) switch (sz) { \
    case 1: __asm__ volatile(FL_IN mn "b %b3" FL_OUT : "+a"(rax), "+r"(f), "+d"(rdx) : "q"(v) : "cc"); break; \
    case 2: __asm__ volatile(FL_IN mn "w %w3" FL_OUT : "+a"(rax), "+r"(f), "+d"(rdx) : "r"(v) : "cc"); break; \
    case 4: __asm__ volatile(FL_IN mn "l %k3" FL_OUT : "+a"(rax), "+r"(f), "+d"(rdx) : "r"(v) : "cc"); break; \
    default: __asm__ volatile(FL_IN mn "q %3" FL_OUT : "+a"(rax), "+r"(f), "+d"(rdx) : "r"(v) : "cc"); }
        switch (in.c) {
          case 4: MD("mul"); break;
          case 5: MD("imul"); break;
          case 6: MD("div"); break;
          default: MD("idiv"); break;
        }
#undef MD
        s.g[0] = rax;
        s.g[2] = rdx;
        s.fl = f;
        break;
      }
      case X_IMUL: { /* G = E * (立即数或 G) */
        uint64_t a = (mode & M_IMM) ? lget(&s, &E, sz) : lget(&s, &G, sz), b = (mode & M_IMM) ? (uint64_t)in.imm : lget(&s, &E, sz), f = s.fl;
        if (mode & M_IMM) {
          uint64_t cur = s.g[G.reg];
          /* 三操作数形式：结果按宽度写 G（宿主两操作数 imul 对 cur 的高位处理与硬件一致） */
          uint64_t t = a;
          OP2W("imul", t, b, f, sz);
          if (sz == 2) cur = (cur & ~0xffffull) | (t & 0xffff); else cur = sz == 4 ? (uint32_t)t : t;
          s.g[G.reg] = cur;
        } else {
          OP2W("imul", a, b, f, sz);
          s.g[G.reg] = a;
        }
        s.fl = f;
        break;
      }
      case X_PUSH: {
        uint64_t v = (mode & M_IMM) ? (uint64_t)in.imm : lget(&s, &E, 8);
        s.g[RSP] -= 8;
        st(s.g[RSP], 8, v);
        break;
      }
      case X_POP: {
        uint64_t v = ld(s.g[RSP], 8);
        s.g[RSP] += 8;
        if (E.k == 2) {
          /* pop 到内存：地址按弹出后的 rsp 计算 */
          uint64_t a = (uint64_t)(int64_t)in.disp;
          if (in.base == B_RIP) a += fstart; else if (in.base < 16) a += s.g[in.base];
          if (in.idx < 16) a += s.g[in.idx] << in.sc;
          E.a = a;
        }
        lput(&s, &E, 8, v);
        break;
      }
      case X_JCC: if (!cond(s.fl, in.c)) break;
      /* fallthrough */
      case X_JMP:
        if (in.y) return xexit(&s, fstart + (uint64_t)in.imm);
        pc = (uint32_t)in.imm;
        break;
      case X_CALL:
        if (in.y) { slb_xcall(&s, fstart + (uint64_t)in.imm); break; }
        s.g[RSP] -= 8;
        st(s.g[RSP], 8, TAG | pc);
        pc = (uint32_t)in.imm;
        break;
      case X_JMPI: case X_CALLI: case X_RET: {
        uint64_t t;
        if (op == X_RET) { t = ld(s.g[RSP], 8); s.g[RSP] += 8 + (uint64_t)in.imm; }
        else t = lget(&s, &E, 8);
        if (op == X_CALLI) {
          if (t >= fstart && t < fend) { s.g[RSP] -= 8; st(s.g[RSP], 8, TAG | pc); pc = lookup(code, n, (uint32_t)(t - fstart)); }
          else slb_xcall(&s, t);
          break;
        }
        if ((t & TAG_MASK) == TAG) { pc = (uint32_t)t; break; }
        if (t >= fstart && t < fend && t != fstart) { pc = lookup(code, n, (uint32_t)(t - fstart)); break; }
        return xexit(&s, t);
      }
      case X_SETCC: lputw(&s, &E, 1, (uint64_t)cond(s.fl, in.c)); break;
      case X_CMOV: {
        uint64_t v = lget(&s, &E, sz), cur = s.g[G.reg];
        if (cond(s.fl, in.c)) cur = sz == 8 ? v : sz == 4 ? (uint32_t)v : ((cur & ~0xffffull) | (v & 0xffff));
        else if (sz == 4) cur = (uint32_t)cur;
        s.g[G.reg] = cur;
        break;
      }
      case X_CONV:
        if (in.c == 0) { /* cbw / cwde / cdqe */
          unsigned h = sz / 2;
          uint64_t v = (uint64_t)sxt(s.g[0] & msk(h), h);
          loc_t A = {0, 0, 0, 0};
          lputw(&s, &A, sz, v);
        } else { /* cwd / cdq / cqo */
          uint64_t v = sxt(s.g[0] & msk(sz), sz) < 0 ? ~0ull : 0;
          loc_t D = {0, 2, 0, 0};
          lputw(&s, &D, sz, v);
        }
        break;
      case X_BT: { /* c: 0 bt 1 bts 2 btr 3 btc；位号 = 立即数或 G */
        uint64_t off = (mode & M_IMM) ? (uint64_t)in.imm : lget(&s, &G, sz), f = s.fl;
        const unsigned bits = sz * 8;
        if (E.k == 2 && !(mode & M_IMM)) { /* 内存位串：按有符号位号移动地址 */
          int64_t so = sxt(off & msk(sz), sz);
          E.a += (uint64_t)((so >> (bits == 64 ? 6 : bits == 32 ? 5 : 4)) * (int64_t)sz);
          off = (uint64_t)so & (bits - 1);
        }
        if ((mode & M_LOCK) && E.k == 2) {
          uint64_t p = E.a, o = off & (bits - 1);
#define LBT(mn) switch (sz) { case 2: __asm__ volatile(FL_IN "lock " mn "w %w2, (%0)" FL_OUT : "+r"(p), "+r"(f) : "r"(o) : "cc", "memory"); break; \
    case 4: __asm__ volatile(FL_IN "lock " mn "l %k2, (%0)" FL_OUT : "+r"(p), "+r"(f) : "r"(o) : "cc", "memory"); break; \
    default: __asm__ volatile(FL_IN "lock " mn "q %2, (%0)" FL_OUT : "+r"(p), "+r"(f) : "r"(o) : "cc", "memory"); }
          if (in.c == 1) { LBT("bts"); } else if (in.c == 2) { LBT("btr"); } else { LBT("btc"); }
#undef LBT
          s.fl = f;
          break;
        }
        uint64_t a = lget(&s, &E, sz);
        off &= bits - 1;
        switch (in.c) {
          case 0: OP2W("bt", a, off, f, sz); break;
          case 1: OP2W("bts", a, off, f, sz); break;
          case 2: OP2W("btr", a, off, f, sz); break;
          default: OP2W("btc", a, off, f, sz); break;
        }
        s.fl = f;
        if (in.c) lput(&s, &E, sz, a);
        break;
      }
      case X_BITS: { /* c: 0 bsf 1 bsr 2 tzcnt 3 lzcnt 4 popcnt */
        uint64_t v = lget(&s, &E, sz), a = s.g[G.reg], f = s.fl;
        switch (in.c) {
          case 0: OP2W("bsf", a, v, f, sz); break;
          case 1: OP2W("bsr", a, v, f, sz); break;
          case 2: OP2W("tzcnt", a, v, f, sz); break;
          case 3: OP2W("lzcnt", a, v, f, sz); break;
          default: OP2W("popcnt", a, v, f, sz); break;
        }
        s.g[G.reg] = a;
        s.fl = f;
        break;
      }
      case X_BSWAP: {
        uint64_t a = s.g[G.reg];
        if (sz == 8) __asm__("bswapq %0" : "+r"(a)); else __asm__("bswapl %k0" : "+r"(a));
        s.g[G.reg] = a;
        break;
      }
      case X_XADD: {
        uint64_t b = lget(&s, &G, sz), f = s.fl;
        if (E.k == 2 && !E.seg) {
          uint64_t p = E.a;
#define XA(pre) switch (sz) { case 1: __asm__ volatile(FL_IN pre "xaddb %b0, (%2)" FL_OUT : "+r"(b), "+r"(f) : "r"(p) : "cc", "memory"); break; \
    case 2: __asm__ volatile(FL_IN pre "xaddw %w0, (%2)" FL_OUT : "+r"(b), "+r"(f) : "r"(p) : "cc", "memory"); break; \
    case 4: __asm__ volatile(FL_IN pre "xaddl %k0, (%2)" FL_OUT : "+r"(b), "+r"(f) : "r"(p) : "cc", "memory"); break; \
    default: __asm__ volatile(FL_IN pre "xaddq %0, (%2)" FL_OUT : "+r"(b), "+r"(f) : "r"(p) : "cc", "memory"); }
          if (mode & M_LOCK) { XA("lock "); } else { XA(""); }
#undef XA
          lputw(&s, &G, sz, b);
        } else {
          uint64_t a = lget(&s, &E, sz), old = a;
          OP2("add", a, b, f, sz);
          lputw(&s, &G, sz, old);
          lput(&s, &E, sz, a);
        }
        s.fl = f;
        break;
      }
      case X_CMPXCHG: {
        uint64_t b = lget(&s, &G, sz), rax = s.g[0], f = s.fl;
        if (E.k == 2 && !E.seg) {
          uint64_t p = E.a;
#define CX(pre) switch (sz) { case 1: __asm__ volatile(FL_IN pre "cmpxchgb %b3, (%2)" FL_OUT : "+a"(rax), "+r"(f) : "r"(p), "q"(b) : "cc", "memory"); break; \
    case 2: __asm__ volatile(FL_IN pre "cmpxchgw %w3, (%2)" FL_OUT : "+a"(rax), "+r"(f) : "r"(p), "r"(b) : "cc", "memory"); break; \
    case 4: __asm__ volatile(FL_IN pre "cmpxchgl %k3, (%2)" FL_OUT : "+a"(rax), "+r"(f) : "r"(p), "r"(b) : "cc", "memory"); break; \
    default: __asm__ volatile(FL_IN pre "cmpxchgq %3, (%2)" FL_OUT : "+a"(rax), "+r"(f) : "r"(p), "r"(b) : "cc", "memory"); }
          if (mode & M_LOCK) { CX("lock "); } else { CX(""); }
#undef CX
          s.g[0] = rax;
        } else {
          uint64_t a = lget(&s, &E, sz), t = rax;
          OP2("cmp", t, a, f, sz);
          if (f & 0x40) lputw(&s, &E, sz, b);
          else { loc_t A = {0, 0, 0, 0}; lputw(&s, &A, sz, a); }
        }
        s.fl = f;
        break;
      }
      case X_LEAVE: s.g[RSP] = s.g[5]; s.g[5] = ld(s.g[RSP], 8); s.g[RSP] += 8; break;
      case X_TRAP: __builtin_trap();
      case X_STR: { /* c: 0 movs 1 stos 2 lods 3 cmps 4 scas；方向标志按 0 */
        const unsigned c = in.c;
        const int rep = mode & (M_REP | M_REPNE);
        for (;;) {
          if (rep && s.g[1] == 0) break;
          uint64_t f = s.fl;
          if (c == 0) st(s.g[7], sz, ld(s.g[6], sz));
          else if (c == 1) st(s.g[7], sz, s.g[0]);
          else if (c == 2) { loc_t A = {0, 0, 0, 0}; lputw(&s, &A, sz, ld(s.g[6], sz)); }
          else if (c == 3) { uint64_t a = ld(s.g[6], sz); OP2("cmp", a, ld(s.g[7], sz), f, sz); s.fl = f; }
          else { uint64_t a = s.g[0]; OP2("cmp", a, ld(s.g[7], sz), f, sz); s.fl = f; }
          if (c == 0 || c == 2 || c == 3) s.g[6] += sz;
          if (c != 2) s.g[7] += sz;
          if (!rep) break;
          s.g[1]--;
          if (c >= 3) {
            int zf = (s.fl >> 6) & 1;
            if ((mode & M_REP) && !zf) break;
            if ((mode & M_REPNE) && zf) break;
          }
        }
        break;
      }
      case X_FLAG: /* c: 0 clc 1 stc 2 cmc */
        if (in.c == 0) s.fl &= ~1ull; else if (in.c == 1) s.fl |= 1; else s.fl ^= 1;
        break;
      case X_FENCE: __atomic_thread_fence(__ATOMIC_SEQ_CST); break;
      case X_SSE: sse_exec(&s, &in, E.a); break;
      default: __builtin_trap();
    }
  }
}
