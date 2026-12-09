/* SLB-Shield SO 虚拟化解释器（BK-012，arm64）：与加载桩 sostub.c 一起编进注入段（独立环境、位置无关）。
 *   · 加壳时把选中函数的 AArch64 机器码逐条翻译成本次加固随机编码的 16 字节虚拟指令（与机器码一一对应，便于 BR 跳转表换算），
 *     函数入口改成「bti c; mov x16, #编号; adrp/add x17, slb_vm_entry; br x17」，其余字节填随机数
 *   · slb_vm_entry：保存参数寄存器 → 换到独立的解释器栈（真实线程栈只给被虚拟化的函数当栈用，栈参数偏移不变）→ 解释执行
 *   · 外部调用（BL / BLR / 尾跳）经 slb_vcall 把虚拟寄存器装进真实寄存器、真实 sp 设为虚拟 sp 再调用，返回后取回 x0/x1/q0-q3
 *   · 指令数据用 ChaCha20 加密存放，进入函数时解密到解释器栈
 */
#include <stdint.h>
#include <stddef.h>

/* 虚拟指令（加壳器 sovmp.mjs 从这里读取顺序；实际编码每次加固随机置换） */
enum {
  V_NOP, V_ADDI, V_ADDSR, V_ADDER, V_ADC, V_LOGI, V_LOGSR, V_MOVW, V_BFM, V_EXTR, V_CCMP, V_CSEL, V_DP1, V_DP2, V_DP3,
  V_LDST, V_LDP, V_LDX, V_B, V_BEXT, V_BL, V_BLEXT, V_BCOND, V_CBZ, V_TBZ, V_BR, V_BLR, V_RET, V_BAR, V_MRS, V_MSR, V_SVC, V_TRAP,
  V_FMOVG, V_FCVTI, V_FP1, V_FP2, V_FP3, V_FCMP, V_FCSEL, V_FMOVI, V_VMOVI, V_VMOV, V_VCNT, V_VADDLV, V_VEC, V_VLDST,
  V__COUNT
};

/* V_VEC 子操作（加壳器从这里读取顺序）：a = 元素宽度 log2（源宽度），c 位 0 = Q（128 位）、位 1 = 无符号、位 2 = 「2」（取高半部分），
 * imm = 移位量 / 元素序号 / 表长等 */
enum {
  VS_ADD, VS_SUB, VS_MUL, VS_MLA, VS_MLS, VS_AND, VS_BIC, VS_ORR, VS_ORN, VS_EOR, VS_BSL, VS_BIT, VS_BIF,
  VS_CMEQ, VS_CMGT, VS_CMGE, VS_CMHI, VS_CMHS, VS_CMTST, VS_MAX, VS_MIN, VS_ADDP, VS_MAXP, VS_MINP, VS_ABD, VS_QADD, VS_QSUB,
  VS_FADD, VS_FSUB, VS_FMUL, VS_FDIV, VS_FMLA, VS_FMLS, VS_FMAX, VS_FMIN, VS_FMAXNM, VS_FMINNM, VS_FCMEQ, VS_FCMGE, VS_FCMGT, VS_FADDP, VS_FABD,
  VS_ADDL, VS_ADDW, VS_SUBL, VS_SUBW, VS_MLAL, VS_MLSL, VS_MULL,
  VS_REV64, VS_REV32, VS_REV16, VS_NOT, VS_RBIT, VS_CLZ, VS_CMGT0, VS_CMGE0, VS_CMEQ0, VS_CMLE0, VS_CMLT0, VS_ABS, VS_NEG, VS_XTN, VS_SQXTN, VS_UQXTN, VS_SQXTUN,
  VS_FABS, VS_FNEG, VS_FSQRT, VS_SCVTF, VS_UCVTF, VS_FCVTZS, VS_FCVTZU,
  VS_ADDV, VS_MAXV, VS_MINV, VS_ADDLV, VS_FMAXV, VS_FMINV, VS_FMAXNMV, VS_FMINNMV,
  VS_DUPE, VS_DUPG, VS_INSG, VS_INSE, VS_UMOV, VS_SMOV,
  VS_ZIP1, VS_ZIP2, VS_UZP1, VS_UZP2, VS_TRN1, VS_TRN2, VS_EXT, VS_TBL, VS_TBX,
  VS_SHL, VS_SHR, VS_SRA, VS_SHLL, VS_SHRN, VS_SLI, VS_SRI,
  VS_MULE, VS_MLAE, VS_MLSE, VS_FMULE, VS_FMLAE, VS_FMLSE, VS_MULLE, VS_MLALE, VS_MLSLE,
  VS_ADDPS, VS_FADDPS, VS_FMAXPS, VS_FMINPS, VS_ORRI, VS_BICI, VS_FMAXNMPS, VS_FMINNMPS,
  VS__COUNT
};

#define XSP 31
#define XZR 32
#define XBASE 33
#define RET_SENTINEL 0x5a5a5a5a00000000ull
#define LR_TAG 0xbeef000000000000ull
#define LR_MASK 0xffff000000000000ull

typedef struct { uint8_t op, rd, rn, rm, ra, a, b, c; int64_t imm; } vins_t;
typedef struct { uint64_t fvaddr, code_vaddr; uint32_t n, fsize; } vfunc_t;
struct slb_vmp {
  uint32_t magic, nfunc;
  uint64_t self_vaddr; /* 本结构的链接地址（加壳器写入），用来算装载基址 */
  uint64_t tab_vaddr;  /* vfunc_t 表 */
  uint8_t key[32];
  uint8_t dec[256];    /* 编码 → 虚拟指令 */
};
#ifdef __APPLE__
/* macOS：解释器编进注入的防护库，函数表 / 指令数据 / slb_vmp 由生成的源码在 include 本文件之前定义（SLB_TAB、SLB_NFUNC、SLB_TEXT_VMADDR）；
 * 指令数据地址直接是指针，装载基址取主程序的 slide */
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

typedef struct {
  uint64_t x[34]; /* 0-30 通用；31 sp；32 零寄存器；33 装载基址 */
  uint64_t nzcv;  /* 位 31..28 = N Z C V */
  uint64_t v[32][2];
  uint64_t xmon;  /* 独占监视地址 */
  uint64_t xval;
} vstate;

/* slb_vcall 的汇编按这些偏移取值 */
_Static_assert(__builtin_offsetof(vstate, x) == 0 && __builtin_offsetof(vstate, v) == 280, "vstate layout");

/* 进入时临时帧（slb_vm_entry 在调用者栈上压的）：x0-x8, x30, x16, x29, q0-q7, x19-x28 */
#define TF_X0 0
#define TF_X30 72
#define TF_ID 80
#define TF_X29 88
#define TF_Q0 96
#define TF_X19 224
#define TF_SIZE 320

static inline uint64_t ld64(const void *p) { uint64_t v; __builtin_memcpy(&v, p, 8); return v; }

/* ── 解释器栈：注入段只读可执行（安卓不允许可写可执行段），不能有全局可写状态，每次进入时映射、退出时释放 ── */
#define STK_SZ (256 * 1024)
#ifdef __APPLE__
__attribute__((used, visibility("hidden"))) uint8_t *slb_istack_get(void) {
  void *p = mmap(0, STK_SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  return p == MAP_FAILED ? 0 : (uint8_t *)p + STK_SZ;
}
__attribute__((used, visibility("hidden"))) void slb_istack_put(uint8_t *top) { munmap(top - STK_SZ, STK_SZ); }
#else
static long vsc(long n, long a, long b, long c, long d, long e, long f) {
  register long x8 __asm__("x8") = n, x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c, x3 __asm__("x3") = d, x4 __asm__("x4") = e, x5 __asm__("x5") = f;
  __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
  return x0;
}
__attribute__((used, visibility("hidden"))) uint8_t *slb_istack_get(void) {
  long p = vsc(222 /* mmap */, 0, STK_SZ, 3, 0x22 /* PRIVATE|ANON */, -1, 0);
  return p < 0 && p > -4096 ? 0 : (uint8_t *)p + STK_SZ;
}
__attribute__((used, visibility("hidden"))) void slb_istack_put(uint8_t *top) { vsc(215 /* munmap */, (long)(top - STK_SZ), STK_SZ, 0, 0, 0, 0); }

/* 独立环境：编译器生成的结构体拷贝 / 清零调用由这里提供 */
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

/* ── 外部调用：虚拟寄存器 → 真实寄存器，真实 sp = 虚拟 sp ── */
__attribute__((naked, used, visibility("hidden"))) void slb_vcall(vstate *st, uint64_t target) {
  __asm__ volatile(
      "stp x29, x30, [sp, #-96]!\n"
      "stp x19, x20, [sp, #16]\n"
      "stp x21, x22, [sp, #32]\n"
      "mov x29, sp\n"
      "mov x19, x0\n"
      "mov x20, sp\n"
      "mov x16, x1\n"
      "add x9, x19, #280\n" /* v[0] */
      "ldp q0, q1, [x9, #0]\n"
      "ldp q2, q3, [x9, #32]\n"
      "ldp q4, q5, [x9, #64]\n"
      "ldp q6, q7, [x9, #96]\n"
      "ldr x9, [x19, #248]\n" /* x[31] = sp */
      "ldp x0, x1, [x19, #0]\n"
      "ldp x2, x3, [x19, #16]\n"
      "ldp x4, x5, [x19, #32]\n"
      "ldp x6, x7, [x19, #48]\n"
      "ldr x8, [x19, #64]\n"
      "mov sp, x9\n"
      "blr x16\n"
      "mov sp, x20\n"
      "stp x0, x1, [x19, #0]\n"
      "add x9, x19, #280\n"
      "stp q0, q1, [x9, #0]\n"
      "stp q2, q3, [x9, #32]\n"
      "ldp x21, x22, [sp, #32]\n"
      "ldp x19, x20, [sp, #16]\n"
      "ldp x29, x30, [sp], #96\n"
      "ret\n");
}

static void vrun(uint8_t *tf);

/* 入口：x16 = 函数编号，x30 = 返回地址，sp = 调用者栈 */
__attribute__((naked, used, visibility("hidden"))) void slb_vm_entry(void) {
  __asm__ volatile(
      ".inst 0xd50324df\n" /* bti jc */
      "sub sp, sp, #320\n"
      "stp x0, x1, [sp, #0]\n"
      "stp x2, x3, [sp, #16]\n"
      "stp x4, x5, [sp, #32]\n"
      "stp x6, x7, [sp, #48]\n"
      "stp x8, x30, [sp, #64]\n"
      "stp x16, x29, [sp, #80]\n"
      "stp q0, q1, [sp, #96]\n"
      "stp q2, q3, [sp, #128]\n"
      "stp q4, q5, [sp, #160]\n"
      "stp q6, q7, [sp, #192]\n"
      "stp x19, x20, [sp, #224]\n"
      "stp x21, x22, [sp, #240]\n"
      "stp x23, x24, [sp, #256]\n"
      "stp x25, x26, [sp, #272]\n"
      "stp x27, x28, [sp, #288]\n"
      "bl " SYM("slb_istack_get") "\n"
      "cbz x0, 9f\n"
      "mov x9, sp\n"
      "mov sp, x0\n"
      "stp x9, x0, [sp, #-16]!\n" /* 记住调用者栈上的临时帧与解释器栈顶 */
      "mov x0, x9\n"
      "bl " SYM("vrun_c") "\n"
      "ldp x9, x0, [sp], #16\n"
      "mov sp, x9\n"
      "bl " SYM("slb_istack_put") "\n"
      "ldp x0, x1, [sp, #0]\n"
      "ldp q0, q1, [sp, #96]\n"
      "ldp q2, q3, [sp, #128]\n"
      "ldp x19, x20, [sp, #224]\n"
      "ldp x21, x22, [sp, #240]\n"
      "ldp x23, x24, [sp, #256]\n"
      "ldp x25, x26, [sp, #272]\n"
      "ldp x27, x28, [sp, #288]\n"
      "ldr x30, [sp, #72]\n"
      "ldr x29, [sp, #88]\n"
      "add sp, sp, #320\n"
      "ret\n"
      "9: brk #0x3e8\n");
}
__attribute__((used, visibility("hidden"))) void vrun_c(uint8_t *tf) { vrun(tf); }

/* ── ChaCha20（指令数据解密） ── */
#define RL(v, c) (((v) << (c)) | ((v) >> (32 - (c))))
#define QR(a, b, c, d) a += b; d = RL(d ^ a, 16); c += d; b = RL(b ^ c, 12); a += b; d = RL(d ^ a, 8); c += d; b = RL(b ^ c, 7);
static void vchacha(const volatile uint8_t *key, uint32_t ctr, uint8_t out[64]) {
  uint32_t s[16] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
  for (int i = 0; i < 8; i++) s[4 + i] = (uint32_t)key[i * 4] | (uint32_t)key[i * 4 + 1] << 8 | (uint32_t)key[i * 4 + 2] << 16 | (uint32_t)key[i * 4 + 3] << 24;
  s[12] = ctr; s[13] = s[14] = s[15] = 0;
  uint32_t x[16];
  for (int i = 0; i < 16; i++) x[i] = s[i];
  for (int i = 0; i < 10; i++) { QR(x[0], x[4], x[8], x[12]) QR(x[1], x[5], x[9], x[13]) QR(x[2], x[6], x[10], x[14]) QR(x[3], x[7], x[11], x[15]) QR(x[0], x[5], x[10], x[15]) QR(x[1], x[6], x[11], x[12]) QR(x[2], x[7], x[8], x[13]) QR(x[3], x[4], x[9], x[14]) }
  for (int i = 0; i < 16; i++) { uint32_t v = x[i] + s[i]; out[i * 4] = (uint8_t)v; out[i * 4 + 1] = (uint8_t)(v >> 8); out[i * 4 + 2] = (uint8_t)(v >> 16); out[i * 4 + 3] = (uint8_t)(v >> 24); }
}

/* ── 条件码 ── */
static int cond(uint64_t f, unsigned c) {
  int N = (f >> 31) & 1, Z = (f >> 30) & 1, C = (f >> 29) & 1, V = (f >> 28) & 1, r;
  switch (c >> 1) {
    case 0: r = Z; break;
    case 1: r = C; break;
    case 2: r = N; break;
    case 3: r = V; break;
    case 4: r = C && !Z; break;
    case 5: r = N == V; break;
    case 6: r = N == V && !Z; break;
    default: r = 1; break;
  }
  if ((c & 1) && c != 15) r = !r;
  return r;
}
static uint64_t addflags(uint64_t a, uint64_t b, uint64_t carry, int sf, uint64_t *res) {
  uint64_t N, Z, C, V, r;
  if (sf) {
    r = a + b + carry;
    __uint128_t u = (__uint128_t)a + b + carry;
    C = (u >> 64) & 1;
    V = ((~(a ^ b) & (a ^ r)) >> 63) & 1;
    N = r >> 63;
    Z = r == 0;
  } else {
    uint32_t a32 = (uint32_t)a, b32 = (uint32_t)b, r32 = a32 + b32 + (uint32_t)carry;
    uint64_t u = (uint64_t)a32 + b32 + carry;
    C = (u >> 32) & 1;
    V = ((~(a32 ^ b32) & (a32 ^ r32)) >> 31) & 1;
    N = r32 >> 31;
    Z = r32 == 0;
    r = r32;
  }
  *res = r;
  return N << 31 | Z << 30 | C << 29 | V << 28;
}
static uint64_t shiftv(uint64_t v, unsigned type, unsigned amt, int sf) {
  if (!sf) {
    uint32_t w = (uint32_t)v;
    amt &= 31;
    switch (type) {
      case 0: return (uint32_t)(w << amt);
      case 1: return w >> amt;
      case 2: return (uint32_t)((int32_t)w >> amt);
      default: return amt ? (uint32_t)((w >> amt) | (w << (32 - amt))) : w;
    }
  }
  amt &= 63;
  switch (type) {
    case 0: return v << amt;
    case 1: return v >> amt;
    case 2: return (uint64_t)((int64_t)v >> amt);
    default: return amt ? (v >> amt) | (v << (64 - amt)) : v;
  }
}
static uint64_t extendv(uint64_t v, unsigned opt, unsigned sh) {
  switch (opt) {
    case 0: v = (uint8_t)v; break;
    case 1: v = (uint16_t)v; break;
    case 2: v = (uint32_t)v; break;
    case 3: break;
    case 4: v = (uint64_t)(int64_t)(int8_t)v; break;
    case 5: v = (uint64_t)(int64_t)(int16_t)v; break;
    case 6: v = (uint64_t)(int64_t)(int32_t)v; break;
    default: break;
  }
  return v << sh;
}
static uint64_t ror64(uint64_t v, unsigned r, unsigned w) {
  r %= w;
  if (w == 32) { uint32_t x = (uint32_t)v; return r ? (uint32_t)((x >> r) | (x << (32 - r))) : x; }
  return r ? (v >> r) | (v << (64 - r)) : v;
}

#define R(i) (st.x[i])
#define WR(d, v, sf) do { if ((d) != XZR) st.x[d] = (sf) ? (uint64_t)(v) : (uint64_t)(uint32_t)(v); } while (0)
#define FD(i) (*(double *)&st.v[i][0])
#define FS(i) (*(float *)&st.v[i][0])

/* ── 向量寄存器按元素读写（小端：元素 i 在第 i 个 2^es 字节） ── */
static uint64_t vl(const uint64_t *v, unsigned es, unsigned i) {
  const uint8_t *b = (const uint8_t *)v;
  uint64_t x = 0;
  for (unsigned k = 0; k < (1u << es); k++) x |= (uint64_t)b[(i << es) + k] << (8 * k);
  return x;
}
static void vs(uint64_t *v, unsigned es, unsigned i, uint64_t x) {
  uint8_t *b = (uint8_t *)v;
  for (unsigned k = 0; k < (1u << es); k++) b[(i << es) + k] = (uint8_t)(x >> (8 * k));
}
static int64_t sx(uint64_t x, unsigned es) {
  unsigned bits = 8u << es;
  return bits >= 64 ? (int64_t)x : (int64_t)(x << (64 - bits)) >> (64 - bits);
}
static uint64_t emask(unsigned es) { return es >= 3 ? ~0ull : ((1ull << (8u << es)) - 1); }
static double vf(const uint64_t *v, unsigned es, unsigned i) {
  uint64_t x = vl(v, es, i);
  if (es == 3) { double d; __builtin_memcpy(&d, &x, 8); return d; }
  uint32_t u = (uint32_t)x; float f; __builtin_memcpy(&f, &u, 4); return f;
}
static uint64_t fv(double d, unsigned es) {
  if (es == 3) { uint64_t x; __builtin_memcpy(&x, &d, 8); return x; }
  float f = (float)d; uint32_t u; __builtin_memcpy(&u, &f, 4); return u;
}
static uint64_t sat(int64_t x, unsigned es, int uns) {
  unsigned bits = 8u << es;
  if (uns) { int64_t mx = (int64_t)((1ull << bits) - 1); return (uint64_t)(x < 0 ? 0 : x > mx ? mx : x); }
  int64_t mx = (int64_t)((1ull << (bits - 1)) - 1), mn = -mx - 1;
  return (uint64_t)(x < mn ? mn : x > mx ? mx : x) & emask(es);
}
static double fmaxv(double x, double y, int nm) {
  if (x != x || y != y) return nm ? (x != x ? y : x) : x + y;
  if (x == y) return __builtin_signbit(x) ? y : x;
  return x > y ? x : y;
}
static double fminv(double x, double y, int nm) {
  if (x != x || y != y) return nm ? (x != x ? y : x) : x + y;
  if (x == y) return __builtin_signbit(x) ? x : y;
  return x < y ? x : y;
}

/* 通用向量指令：op 字段见 VS_* */
static void vec_exec(vstate *stp, unsigned sub, unsigned rd, unsigned rn, unsigned rm, unsigned ra, unsigned es, unsigned c, int64_t imm) {
  vstate *s = stp;
  uint64_t (*V)[2] = s->v;
  const int Q = c & 1, U = (c >> 1) & 1, H2 = (c >> 2) & 1;
  const unsigned bytes = Q ? 16 : 8, n = (c & 8) ? 1 : bytes >> es; /* c 位 3 = 标量形式（只算第 0 个元素） */
  uint64_t r[2] = {0, 0}, d0[2] = {V[rd][0], V[rd][1]}, A[2] = {V[rn][0], V[rn][1]}, B[2] = {V[rm][0], V[rm][1]};
  const uint64_t M = emask(es);
  int keep = 0; /* 1 = 结果整寄存器写回（不按 Q 清高半） */
  switch (sub) {
    case VS_ADD: case VS_SUB: case VS_MUL: case VS_MLA: case VS_MLS: case VS_CMEQ: case VS_CMGT: case VS_CMGE: case VS_CMHI: case VS_CMHS: case VS_CMTST:
    case VS_MAX: case VS_MIN: case VS_ABD: case VS_QADD: case VS_QSUB:
      for (unsigned i = 0; i < n; i++) {
        uint64_t x = vl(A, es, i), y = vl(B, es, i), z = vl(d0, es, i), o = 0;
        int64_t sxv = sx(x, es), syv = sx(y, es);
        switch (sub) {
          case VS_ADD: o = x + y; break;
          case VS_SUB: o = x - y; break;
          case VS_MUL: o = x * y; break;
          case VS_MLA: o = z + x * y; break;
          case VS_MLS: o = z - x * y; break;
          case VS_CMEQ: o = x == y ? M : 0; break;
          case VS_CMGT: o = sxv > syv ? M : 0; break;
          case VS_CMGE: o = sxv >= syv ? M : 0; break;
          case VS_CMHI: o = x > y ? M : 0; break;
          case VS_CMHS: o = x >= y ? M : 0; break;
          case VS_CMTST: o = (x & y) ? M : 0; break;
          case VS_MAX: o = U ? (x > y ? x : y) : (uint64_t)(sxv > syv ? sxv : syv); break;
          case VS_MIN: o = U ? (x < y ? x : y) : (uint64_t)(sxv < syv ? sxv : syv); break;
          case VS_ABD: o = U ? (x > y ? x - y : y - x) : (uint64_t)(sxv > syv ? sxv - syv : syv - sxv); break;
          case VS_QADD: o = U ? (x + y > M ? M : x + y) : sat(sxv + syv, es, 0); break;
          default: o = U ? (x < y ? 0 : x - y) : sat(sxv - syv, es, 0); break;
        }
        vs(r, es, i, o & M);
      }
      break;
    case VS_AND: r[0] = A[0] & B[0]; r[1] = A[1] & B[1]; break;
    case VS_BIC: r[0] = A[0] & ~B[0]; r[1] = A[1] & ~B[1]; break;
    case VS_ORR: r[0] = A[0] | B[0]; r[1] = A[1] | B[1]; break;
    case VS_ORN: r[0] = A[0] | ~B[0]; r[1] = A[1] | ~B[1]; break;
    case VS_EOR: r[0] = A[0] ^ B[0]; r[1] = A[1] ^ B[1]; break;
    case VS_BSL: for (int k = 0; k < 2; k++) r[k] = (d0[k] & A[k]) | (~d0[k] & B[k]); break;
    case VS_BIT: for (int k = 0; k < 2; k++) r[k] = (A[k] & B[k]) | (d0[k] & ~B[k]); break;
    case VS_BIF: for (int k = 0; k < 2; k++) r[k] = (d0[k] & B[k]) | (A[k] & ~B[k]); break;
    case VS_ADDP: case VS_MAXP: case VS_MINP:
      for (unsigned i = 0; i < n; i++) {
        const uint64_t *src = i < n / 2 ? A : B;
        unsigned j = (i % (n / 2)) * 2;
        uint64_t x = vl(src, es, j), y = vl(src, es, j + 1);
        int64_t a1 = sx(x, es), b1 = sx(y, es);
        uint64_t o = sub == VS_ADDP ? x + y : sub == VS_MAXP ? (U ? (x > y ? x : y) : (uint64_t)(a1 > b1 ? a1 : b1)) : (U ? (x < y ? x : y) : (uint64_t)(a1 < b1 ? a1 : b1));
        vs(r, es, i, o & M);
      }
      break;
    case VS_FADD: case VS_FSUB: case VS_FMUL: case VS_FDIV: case VS_FMLA: case VS_FMLS: case VS_FMAX: case VS_FMIN: case VS_FMAXNM: case VS_FMINNM:
    case VS_FCMEQ: case VS_FCMGE: case VS_FCMGT: case VS_FABD:
      for (unsigned i = 0; i < n; i++) {
        double x = vf(A, es, i), y = vf(B, es, i), z = vf(d0, es, i), o = 0;
        uint64_t raw = 0;
        int cmp = -1;
        switch (sub) {
          case VS_FADD: o = x + y; break;
          case VS_FSUB: o = x - y; break;
          case VS_FMUL: o = x * y; break;
          case VS_FDIV: o = x / y; break;
          case VS_FMLA: o = es == 3 ? __builtin_fma(x, y, z) : __builtin_fmaf((float)x, (float)y, (float)z); break;
          case VS_FMLS: o = es == 3 ? __builtin_fma(-x, y, z) : __builtin_fmaf(-(float)x, (float)y, (float)z); break;
          case VS_FMAX: o = fmaxv(x, y, 0); break;
          case VS_FMIN: o = fminv(x, y, 0); break;
          case VS_FMAXNM: o = fmaxv(x, y, 1); break;
          case VS_FMINNM: o = fminv(x, y, 1); break;
          case VS_FABD: o = __builtin_fabs(x - y); break;
          case VS_FCMEQ: cmp = x == y; break;
          case VS_FCMGE: cmp = x >= y; break;
          default: cmp = x > y; break;
        }
        if (cmp >= 0) raw = cmp ? M : 0;
        else if (es == 2) { float f = (float)o; uint32_t u; __builtin_memcpy(&u, &f, 4); raw = u; }
        else raw = fv(o, es);
        vs(r, es, i, raw);
      }
      break;
    case VS_FADDP:
      for (unsigned i = 0; i < n; i++) {
        const uint64_t *src = i < n / 2 ? A : B;
        unsigned j = (i % (n / 2)) * 2;
        double o = vf(src, es, j) + vf(src, es, j + 1);
        if (es == 2) { float f = (float)vf(src, es, j) + (float)vf(src, es, j + 1); uint32_t u; __builtin_memcpy(&u, &f, 4); vs(r, es, i, u); }
        else vs(r, es, i, fv(o, es));
      }
      break;
    case VS_ADDL: case VS_ADDW: case VS_SUBL: case VS_SUBW: case VS_MLAL: case VS_MLSL: case VS_MULL:
    case VS_MULLE: case VS_MLALE: case VS_MLSLE: {
      /* 宽窄混合：源元素 es，结果元素 es+1；「2」取源的高 64 位 */
      unsigned cnt = 8 >> es, base = H2 ? cnt : 0;
      for (unsigned i = 0; i < cnt; i++) {
        uint64_t yv = (sub == VS_MULLE || sub == VS_MLALE || sub == VS_MLSLE) ? vl(B, es, (unsigned)imm) : vl(B, es, base + i);
        int64_t xs, ys;
        if (sub == VS_ADDW || sub == VS_SUBW) { uint64_t xw = vl(A, es + 1, i); xs = U ? (int64_t)xw : sx(xw, es + 1); }
        else { uint64_t x = vl(A, es, base + i); xs = U ? (int64_t)x : sx(x, es); }
        ys = U ? (int64_t)yv : sx(yv, es);
        uint64_t z = vl(d0, es + 1, i), o;
        switch (sub) {
          case VS_ADDL: case VS_ADDW: o = (uint64_t)(xs + ys); break;
          case VS_SUBL: case VS_SUBW: o = (uint64_t)(xs - ys); break;
          case VS_MLAL: case VS_MLALE: o = z + (uint64_t)(xs * ys); break;
          case VS_MLSL: case VS_MLSLE: o = z - (uint64_t)(xs * ys); break;
          default: o = (uint64_t)(xs * ys); break;
        }
        vs(r, es + 1, i, o & emask(es + 1));
      }
      keep = 2;
      break;
    }
    case VS_REV64: case VS_REV32: case VS_REV16: {
      unsigned grp = sub == VS_REV64 ? 8 : sub == VS_REV32 ? 4 : 2, per = grp >> es;
      for (unsigned i = 0; i < n; i++) vs(r, es, i, vl(A, es, (i / per) * per + (per - 1 - i % per)));
      break;
    }
    case VS_NOT: r[0] = ~A[0]; r[1] = ~A[1]; break;
    case VS_RBIT:
      for (unsigned i = 0; i < bytes; i++) { uint8_t b = ((uint8_t *)A)[i], o = 0; for (int k = 0; k < 8; k++) if (b >> k & 1) o |= (uint8_t)(1 << (7 - k)); ((uint8_t *)r)[i] = o; }
      break;
    case VS_CLZ: case VS_CMGT0: case VS_CMGE0: case VS_CMEQ0: case VS_CMLE0: case VS_CMLT0: case VS_ABS: case VS_NEG:
      for (unsigned i = 0; i < n; i++) {
        uint64_t x = vl(A, es, i), o = 0;
        int64_t v = sx(x, es);
        switch (sub) {
          case VS_CLZ: { unsigned bits = 8u << es, k = 0; while (k < bits && !((x >> (bits - 1 - k)) & 1)) k++; o = k; break; }
          case VS_CMGT0: o = v > 0 ? M : 0; break;
          case VS_CMGE0: o = v >= 0 ? M : 0; break;
          case VS_CMEQ0: o = x == 0 ? M : 0; break;
          case VS_CMLE0: o = v <= 0 ? M : 0; break;
          case VS_CMLT0: o = v < 0 ? M : 0; break;
          case VS_ABS: o = (uint64_t)(v < 0 ? -v : v); break;
          default: o = (uint64_t)(-v); break;
        }
        vs(r, es, i, o & M);
      }
      break;
    case VS_XTN: case VS_SQXTN: case VS_UQXTN: case VS_SQXTUN: {
      /* 窄化：源元素 es+1 → es；「2」写高 64 位、保留低 64 位 */
      unsigned cnt = 8 >> es;
      r[0] = H2 ? d0[0] : 0;
      for (unsigned i = 0; i < cnt; i++) {
        uint64_t x = vl(A, es + 1, i), o;
        if (sub == VS_XTN) o = x & M;
        else if (sub == VS_SQXTN) o = sat(sx(x, es + 1), es, 0);
        else if (sub == VS_UQXTN) o = x > M ? M : x;
        else o = sat(sx(x, es + 1), es, 1);
        vs(r, es, (H2 ? cnt : 0) + i, o);
      }
      keep = 2;
      break;
    }
    case VS_FABS: case VS_FNEG: case VS_FSQRT: case VS_SCVTF: case VS_UCVTF: case VS_FCVTZS: case VS_FCVTZU:
      for (unsigned i = 0; i < n; i++) {
        uint64_t raw = vl(A, es, i), o;
        double x = vf(A, es, i);
        switch (sub) {
          case VS_FABS: o = raw & (M >> 1); break;
          case VS_FNEG: o = raw ^ (1ull << ((8u << es) - 1)); break;
          case VS_FSQRT: o = es == 3 ? fv(__builtin_sqrt(x), 3) : fv(__builtin_sqrtf((float)x), 2); break;
          case VS_SCVTF: o = es == 3 ? fv((double)(int64_t)raw, 3) : fv((float)(int32_t)raw, 2); break;
          case VS_UCVTF: o = es == 3 ? fv((double)raw, 3) : fv((float)(uint32_t)raw, 2); break;
          case VS_FCVTZS: o = es == 3 ? (uint64_t)(int64_t)x : (uint32_t)(int32_t)(float)x; break;
          default: o = es == 3 ? (uint64_t)x : (uint32_t)(float)x; break;
        }
        vs(r, es, i, o & M);
      }
      break;
    case VS_ADDV: case VS_MAXV: case VS_MINV: case VS_ADDLV: {
      uint64_t acc = vl(A, es, 0);
      int64_t sacc = U ? (int64_t)acc : sx(acc, es);
      for (unsigned i = 1; i < n; i++) {
        uint64_t x = vl(A, es, i);
        int64_t v = U ? (int64_t)x : sx(x, es);
        if (sub == VS_ADDV || sub == VS_ADDLV) sacc += v;
        else if (sub == VS_MAXV) sacc = v > sacc ? v : sacc;
        else sacc = v < sacc ? v : sacc;
      }
      unsigned oes = sub == VS_ADDLV ? es + 1 : es;
      vs(r, oes, 0, (uint64_t)sacc & emask(oes));
      keep = 1;
      break;
    }
    case VS_FMAXV: case VS_FMINV: case VS_FMAXNMV: case VS_FMINNMV: {
      double acc = vf(A, es, 0);
      for (unsigned i = 1; i < n; i++) {
        double x = vf(A, es, i);
        acc = sub == VS_FMAXV ? fmaxv(acc, x, 0) : sub == VS_FMINV ? fminv(acc, x, 0) : sub == VS_FMAXNMV ? fmaxv(acc, x, 1) : fminv(acc, x, 1);
      }
      vs(r, es, 0, fv(acc, es));
      keep = 1;
      break;
    }
    case VS_DUPE: { uint64_t x = vl(A, es, (unsigned)imm); for (unsigned i = 0; i < n; i++) vs(r, es, i, x); break; }
    case VS_DUPG: { uint64_t x = s->x[rn] & M; for (unsigned i = 0; i < n; i++) vs(r, es, i, x); break; }
    case VS_INSG: r[0] = d0[0]; r[1] = d0[1]; vs(r, es, (unsigned)imm, s->x[rn] & M); keep = 1; break;
    case VS_INSE: r[0] = d0[0]; r[1] = d0[1]; vs(r, es, (unsigned)imm, vl(A, es, ra)); keep = 1; break;
    case VS_UMOV: if (rd != 32) s->x[rd] = vl(A, es, (unsigned)imm); return;
    case VS_SMOV: { int64_t v = sx(vl(A, es, (unsigned)imm), es); if (rd != 32) s->x[rd] = Q ? (uint64_t)v : (uint32_t)v; return; }
    case VS_ZIP1: case VS_ZIP2: { unsigned base = sub == VS_ZIP2 ? n / 2 : 0; for (unsigned i = 0; i < n / 2; i++) { vs(r, es, 2 * i, vl(A, es, base + i)); vs(r, es, 2 * i + 1, vl(B, es, base + i)); } break; }
    case VS_UZP1: case VS_UZP2: { unsigned o = sub == VS_UZP2; for (unsigned i = 0; i < n; i++) { unsigned j = 2 * i + o; vs(r, es, i, j < n ? vl(A, es, j) : vl(B, es, j - n)); } break; }
    case VS_TRN1: case VS_TRN2: { unsigned o = sub == VS_TRN2; for (unsigned i = 0; i < n / 2; i++) { vs(r, es, 2 * i, vl(A, es, 2 * i + o)); vs(r, es, 2 * i + 1, vl(B, es, 2 * i + o)); } break; }
    case VS_EXT: { uint8_t t[32]; __builtin_memcpy(t, A, bytes); __builtin_memcpy(t + bytes, B, bytes); __builtin_memcpy(r, t + imm, bytes); break; }
    case VS_TBL: case VS_TBX: {
      unsigned len = (unsigned)imm + 1;
      uint8_t tab[64];
      for (unsigned k = 0; k < len; k++) __builtin_memcpy(tab + 16 * k, V[(rn + k) % 32], 16);
      for (unsigned i = 0; i < bytes; i++) {
        uint8_t ix = ((uint8_t *)B)[i];
        ((uint8_t *)r)[i] = ix < 16 * len ? tab[ix] : sub == VS_TBX ? ((uint8_t *)d0)[i] : 0;
      }
      break;
    }
    case VS_SHL: case VS_SHR: case VS_SRA: case VS_SLI: case VS_SRI:
      for (unsigned i = 0; i < n; i++) {
        uint64_t x = vl(A, es, i), z = vl(d0, es, i), o;
        unsigned bits = 8u << es, sh = (unsigned)imm;
        uint64_t shr = U ? (sh >= bits ? 0 : x >> sh) : (uint64_t)(sh >= bits ? (sx(x, es) < 0 ? -1 : 0) : sx(x, es) >> sh);
        if (sub == VS_SHL) o = sh >= 64 ? 0 : x << sh;
        else if (sub == VS_SHR) o = shr;
        else if (sub == VS_SRA) o = z + shr;
        else if (sub == VS_SLI) { uint64_t mk = sh >= 64 ? 0 : (M << sh) & M; o = (z & ~mk) | ((x << sh) & mk); }
        else { uint64_t mk = sh >= bits ? 0 : M >> sh; o = (z & ~mk) | ((x >> sh) & mk); }
        vs(r, es, i, o & M);
      }
      break;
    case VS_SHLL: { /* 扩宽左移：源 es → es+1，「2」取高半 */
      unsigned cnt = 8 >> es, base = H2 ? cnt : 0;
      for (unsigned i = 0; i < cnt; i++) { uint64_t x = vl(A, es, base + i); uint64_t w = U ? x : (uint64_t)sx(x, es); vs(r, es + 1, i, (w << imm) & emask(es + 1)); }
      keep = 2;
      break;
    }
    case VS_SHRN: { /* 窄化右移：源 es+1 → es */
      unsigned cnt = 8 >> es;
      r[0] = H2 ? d0[0] : 0;
      for (unsigned i = 0; i < cnt; i++) vs(r, es, (H2 ? cnt : 0) + i, (vl(A, es + 1, i) >> imm) & M);
      keep = 2;
      break;
    }
    case VS_MULE: case VS_MLAE: case VS_MLSE:
      for (unsigned i = 0; i < n; i++) {
        uint64_t x = vl(A, es, i), y = vl(B, es, (unsigned)imm), z = vl(d0, es, i);
        vs(r, es, i, (sub == VS_MULE ? x * y : sub == VS_MLAE ? z + x * y : z - x * y) & M);
      }
      break;
    case VS_FMULE: case VS_FMLAE: case VS_FMLSE:
      for (unsigned i = 0; i < n; i++) {
        double x = vf(A, es, i), y = vf(B, es, (unsigned)imm), z = vf(d0, es, i), o;
        if (sub == VS_FMULE) o = es == 3 ? x * y : (double)((float)x * (float)y);
        else if (sub == VS_FMLAE) o = es == 3 ? __builtin_fma(x, y, z) : __builtin_fmaf((float)x, (float)y, (float)z);
        else o = es == 3 ? __builtin_fma(-x, y, z) : __builtin_fmaf(-(float)x, (float)y, (float)z);
        vs(r, es, i, fv(o, es));
      }
      break;
    case VS_ADDPS: r[0] = A[0] + A[1]; keep = 1; break;
    case VS_ORRI: r[0] = d0[0] | (uint64_t)imm; r[1] = d0[1] | (uint64_t)imm; break;
    case VS_BICI: r[0] = d0[0] & ~(uint64_t)imm; r[1] = d0[1] & ~(uint64_t)imm; break;
    case VS_FADDPS: case VS_FMAXPS: case VS_FMINPS: case VS_FMAXNMPS: case VS_FMINNMPS: {
      double x = vf(A, es, 0), y = vf(A, es, 1);
      double o = sub == VS_FADDPS ? (es == 3 ? x + y : (double)((float)x + (float)y)) : sub == VS_FMAXPS ? fmaxv(x, y, 0) : sub == VS_FMINPS ? fminv(x, y, 0) : sub == VS_FMAXNMPS ? fmaxv(x, y, 1) : fminv(x, y, 1);
      vs(r, es, 0, fv(o, es));
      keep = 1;
      break;
    }
    default: __builtin_trap();
  }
  if (!Q && keep != 1 && keep != 2) r[1] = 0;
  if (keep == 1) { V[rd][0] = r[0]; V[rd][1] = r[1]; return; }
  V[rd][0] = r[0];
  V[rd][1] = r[1];
}

/* 向量结构读写：a = 元素宽度 log2，b = 每组元素数（1-4），c 位 0 = Q、位 1 = 读（否则写）、位 2 = 复制到全部元素（LD1R 类）、位 3 = 单元素、
 * ra = 寄存器个数（LD1 多寄存器形式），imm = 单元素序号；rm = 后变址寄存器（32 = 无，33 = 按传输字节数） */
static void vldst_exec(vstate *s, unsigned rt, unsigned rn, unsigned rm, unsigned es, unsigned selem, unsigned c, unsigned nregs, int64_t idx) {
  const int Q = c & 1, L = (c >> 1) & 1, rep = (c >> 2) & 1, single = (c >> 3) & 1;
  uint8_t *addr = (uint8_t *)(uintptr_t)s->x[rn];
  const unsigned esz = 1u << es;
  unsigned total = 0;
  if (single) {
    for (unsigned k = 0; k < selem; k++) {
      uint64_t *v = s->v[(rt + k) % 32];
      if (L) {
        uint64_t x = 0;
        __builtin_memcpy(&x, addr + k * esz, esz);
        if (rep) { v[0] = v[1] = 0; for (unsigned i = 0; i < (Q ? 16u : 8u) / esz; i++) vs(v, es, i, x); }
        else vs(v, es, (unsigned)idx, x);
      } else { uint64_t x = vl(v, es, (unsigned)idx); __builtin_memcpy(addr + k * esz, &x, esz); }
    }
    total = selem * esz;
  } else {
    const unsigned lanes = (Q ? 16u : 8u) / esz;
    const unsigned rpt = selem == 1 ? nregs : 1;
    for (unsigned r = 0; r < rpt; r++)
      for (unsigned e = 0; e < lanes; e++)
        for (unsigned k = 0; k < selem; k++) {
          uint64_t *v = s->v[(rt + r + k) % 32];
          uint8_t *p = addr + total;
          if (L) { uint64_t x = 0; __builtin_memcpy(&x, p, esz); if (e == 0) { if (!Q) v[1] = 0; } vs(v, es, e, x); }
          else { uint64_t x = vl(v, es, e); __builtin_memcpy(p, &x, esz); }
          total += esz;
        }
  }
  if (rm == 33) s->x[rn] += total;
  else if (rm < 32) s->x[rn] += s->x[rm];
}

static void vrun(uint8_t *orig_tf) {
  uint8_t *tf = orig_tf;
  /* 临时帧在调用者栈上、紧贴被虚拟化函数的栈：函数执行时会覆盖它，先整份搬到解释器栈 */
  uint8_t saved[TF_SIZE];
  memcpy(saved, orig_tf, TF_SIZE);
  tf = saved;
  vstate st;
  __builtin_memset(&st, 0, sizeof(st));
  for (int i = 0; i < 9; i++) st.x[i] = ld64(tf + i * 8);
  for (int i = 0; i < 10; i++) st.x[19 + i] = ld64(tf + TF_X19 + i * 8);
  st.x[29] = ld64(tf + TF_X29);
  st.x[30] = RET_SENTINEL;
  st.x[31] = (uint64_t)(orig_tf + TF_SIZE); /* 调用者 sp：栈参数偏移与原函数一致 */
  for (int i = 0; i < 8; i++) { st.v[i][0] = ld64(tf + TF_Q0 + i * 16); st.v[i][1] = ld64(tf + TF_Q0 + i * 16 + 8); }
  uint32_t id = (uint32_t)ld64(tf + TF_ID);
#ifdef __APPLE__
  uintptr_t base = (uintptr_t)_NSGetMachExecuteHeader() - (uintptr_t)SLB_TEXT_VMADDR;
  const vfunc_t *fn = SLB_TAB + id;
  const uint8_t *src = (const uint8_t *)(uintptr_t)fn->code_vaddr;
#else
  uintptr_t base = (uintptr_t)&slb_vmp - (uintptr_t)slb_vmp.self_vaddr;
  const vfunc_t *fn = (const vfunc_t *)(base + slb_vmp.tab_vaddr) + id;
  const uint8_t *src = (const uint8_t *)(base + fn->code_vaddr);
#endif
  st.x[XBASE] = base;
  uint32_t n = fn->n;
  uint64_t fstart = base + fn->fvaddr, fend = fstart + fn->fsize;
  /* 解密到解释器栈 */
  vins_t *code = (vins_t *)__builtin_alloca((size_t)n * 16);
  uint8_t ks[64];
  for (uint32_t off = 0; off < n * 16; off++) {
    if ((off & 63) == 0) vchacha(slb_vmp.key, (off >> 6) + id * 0x01000000u, ks);
    ((uint8_t *)code)[off] = src[off] ^ ks[off & 63];
  }
  uint32_t pc = 0;
  for (;;) {
    if (pc >= n) __builtin_trap();
    const vins_t in = code[pc];
    unsigned op = slb_vmp.dec[in.op];
    unsigned rd = in.rd, rn = in.rn, rm = in.rm, ra = in.ra, a = in.a, b = in.b, c = in.c;
    int64_t imm = in.imm;
    pc++;
    switch (op) {
      case V_NOP: break;
      case V_ADDI: case V_ADDSR: case V_ADDER: case V_ADC: {
        int sf = a & 1, S = (a >> 1) & 1, sub = (a >> 2) & 1;
        uint64_t x = R(rn), y, carry = 0;
        if (op == V_ADDI) y = (uint64_t)imm;
        else if (op == V_ADDSR) y = shiftv(R(rm), b, c, sf);
        else if (op == V_ADDER) y = extendv(R(rm), b, c);
        else { y = R(rm); carry = (st.nzcv >> 29) & 1; }
        if (sub) { y = ~y; if (op != V_ADC) carry = 1; }
        if (!sf) y = (uint32_t)y;
        uint64_t r;
        uint64_t fl = addflags(sf ? x : (uint32_t)x, y, carry, sf, &r);
        if (S) st.nzcv = fl;
        WR(rd, r, sf);
        break;
      }
      case V_LOGI: case V_LOGSR: {
        int sf = a & 1;
        unsigned opc = b & 3;
        uint64_t x = R(rn), y = op == V_LOGI ? (uint64_t)imm : shiftv(R(rm), c, (unsigned)imm, sf), r;
        if (op == V_LOGSR && (b & 4)) y = ~y;
        if (!sf) { x = (uint32_t)x; y = (uint32_t)y; }
        r = opc == 0 || opc == 3 ? x & y : opc == 1 ? x | y : x ^ y;
        if (!sf) r = (uint32_t)r;
        if (opc == 3) st.nzcv = (sf ? (r >> 63) : (r >> 31)) << 31 | (uint64_t)(r == 0) << 30;
        WR(rd, r, sf);
        break;
      }
      case V_MOVW: {
        int sf = a & 1;
        uint64_t v = (uint64_t)imm << (c * 16);
        if (b == 0) v = ~v;
        else if (b == 3) v = (R(rd) & ~(0xffffull << (c * 16))) | v;
        WR(rd, v, sf);
        break;
      }
      case V_BFM: {
        int sf = a & 1;
        unsigned w = sf ? 64 : 32, immr = c, imms = ra, opc = b;
        uint64_t src = sf ? R(rn) : (uint32_t)R(rn), dst = sf ? R(rd) : (uint32_t)R(rd), res;
        uint64_t wmask = imms + 1 >= 64 ? ~0ull : ((1ull << (imms + 1)) - 1);
        if (imms >= immr) {
          /* 取 [imms:immr] 位放到低位 */
          unsigned len = imms - immr + 1;
          uint64_t field = (src >> immr) & (len >= 64 ? ~0ull : ((1ull << len) - 1));
          if (opc == 1) { uint64_t m = len >= 64 ? ~0ull : ((1ull << len) - 1); res = (dst & ~m) | field; }
          else if (opc == 0) { res = len >= 64 ? field : (uint64_t)(((int64_t)(field << (64 - len))) >> (64 - len)); }
          else res = field;
        } else {
          /* 取低 imms+1 位放到 w-immr 处 */
          unsigned len = imms + 1, pos = w - immr;
          uint64_t field = src & wmask;
          uint64_t m = (len >= 64 ? ~0ull : ((1ull << len) - 1)) << pos;
          if (opc == 1) res = (dst & ~m) | (field << pos);
          else if (opc == 0) { int64_t sv = (int64_t)(field << (64 - len)) >> (64 - len); res = (uint64_t)sv << pos; }
          else res = field << pos;
        }
        if (!sf) res = (uint32_t)res;
        WR(rd, res, sf);
        break;
      }
      case V_EXTR: {
        int sf = a & 1;
        uint64_t r;
        if (sf) r = c ? (R(rm) >> c) | (R(rn) << (64 - c)) : R(rm);
        else { uint32_t lo = (uint32_t)R(rm), hi = (uint32_t)R(rn); r = c ? (uint32_t)((lo >> c) | (hi << (32 - c))) : lo; }
        WR(rd, r, sf);
        break;
      }
      case V_CCMP: {
        int sf = a & 1, isimm = (a >> 1) & 1, sub = (a >> 2) & 1;
        if (cond(st.nzcv, b)) {
          uint64_t x = sf ? R(rn) : (uint32_t)R(rn), y = isimm ? (uint64_t)imm : (sf ? R(rm) : (uint32_t)R(rm)), r;
          if (sub) { y = sf ? ~y : (uint32_t)~y; st.nzcv = addflags(x, y, 1, sf, &r); }
          else st.nzcv = addflags(x, y, 0, sf, &r);
        } else st.nzcv = (uint64_t)c << 28;
        break;
      }
      case V_CSEL: {
        int sf = a & 1;
        uint64_t r;
        if (cond(st.nzcv, b)) r = R(rn);
        else {
          r = R(rm);
          if (c == 1) r = r + 1;
          else if (c == 2) r = ~r;
          else if (c == 3) r = -r;
        }
        WR(rd, r, sf);
        break;
      }
      case V_DP1: {
        int sf = a & 1;
        uint64_t x = sf ? R(rn) : (uint32_t)R(rn), r = 0;
        switch (b) {
          case 0: { unsigned w = sf ? 64 : 32; for (unsigned i = 0; i < w; i++) if (x >> i & 1) r |= 1ull << (w - 1 - i); break; }
          case 1: r = ((x & 0x00ff00ff00ff00ffull) << 8) | ((x >> 8) & 0x00ff00ff00ff00ffull); break;
          case 2: r = sf ? (((uint64_t)__builtin_bswap32((uint32_t)(x >> 32))) << 32) | __builtin_bswap32((uint32_t)x) : __builtin_bswap32((uint32_t)x); break;
          case 3: r = __builtin_bswap64(x); break;
          case 4: r = sf ? (x ? (uint64_t)__builtin_clzll(x) : 64) : (x ? (uint64_t)__builtin_clz((uint32_t)x) : 32); break;
          default: {
            unsigned w = sf ? 64 : 32, k = 0;
            uint64_t s = (x >> (w - 1)) & 1;
            for (int i = (int)w - 2; i >= 0 && ((x >> i) & 1) == s; i--) k++;
            r = k;
            break;
          }
        }
        WR(rd, r, sf);
        break;
      }
      case V_DP2: {
        int sf = a & 1;
        uint64_t x = R(rn), y = R(rm), r = 0;
        switch (b) {
          case 0: r = sf ? (y ? x / y : 0) : ((uint32_t)y ? (uint32_t)x / (uint32_t)y : 0); break;
          case 1:
            if (sf) r = !y ? 0 : ((int64_t)x == INT64_MIN && (int64_t)y == -1) ? x : (uint64_t)((int64_t)x / (int64_t)y);
            else r = !(uint32_t)y ? 0 : ((int32_t)x == INT32_MIN && (int32_t)y == -1) ? (uint32_t)x : (uint32_t)((int32_t)x / (int32_t)y);
            break;
          default: r = shiftv(x, b - 2, (unsigned)y, sf); break;
        }
        WR(rd, r, sf);
        break;
      }
      case V_DP3: {
        int sf = b & 1;
        uint64_t x = R(rn), y = R(rm), z = R(ra), r;
        switch (a) {
          case 0: r = z + x * y; break;
          case 1: r = z - x * y; break;
          case 2: r = z + (uint64_t)((int64_t)(int32_t)x * (int64_t)(int32_t)y); break;
          case 3: r = z - (uint64_t)((int64_t)(int32_t)x * (int64_t)(int32_t)y); break;
          case 4: r = (uint64_t)(((__int128)(int64_t)x * (int64_t)y) >> 64); break;
          case 5: r = z + (uint64_t)(uint32_t)x * (uint32_t)y; break;
          case 6: r = z - (uint64_t)(uint32_t)x * (uint32_t)y; break;
          default: r = (uint64_t)(((unsigned __int128)x * y) >> 64); break;
        }
        WR(rd, r, sf);
        break;
      }
      case V_LDST: {
        /* a = 字节数的 log2（4 = 16 字节），b = 0 存 1 读 2 读有符号到 64 3 读有符号到 32，c: 1 浮点 2 前变址 4 后变址 8 寄存器偏移 */
        uint64_t addr = R(rn);
        if (c & 8) addr += extendv(R(rm), ra & 7, ra >> 4);
        else if (!(c & 4)) addr += (uint64_t)imm;
        unsigned sz = 1u << a;
        if (c & 1) {
          if (b == 0) __builtin_memcpy((void *)addr, &st.v[rd][0], sz);
          else { st.v[rd][0] = st.v[rd][1] = 0; __builtin_memcpy(&st.v[rd][0], (const void *)addr, sz); }
        } else if (b == 0) {
          uint64_t v = R(rd);
          __builtin_memcpy((void *)addr, &v, sz);
        } else {
          uint64_t v = 0;
          __builtin_memcpy(&v, (const void *)addr, sz);
          if (b >= 2) {
            int sh = 64 - 8 * (int)sz;
            v = (uint64_t)((int64_t)(v << sh) >> sh);
            if (b == 3) v = (uint32_t)v;
          }
          if (rd != XZR) st.x[rd] = v;
        }
        if (c & 2) st.x[rn] = R(rn) + (uint64_t)imm;
        else if (c & 4) st.x[rn] = R(rn) + (uint64_t)imm;
        break;
      }
      case V_LDP: {
        /* a = 单个元素字节数 log2，b: 1 读 2 有符号（ldpsw），c: 1 浮点 2 前变址 4 后变址；rm = 第二个寄存器 */
        uint64_t addr = R(rn) + ((c & 4) ? 0 : (uint64_t)imm);
        unsigned sz = 1u << a;
        if (c & 1) {
          if (b & 1) {
            st.v[rd][0] = st.v[rd][1] = 0;
            __builtin_memcpy(&st.v[rd][0], (const void *)addr, sz);
            st.v[rm][0] = st.v[rm][1] = 0;
            __builtin_memcpy(&st.v[rm][0], (const void *)(addr + sz), sz);
          } else {
            __builtin_memcpy((void *)addr, &st.v[rd][0], sz);
            __builtin_memcpy((void *)(addr + sz), &st.v[rm][0], sz);
          }
        } else if (b & 1) {
          uint64_t v1 = 0, v2 = 0;
          __builtin_memcpy(&v1, (const void *)addr, sz);
          __builtin_memcpy(&v2, (const void *)(addr + sz), sz);
          if (b & 2) { v1 = (uint64_t)(int64_t)(int32_t)v1; v2 = (uint64_t)(int64_t)(int32_t)v2; }
          if (rd != XZR) st.x[rd] = v1;
          if (rm != XZR) st.x[rm] = v2;
        } else {
          uint64_t v1 = R(rd), v2 = R(rm);
          __builtin_memcpy((void *)addr, &v1, sz);
          __builtin_memcpy((void *)(addr + sz), &v2, sz);
        }
        if (c & 6) st.x[rn] = R(rn) + (uint64_t)imm;
        break;
      }
      case V_LDX: {
        /* b: 0 ldxr/ldaxr 1 stxr/stlxr（rm = 状态寄存器）2 ldar 3 stlr */
        uint64_t addr = R(rn);
        unsigned sz = 1u << a;
        if (b == 0 || b == 2) {
          uint64_t v = 0;
          switch (sz) {
            case 1: v = __atomic_load_n((uint8_t *)addr, __ATOMIC_SEQ_CST); break;
            case 2: v = __atomic_load_n((uint16_t *)addr, __ATOMIC_SEQ_CST); break;
            case 4: v = __atomic_load_n((uint32_t *)addr, __ATOMIC_SEQ_CST); break;
            default: v = __atomic_load_n((uint64_t *)addr, __ATOMIC_SEQ_CST); break;
          }
          if (b == 0) { st.xmon = addr; st.xval = v; }
          if (rd != XZR) st.x[rd] = v;
        } else if (b == 3) {
          uint64_t v = R(rd);
          switch (sz) {
            case 1: __atomic_store_n((uint8_t *)addr, (uint8_t)v, __ATOMIC_SEQ_CST); break;
            case 2: __atomic_store_n((uint16_t *)addr, (uint16_t)v, __ATOMIC_SEQ_CST); break;
            case 4: __atomic_store_n((uint32_t *)addr, (uint32_t)v, __ATOMIC_SEQ_CST); break;
            default: __atomic_store_n((uint64_t *)addr, v, __ATOMIC_SEQ_CST); break;
          }
        } else {
          /* 独占存：地址与独占读一致时用 CAS（期望值 = 独占读到的值）模拟 */
          int ok = 0;
          uint64_t v = R(rd);
          if (st.xmon == addr) {
            switch (sz) {
              case 1: { uint8_t e = (uint8_t)st.xval; ok = __atomic_compare_exchange_n((uint8_t *)addr, &e, (uint8_t)v, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); break; }
              case 2: { uint16_t e = (uint16_t)st.xval; ok = __atomic_compare_exchange_n((uint16_t *)addr, &e, (uint16_t)v, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); break; }
              case 4: { uint32_t e = (uint32_t)st.xval; ok = __atomic_compare_exchange_n((uint32_t *)addr, &e, (uint32_t)v, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); break; }
              default: { uint64_t e = st.xval; ok = __atomic_compare_exchange_n((uint64_t *)addr, &e, v, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); break; }
            }
          }
          st.xmon = 0;
          if (rm != XZR) st.x[rm] = ok ? 0 : 1;
        }
        break;
      }
      case V_B: pc = (uint32_t)imm; break;
      case V_BL: st.x[30] = LR_TAG | pc; pc = (uint32_t)imm; break;
      case V_BLEXT: slb_vcall(&st, base + (uint64_t)imm); st.x[30] = LR_TAG | pc; break;
      case V_BEXT: slb_vcall(&st, base + (uint64_t)imm); goto ret;
      case V_BCOND: case V_CBZ: case V_TBZ: {
        int t;
        if (op == V_BCOND) t = cond(st.nzcv, b);
        else if (op == V_CBZ) { uint64_t v = (a & 1) ? R(rd) : (uint32_t)R(rd); t = b ? v != 0 : v == 0; }
        else { int bit = (R(rd) >> a) & 1; t = b ? bit : !bit; }
        if (!t) break;
        if (c) { slb_vcall(&st, base + (uint64_t)imm); goto ret; }
        pc = (uint32_t)imm;
        break;
      }
      case V_BR: case V_BLR: case V_RET: {
        uint64_t t = R(rn);
        if (op == V_RET && t == RET_SENTINEL) goto ret;
        if (op == V_BLR) {
          if ((t & LR_MASK) != LR_TAG && t >= fstart && t < fend) { st.x[30] = LR_TAG | pc; pc = (uint32_t)((t - fstart) >> 2); break; }
          slb_vcall(&st, t);
          st.x[30] = LR_TAG | pc;
          break;
        }
        if ((t & LR_MASK) == LR_TAG) { pc = (uint32_t)(t & 0xffffffffu); break; }
        if (t >= fstart && t < fend) { pc = (uint32_t)((t - fstart) >> 2); break; }
        /* 跳到函数外：按尾调用处理 */
        slb_vcall(&st, t);
        goto ret;
      }
      case V_BAR: __atomic_thread_fence(__ATOMIC_SEQ_CST); if (a == 1) st.xmon = 0; break;
      case V_MRS: {
        uint64_t v = 0;
        if (a == 0) __asm__ volatile("mrs %0, tpidr_el0" : "=r"(v));
        else if (a == 1) v = st.nzcv;
        else if (a == 2) __asm__ volatile("mrs %0, fpcr" : "=r"(v));
        else if (a == 4) __asm__ volatile("mrs %0, tpidrro_el0" : "=r"(v));
        else __asm__ volatile("mrs %0, fpsr" : "=r"(v));
        if (rd != XZR) st.x[rd] = v;
        break;
      }
      case V_MSR: if (a == 1) st.nzcv = R(rd) & 0xf0000000ull; break;
#ifndef __APPLE__
      case V_SVC: st.x[0] = (uint64_t)vsc((long)st.x[8], (long)st.x[0], (long)st.x[1], (long)st.x[2], (long)st.x[3], (long)st.x[4], (long)st.x[5]); break;
#endif
      case V_TRAP: __builtin_trap();
      case V_FMOVG: {
        /* a: 0 浮点→通用 1 通用→浮点；b: 0 32 位 1 64 位 2 高 64 位（v.d[1]） */
        if (a == 0) {
          uint64_t v = b == 0 ? (uint32_t)st.v[rn][0] : b == 1 ? st.v[rn][0] : st.v[rn][1];
          if (rd != XZR) st.x[rd] = v;
        } else if (b == 2) st.v[rd][1] = R(rn);
        else { st.v[rd][0] = b == 0 ? (uint32_t)R(rn) : R(rn); st.v[rd][1] = 0; }
        break;
      }
      case V_FCVTI: {
        int sf = a & 1, dbl = b & 1;
        if (c < 2) {
          uint64_t x = R(rn);
          if (!sf) x = c == 0 ? (uint64_t)(int64_t)(int32_t)x : (uint32_t)x;
          st.v[rd][0] = st.v[rd][1] = 0;
          if (dbl) FD(rd) = c == 0 ? (double)(int64_t)x : (double)x;
          else FS(rd) = c == 0 ? (float)(int64_t)x : (float)x;
        } else {
          uint64_t r;
          if (dbl) { double d = FD(rn); if (c == 2) r = sf ? (uint64_t)(int64_t)d : (uint32_t)(int32_t)d; else r = sf ? (uint64_t)d : (uint32_t)d; }
          else { float f = FS(rn); if (c == 2) r = sf ? (uint64_t)(int64_t)f : (uint32_t)(int32_t)f; else r = sf ? (uint64_t)f : (uint32_t)f; }
          WR(rd, r, sf);
        }
        break;
      }
      case V_FP1: {
        uint64_t lo;
        if (a & 1) {
          double d = FD(rn), r = d;
          if (b == 1) r = __builtin_fabs(d); else if (b == 2) r = -d; else if (b == 3) r = __builtin_sqrt(d);
          if (b == 4) { float f = (float)d; uint32_t u; __builtin_memcpy(&u, &f, 4); lo = u; }
          else __builtin_memcpy(&lo, &r, 8);
        } else {
          float f = FS(rn), r = f;
          if (b == 1) r = __builtin_fabsf(f); else if (b == 2) r = -f; else if (b == 3) r = __builtin_sqrtf(f);
          if (b == 5) { double d = (double)f; __builtin_memcpy(&lo, &d, 8); }
          else { uint32_t u; __builtin_memcpy(&u, &r, 4); lo = u; }
        }
        st.v[rd][0] = lo;
        st.v[rd][1] = 0;
        break;
      }
      case V_FP2: case V_FP3: {
        uint64_t lo;
        if (a & 1) {
          double x = FD(rn), y = FD(rm), r;
          if (op == V_FP3) {
            double z = FD(ra);
            r = b == 0 ? __builtin_fma(x, y, z) : b == 1 ? __builtin_fma(-x, y, z) : b == 2 ? -__builtin_fma(x, y, z) : __builtin_fma(x, y, -z);
          } else switch (b) {
            case 0: r = x * y; break;
            case 1: r = x / y; break;
            case 2: r = x + y; break;
            case 3: r = x - y; break;
            case 4: r = (x != x || y != y) ? x + y : (x > y ? x : (x < y ? y : (__builtin_signbit(x) ? y : x))); break;
            case 5: r = (x != x || y != y) ? x + y : (x < y ? x : (x > y ? y : (__builtin_signbit(x) ? x : y))); break;
            case 6: r = __builtin_fmax(x, y); break;
            case 7: r = __builtin_fmin(x, y); break;
            default: r = -(x * y); break;
          }
          __builtin_memcpy(&lo, &r, 8);
        } else {
          float x = FS(rn), y = FS(rm), r;
          if (op == V_FP3) {
            float z = FS(ra);
            r = b == 0 ? __builtin_fmaf(x, y, z) : b == 1 ? __builtin_fmaf(-x, y, z) : b == 2 ? -__builtin_fmaf(x, y, z) : __builtin_fmaf(x, y, -z);
          } else switch (b) {
            case 0: r = x * y; break;
            case 1: r = x / y; break;
            case 2: r = x + y; break;
            case 3: r = x - y; break;
            case 4: r = (x != x || y != y) ? x + y : (x > y ? x : (x < y ? y : (__builtin_signbit(x) ? y : x))); break;
            case 5: r = (x != x || y != y) ? x + y : (x < y ? x : (x > y ? y : (__builtin_signbit(x) ? x : y))); break;
            case 6: r = __builtin_fmaxf(x, y); break;
            case 7: r = __builtin_fminf(x, y); break;
            default: r = -(x * y); break;
          }
          uint32_t u;
          __builtin_memcpy(&u, &r, 4);
          lo = u;
        }
        st.v[rd][0] = lo;
        st.v[rd][1] = 0;
        break;
      }
      case V_FCMP: {
        double x, y;
        if (a & 1) { x = FD(rn); y = (b & 1) ? 0.0 : FD(rm); }
        else { x = FS(rn); y = (b & 1) ? 0.0f : FS(rm); }
        if (x != x || y != y) st.nzcv = 0x30000000ull;
        else if (x == y) st.nzcv = 0x60000000ull;
        else if (x < y) st.nzcv = 0x80000000ull;
        else st.nzcv = 0x20000000ull;
        break;
      }
      case V_FCSEL: {
        unsigned s = cond(st.nzcv, b) ? rn : rm;
        st.v[rd][0] = (a & 1) ? st.v[s][0] : (uint32_t)st.v[s][0];
        st.v[rd][1] = 0;
        break;
      }
      case V_FMOVI: st.v[rd][0] = (uint64_t)imm; st.v[rd][1] = 0; break;
      case V_VMOVI: st.v[rd][0] = (uint64_t)imm; st.v[rd][1] = a ? (uint64_t)imm : 0; break;
      case V_VMOV: st.v[rd][0] = st.v[rn][0]; st.v[rd][1] = a ? st.v[rn][1] : 0; break;
      case V_VCNT: { /* 每字节的置位数 */
        uint64_t r0 = 0, r1 = 0;
        for (int k = 0; k < 8; k++) { r0 |= (uint64_t)__builtin_popcountll((st.v[rn][0] >> (k * 8)) & 0xff) << (k * 8); if (a) r1 |= (uint64_t)__builtin_popcountll((st.v[rn][1] >> (k * 8)) & 0xff) << (k * 8); }
        st.v[rd][0] = r0; st.v[rd][1] = r1;
        break;
      }
      case V_VEC: vec_exec(&st, b, rd, rn, rm, ra, a, c, imm); break;
      case V_VLDST: vldst_exec(&st, rd, rn, rm, a, b, c, ra, imm); break;
      case V_VADDLV: { /* 各字节无符号相加，结果放 16 位 */
        uint64_t sum = 0;
        for (int k = 0; k < 8; k++) { sum += (st.v[rn][0] >> (k * 8)) & 0xff; if (a) sum += (st.v[rn][1] >> (k * 8)) & 0xff; }
        st.v[rd][0] = sum & 0xffff; st.v[rd][1] = 0;
        break;
      }
      default: __builtin_trap();
    }
    st.x[XZR] = 0;
  }
ret:
  /* 整份临时帧写回调用者栈（此时被虚拟化函数的栈帧已退出）：返回地址、x29、x19-x28 用进入时的原值，再填返回值 */
  __builtin_memcpy(saved + TF_X0, &st.x[0], 16);
  __builtin_memcpy(saved + TF_Q0, &st.v[0][0], 64);
  memcpy(orig_tf, saved, TF_SIZE);
}
