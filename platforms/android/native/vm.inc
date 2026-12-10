/* ── DEX 代码虚拟化解释器（由 core.c 包含）：执行加固时生成的自定义字节码，字段 / 方法 / 对象经 JNI ── */
typedef union { jint i; jlong j; jfloat f; jdouble d; jobject l; } vreg;
typedef struct { const jchar *s; jsize len; } vstr_t;
typedef struct { const char *name; jclass jc; } vcls_t;
typedef struct { const char *cls, *name, *sig; int st; jclass jc; jfieldID id; } vfld_t;
typedef struct { const char *cls, *name, *sig; int kind; jclass jc; jmethodID id; char ret; char pt[48]; int np; } vmth_t;
typedef struct { uint32_t n; const uint32_t *r; } varg_t;
typedef struct { uint32_t n; const uint32_t *kt; } vtab_t;
typedef struct { uint32_t w, n; const uint8_t *b; } varr_t;
static varr_t *g_varr;
typedef struct { uint32_t regs, ins, st, n, off; int np; char ret; char pt[48]; uint32_t nh; const uint32_t *h; } vrec_t; /* h：异常表 nh 项 ×（起, 止, 处理入口, 类号+1；0 = 捕获全部） */
static vstr_t *g_vs; static vcls_t *g_vc; static vfld_t *g_vf; static vmth_t *g_vmt; static varg_t *g_va; static vtab_t *g_vt; static vrec_t *g_vr;
static uint32_t g_nvr;
static uint8_t *g_vcode;
static uint8_t g_vkey[32];
static jclass g_box[8], g_farr, g_darr, g_zarr, g_carr;
static jmethodID g_unbox[8], g_valueof[8];

static uint8_t *bump_p, *bump_e;
static void *bump(size_t n) {
  n = (n + 7) & ~(size_t)7;
  if (bump_p + n > bump_e) return 0;
  void *r = bump_p;
  bump_p += n;
  return r;
}
static uint32_t rdu(const uint8_t **p) { uint32_t v = rd32(*p); *p += 4; return v; }
static void rdskip(const uint8_t **p) { uint32_t n = rdu(p); *p += n; }
static const char *rdutf(const uint8_t **p) {
  uint32_t n = rdu(p);
  char *s = (char *)bump(n + 1);
  memcpy(s, *p, n);
  s[n] = 0;
  *p += n;
  return s;
}

/* ── 不依赖编译器运行库的 64 位运算（32 位 ABI 上编译器会调用 __aeabi_ldivmod / __divdi3 / __aeabi_l2d 等） ── */
static uint64_t udiv64(uint64_t n, uint64_t d, uint64_t *rem) {
#if defined(__LP64__)
  if (rem) *rem = n % d;
  return n / d;
#else
  uint64_t q = 0, r = 0;
  for (int i = 63; i >= 0; i--) {
    r = (r << 1) | ((n >> i) & 1);
    if (r >= d) { r -= d; q |= (uint64_t)1 << i; }
  }
  if (rem) *rem = r;
  return q;
#endif
}
static int64_t sdiv64(int64_t a, int64_t b, int64_t *rem) {
  if (b == -1) { if (rem) *rem = 0; return (int64_t)(0 - (uint64_t)a); }
  uint64_t ua = a < 0 ? 0 - (uint64_t)a : (uint64_t)a, ub = b < 0 ? 0 - (uint64_t)b : (uint64_t)b, ur;
  uint64_t q = udiv64(ua, ub, &ur);
  if (rem) *rem = a < 0 ? (int64_t)(0 - ur) : (int64_t)ur;
  return (a < 0) != (b < 0) ? (int64_t)(0 - q) : (int64_t)q;
}
typedef union { double d; uint64_t u; } du_t;
typedef union { float f; uint32_t u; } fu_t;
/* long → double（就近舍入，与 Java 一致） */
static double l2d(int64_t v) {
#if defined(__LP64__)
  return (double)v;
#else
  if (v == 0) return 0.0;
  int neg = v < 0;
  uint64_t m = neg ? 0 - (uint64_t)v : (uint64_t)v;
  int e = 63;
  while (!((m >> e) & 1)) e--;
  uint64_t frac;
  if (e <= 52) frac = m << (52 - e);
  else {
    int sh = e - 52;
    uint64_t rb = (m >> (sh - 1)) & 1, sticky = (m & (((uint64_t)1 << (sh - 1)) - 1)) != 0;
    frac = m >> sh;
    if (rb && (sticky || (frac & 1))) { frac++; if (frac >> 53) { frac >>= 1; e++; } }
  }
  du_t u;
  u.u = ((uint64_t)neg << 63) | ((uint64_t)(e + 1023) << 52) | (frac & 0xfffffffffffffULL);
  return u.d;
#endif
}
/* double → long（Java 语义：NaN→0，超范围饱和） */
static int64_t d2l(double d) {
  if (d != d) return 0;
  if (d >= 9223372036854775807.0) return (int64_t)0x7fffffffffffffffLL;
  if (d <= -9223372036854775808.0) return (int64_t)0x8000000000000000ULL;
#if defined(__LP64__)
  return (int64_t)d;
#else
  du_t u;
  u.d = d;
  int neg = (int)(u.u >> 63), e = (int)((u.u >> 52) & 0x7ff) - 1023;
  if (e < 0) return 0;
  uint64_t m = (u.u & 0xfffffffffffffULL) | ((uint64_t)1 << 52);
  uint64_t r = e >= 52 ? m << (e - 52) : m >> (52 - e);
  return neg ? (int64_t)(0 - r) : (int64_t)r;
#endif
}
static jint sdiv32(jint a, jint b, jint *rem) {
  uint32_t ua = a < 0 ? 0u - (uint32_t)a : (uint32_t)a, ub = b < 0 ? 0u - (uint32_t)b : (uint32_t)b, q = 0, r = 0;
  for (int i = 31; i >= 0; i--) { r = (r << 1) | ((ua >> i) & 1); if (r >= ub) { r -= ub; q |= 1u << i; } }
  *rem = a < 0 ? (jint)(0u - r) : (jint)r;
  return (a < 0) != (b < 0) ? (jint)(0u - q) : (jint)q;
}
static jint d2i(double d) {
  if (d != d) return 0;
  if (d >= 2147483647.0) return 0x7fffffff;
  if (d <= -2147483648.0) return (jint)0x80000000u;
  return (jint)d;
}

static jclass vfind(JNIEnv *env, const char *desc) {
  char buf[256];
  size_t n = slen(desc);
  if (desc[0] == 'L' && n > 2 && n < sizeof(buf)) { memcpy(buf, desc + 1, n - 2); buf[n - 2] = 0; }
  else if (n < sizeof(buf)) memcpy(buf, desc, n + 1);
  else return 0;
  jclass c = (*env)->FindClass(env, buf);
  if (!c) return 0;
  jclass g = (jclass)(*env)->NewGlobalRef(env, c);
  (*env)->DeleteLocalRef(env, c);
  return g;
}
static jclass vcls(JNIEnv *env, uint32_t i) {
  if (!g_vc[i].jc) g_vc[i].jc = vfind(env, g_vc[i].name);
  return g_vc[i].jc;
}
static void vthrow(JNIEnv *env, const char *cls, const char *msg) {
  jclass c = (*env)->FindClass(env, cls);
  if (c) (*env)->ThrowNew(env, c, msg);
}
static int vfield(JNIEnv *env, vfld_t *f) {
  if (f->id) return 1;
  if (!f->jc) f->jc = vfind(env, f->cls);
  if (!f->jc) return 0;
  f->id = f->st ? (*env)->GetStaticFieldID(env, f->jc, f->name, f->sig) : (*env)->GetFieldID(env, f->jc, f->name, f->sig);
  return f->id != 0;
}
static int vmethod(JNIEnv *env, vmth_t *m) {
  if (m->id) return 1;
  if (!m->jc) m->jc = vfind(env, m->cls);
  if (!m->jc) return 0;
  m->id = m->kind == 3 ? (*env)->GetStaticMethodID(env, m->jc, m->name, m->sig) : (*env)->GetMethodID(env, m->jc, m->name, m->sig);
  return m->id != 0;
}
/* 参数类型串（每个参数一个字符：I J F D Z B C S L） */
static void sigtypes(const char *sig, char *pt, int *np, char *ret) {
  const char *s = sig + 1;
  int n = 0;
  while (*s && *s != ')' && n < 47) {
    char c = *s;
    if (c == '[') { while (*s == '[') s++; if (*s == 'L') while (*s != ';') s++; s++; pt[n++] = 'L'; continue; }
    if (c == 'L') { while (*s != ';') s++; s++; pt[n++] = 'L'; continue; }
    pt[n++] = c;
    s++;
  }
  *np = n;
  *ret = s[1] == '[' ? 'L' : s[1];
}
static void sigparse(vmth_t *m) { sigtypes(m->sig, m->pt, &m->np, &m->ret); }

/* 解析 VMP 数据（明文），代码段就地用随机密钥加密，执行时才解密 */
static int vm_load(const uint8_t *t, uint32_t n) {
  bump_p = (uint8_t *)anon_map((size_t)n * 3 + 65536);
  if (!bump_p) return -1;
  bump_e = bump_p + (size_t)n * 3 + 65536;
  const uint8_t *p = t;
  if (rdu(&p) != 0x564d5031u) return -2;
  uint32_t k = rdu(&p);
  g_vs = (vstr_t *)bump(sizeof(vstr_t) * (k + 1));
  for (uint32_t i = 0; i < k; i++) {
    uint32_t len = rdu(&p);
    jchar *c = (jchar *)bump((size_t)len * 2 + 2);
    memcpy(c, p, (size_t)len * 2);
    p += (size_t)len * 2;
    g_vs[i].s = c;
    g_vs[i].len = (jsize)len;
  }
  k = rdu(&p);
  g_vc = (vcls_t *)bump(sizeof(vcls_t) * (k + 1));
  for (uint32_t i = 0; i < k; i++) g_vc[i].name = rdutf(&p);
  k = rdu(&p);
  g_vf = (vfld_t *)bump(sizeof(vfld_t) * (k + 1));
  for (uint32_t i = 0; i < k; i++) { g_vf[i].cls = rdutf(&p); g_vf[i].name = rdutf(&p); g_vf[i].sig = rdutf(&p); g_vf[i].st = (int)rdu(&p); }
  k = rdu(&p);
  g_vmt = (vmth_t *)bump(sizeof(vmth_t) * (k + 1));
  for (uint32_t i = 0; i < k; i++) { g_vmt[i].cls = rdutf(&p); g_vmt[i].name = rdutf(&p); g_vmt[i].sig = rdutf(&p); g_vmt[i].kind = (int)rdu(&p); sigparse(&g_vmt[i]); }
  k = rdu(&p);
  g_va = (varg_t *)bump(sizeof(varg_t) * (k + 1));
  for (uint32_t i = 0; i < k; i++) {
    g_va[i].n = rdu(&p);
    uint32_t *r = (uint32_t *)bump(4 * (g_va[i].n + 1));
    for (uint32_t j = 0; j < g_va[i].n; j++) r[j] = rdu(&p);
    g_va[i].r = r;
  }
  k = rdu(&p);
  g_vt = (vtab_t *)bump(sizeof(vtab_t) * (k + 1));
  for (uint32_t i = 0; i < k; i++) {
    g_vt[i].n = rdu(&p);
    uint32_t *kt = (uint32_t *)bump(8 * (g_vt[i].n + 1));
    for (uint32_t j = 0; j < g_vt[i].n * 2; j++) kt[j] = rdu(&p);
    g_vt[i].kt = kt;
  }
  k = rdu(&p);
  g_varr = (varr_t *)bump(sizeof(varr_t) * (k + 1));
  for (uint32_t i = 0; i < k; i++) {
    g_varr[i].w = rdu(&p);
    g_varr[i].n = rdu(&p);
    size_t bl = (size_t)g_varr[i].w * g_varr[i].n;
    uint8_t *b = (uint8_t *)bump(bl + 8);
    memcpy(b, p, bl);
    g_varr[i].b = b;
    p += (bl + 3) & ~(size_t)3;
  }
  g_nvr = rdu(&p);
  g_vr = (vrec_t *)bump(sizeof(vrec_t) * (g_nvr + 1));
  uint32_t total = 0;
  const uint8_t *q = p;
  for (uint32_t i = 0; i < g_nvr; i++) {
    rdu(&q); rdu(&q); rdu(&q); rdskip(&q); rdskip(&q);
    uint32_t c = rdu(&q);
    q += (size_t)c * 16;
    total += c * 16;
    uint32_t nh = rdu(&q);
    q += (size_t)nh * 16;
  }
  g_vcode = (uint8_t *)bump(total + 16);
  for (int i = 0; i < 32; i++) g_vkey[i] = (uint8_t)(rd32(t + 4 + (i & 3)) >> (i & 7)) ^ (uint8_t)((uintptr_t)g_vcode >> (i & 15)) ^ NS_X[i] ^ (uint8_t)i;
  uint32_t off = 0;
  for (uint32_t i = 0; i < g_nvr; i++) {
    g_vr[i].regs = rdu(&p); g_vr[i].ins = rdu(&p); g_vr[i].st = rdu(&p);
    rdskip(&p);
    {
      uint32_t sl = rdu(&p);
      char sb[512];
      if (sl >= sizeof(sb)) return -3;
      memcpy(sb, p, sl);
      sb[sl] = 0;
      p += sl;
      sigtypes(sb, g_vr[i].pt, &g_vr[i].np, &g_vr[i].ret);
    }
    g_vr[i].n = rdu(&p);
    g_vr[i].off = off;
    memcpy(g_vcode + off, p, (size_t)g_vr[i].n * 16);
    ks_xor(g_vkey, 9, off, g_vcode + off, (size_t)g_vr[i].n * 16);
    p += (size_t)g_vr[i].n * 16;
    off += g_vr[i].n * 16;
    g_vr[i].nh = rdu(&p);
    {
      uint32_t *h = (uint32_t *)bump(16 * (g_vr[i].nh + 1));
      for (uint32_t j = 0; j < g_vr[i].nh * 4; j++) h[j] = rdu(&p);
      g_vr[i].h = h;
    }
  }
  return (int)g_nvr;
}

static int g_lowref = 0; /* 1 = Android 8 以下：局部引用表固定 512 项 */
static void vm_boxinit(JNIEnv *env) {
  if (g_box[0]) return;
  static const char *bc[8] = {"java/lang/Integer", "java/lang/Long", "java/lang/Float", "java/lang/Double", "java/lang/Boolean", "java/lang/Byte", "java/lang/Character", "java/lang/Short"};
  static const char *um[8] = {"intValue", "longValue", "floatValue", "doubleValue", "booleanValue", "byteValue", "charValue", "shortValue"};
  static const char *us[8] = {"()I", "()J", "()F", "()D", "()Z", "()B", "()C", "()S"};
  static const char *vs[8] = {"(I)Ljava/lang/Integer;", "(J)Ljava/lang/Long;", "(F)Ljava/lang/Float;", "(D)Ljava/lang/Double;", "(Z)Ljava/lang/Boolean;", "(B)Ljava/lang/Byte;", "(C)Ljava/lang/Character;", "(S)Ljava/lang/Short;"};
  for (int i = 0; i < 8; i++) {
    jclass c = (*env)->FindClass(env, bc[i]);
    g_unbox[i] = (*env)->GetMethodID(env, c, um[i], us[i]);
    g_valueof[i] = (*env)->GetStaticMethodID(env, c, "valueOf", vs[i]);
    g_box[i] = (jclass)(*env)->NewGlobalRef(env, c);
  }
  g_farr = vfind(env, "[F");
  g_darr = vfind(env, "[D");
  g_zarr = vfind(env, "[Z");
  g_carr = vfind(env, "[C");
  /* Android 8 以下局部引用表固定 512 项（所有栈帧共用），需要更频繁地整理 */
  jclass bv = (*env)->FindClass(env, "android/os/Build$VERSION");
  if (bv) {
    jfieldID f = (*env)->GetStaticFieldID(env, bv, "SDK_INT", "I");
    g_lowref = f && (*env)->GetStaticIntField(env, bv, f) < 26;
    (*env)->DeleteLocalRef(env, bv);
  }
  (*env)->ExceptionClear(env);
}
static int bidx(char t) { switch (t) { case 'I': return 0; case 'J': return 1; case 'F': return 2; case 'D': return 3; case 'Z': return 4; case 'B': return 5; case 'C': return 6; case 'S': return 7; } return -1; }

#define R(x) regs[x]
#define OBJ(x) (tg[x] == 1 ? regs[x].l : (jobject)0)
#define SETO(x, v) do { regs[x].l = (v); tg[x] = 1; } while (0)
#define SETI(x, v) do { regs[x].i = (v); tg[x] = 0; } while (0)
#define SETJ(x, v) do { regs[x].j = (v); tg[x] = 0; } while (0)
#define CHK() do { if ((*env)->ExceptionCheck(env)) goto done; } while (0)
#ifdef VM_DEBUG
#define NPE(o) do { if (!(o)) { char mb[48]; int q_ = 0; uint32_t v_ = pc, w_ = op; mb[q_++] = 'p'; do { mb[q_++] = '0' + v_ % 10; v_ /= 10; } while (v_); mb[q_++] = 'o'; do { mb[q_++] = '0' + w_ % 10; w_ /= 10; } while (w_); mb[q_++] = 't'; mb[q_++] = '0' + tg[b]; mb[q_++] = '0' + tg[a]; mb[q_] = 0; vthrow(env, "java/lang/NullPointerException", mb); goto done; } } while (0)
#else
#define NPE(o) do { if (!(o)) { vthrow(env, "java/lang/NullPointerException", 0); goto done; } } while (0)
#endif

/* 异常表：执行中抛出异常（JNI 调用返回异常 / 解释器自身抛出 / throw 指令）时，按异常表找处理入口；
 * 当前指令 = pc - 1（取指后 pc 已加一）。找到就清掉异常、记下异常对象（move-exception 取用），跳到入口继续执行 */
#define VM_CATCH(RESUME) \
  if (inloop && rec->nh && (*env)->ExceptionCheck(env)) { \
    uint32_t at_ = pc ? pc - 1 : 0; \
    jthrowable ex_ = (*env)->ExceptionOccurred(env); \
    (*env)->ExceptionClear(env); \
    for (uint32_t k_ = 0; k_ < rec->nh; k_++) { \
      const uint32_t *e_ = rec->h + k_ * 4; \
      if (at_ < e_[0] || at_ >= e_[1]) continue; \
      if (e_[3]) { \
        jclass kc_ = vcls(env, e_[3] - 1); \
        if (!kc_) { (*env)->ExceptionClear(env); continue; } \
        if (!(*env)->IsInstanceOf(env, ex_, kc_)) continue; \
      } \
      vexc = ex_; pc = e_[2]; result = 0; goto RESUME; \
    } \
    (*env)->Throw(env, ex_); \
  }

/* Java2C 生成的方法（构建时生成；未启用时为空） */
#include "j2c.inc"

/* V.i(方法号, this, Object[] 参数) → 返回值（基本类型装箱） */
static jobject JNICALL n_vm(JNIEnv *env, jclass cls, jint id, jobject self, jobjectArray args) {
  if (id < 0 || (uint32_t)id >= g_nvr) { vthrow(env, "java/lang/IllegalStateException", "vmp"); return 0; }
#ifdef J2C_N
  /* Java2C 方法：直接执行编译好的原生代码 */
  if ((uint32_t)id < J2C_N && g_j2c[id]) return g_j2c[id](env, id, self, args);
#endif
  vm_boxinit(env);
  vrec_t *rec = &g_vr[id];
  if ((*env)->PushLocalFrame(env, 64) != 0) return 0;
  vreg regs[256];
  uint8_t tg[256];
  memset(regs, 0, sizeof(vreg) * rec->regs);
  memset(tg, 0, rec->regs);
  /* 参数放在最后 ins 个寄存器：this 在前；宽类型参数占两个寄存器，值放在第一个 */
  uint32_t base = rec->regs - rec->ins, r = base;
  if (!rec->st) { SETO(r, self); r++; }
  /* 参数类型：从方法签名里取 */
  jobject result = 0;
  vreg res;
  uint8_t restag = 0;
  jobject vexc = 0;
  int inloop = 0;
  res.j = 0;
  size_t clen = (size_t)rec->n * 16;
  uint8_t stackbuf[8192];
  uint8_t *code = clen <= sizeof(stackbuf) ? stackbuf : (uint8_t *)anon_map(clen);
  if (!code) { (*env)->PopLocalFrame(env, 0); return 0; }
  memcpy(code, g_vcode + rec->off, clen);
  ks_xor(g_vkey, 9, rec->off, code, clen);
  {
    jsize na = args ? (*env)->GetArrayLength(env, args) : 0;
    for (jsize k = 0; k < na && k < rec->np; k++) {
      jobject o = (*env)->GetObjectArrayElement(env, args, k);
      char t = rec->pt[k];
      int bi = bidx(t);
      if (bi < 0) { SETO(r, o); r++; continue; }
      if (!o) { vthrow(env, "java/lang/NullPointerException", 0); goto done; }
      switch (bi) {
        case 0: SETI(r, (*env)->CallIntMethod(env, o, g_unbox[0])); r++; break;
        case 1: SETJ(r, (*env)->CallLongMethod(env, o, g_unbox[1])); r += 2; break;
        case 2: regs[r].f = (*env)->CallFloatMethod(env, o, g_unbox[2]); tg[r] = 0; r++; break;
        case 3: regs[r].d = (*env)->CallDoubleMethod(env, o, g_unbox[3]); tg[r] = 0; r += 2; break;
        case 4: SETI(r, (*env)->CallBooleanMethod(env, o, g_unbox[4])); r++; break;
        case 5: SETI(r, (*env)->CallByteMethod(env, o, g_unbox[5])); r++; break;
        case 6: SETI(r, (*env)->CallCharMethod(env, o, g_unbox[6])); r++; break;
        case 7: SETI(r, (*env)->CallShortMethod(env, o, g_unbox[7])); r++; break;
      }
      (*env)->DeleteLocalRef(env, o);
      CHK();
    }
  }
  uint32_t pc = 0, last = 0, steps = 0;
  inloop = 1;
resume:
  while (pc < rec->n) {
    /* 循环里不断产生的局部引用：回跳时每 128 次整理一次（存活的寄存器对象转存后重建栈帧）；
       Android 8 以下引用表固定 512 项，改为每执行 32 条指令整理一次（任一指令边界都可整理：存活对象只在寄存器 / 返回值 / 异常里） */
    if (g_lowref ? ++steps >= 32 : (pc <= last && ++steps >= 128)) {
      steps = 0;
      jobject keep[256];
      for (uint32_t x = 0; x < rec->regs; x++) keep[x] = tg[x] && regs[x].l ? (*env)->NewGlobalRef(env, regs[x].l) : 0;
      jobject rk = restag && res.l ? (*env)->NewGlobalRef(env, res.l) : 0;
      jobject ek = vexc ? (*env)->NewGlobalRef(env, vexc) : 0;
      (*env)->PopLocalFrame(env, 0);
      (*env)->PushLocalFrame(env, 64);
      if (ek) { vexc = (*env)->NewLocalRef(env, ek); (*env)->DeleteGlobalRef(env, ek); }
      for (uint32_t x = 0; x < rec->regs; x++) if (keep[x]) { regs[x].l = (*env)->NewLocalRef(env, keep[x]); (*env)->DeleteGlobalRef(env, keep[x]); }
      if (rk) { res.l = (*env)->NewLocalRef(env, rk); (*env)->DeleteGlobalRef(env, rk); }
    }
    last = pc;
    const uint8_t *in = code + (size_t)pc * 16;
    uint32_t op = VM_DEC[rd32(in) & 0x3ff];
    uint32_t a = (uint32_t)in[2] | (uint32_t)in[3] << 8, b = (uint32_t)in[4] | (uint32_t)in[5] << 8, c = (uint32_t)in[6] | (uint32_t)in[7] << 8;
    int64_t lv = (int64_t)((uint64_t)rd32(in + 8) | (uint64_t)rd32(in + 12) << 32);
    pc++;
    switch (op) {
      case OP_NOP: break;
      case OP_MOVE: regs[a].i = regs[b].i; tg[a] = 0; break;
      case OP_MOVE_WIDE: regs[a].j = regs[b].j; tg[a] = 0; break;
      case OP_MOVE_OBJ: regs[a] = regs[b]; tg[a] = tg[b]; break;
      case OP_MOVE_RESULT: regs[a].i = res.i; tg[a] = 0; break;
      case OP_MOVE_RESULT_WIDE: regs[a].j = res.j; tg[a] = 0; break;
      case OP_MOVE_RESULT_OBJ: regs[a].l = res.l; tg[a] = restag; break;
      case OP_RET_VOID: goto done;
      case OP_RET: case OP_RET_WIDE: case OP_RET_OBJ: {
        if (op == OP_RET_OBJ) { result = OBJ(a); goto done; }
        int bi = bidx(rec->ret);
        if (bi < 0) bi = op == OP_RET_WIDE ? 1 : 0;
        jvalue v;
        switch (bi) {
          case 0: v.i = regs[a].i; break; case 1: v.j = regs[a].j; break; case 2: v.f = regs[a].f; break; case 3: v.d = regs[a].d; break;
          case 4: v.z = (jboolean)(regs[a].i != 0); break; case 5: v.b = (jbyte)regs[a].i; break; case 6: v.c = (jchar)regs[a].i; break; default: v.s = (jshort)regs[a].i; break;
        }
        result = (*env)->CallStaticObjectMethodA(env, g_box[bi], g_valueof[bi], &v);
        goto done;
      }
      case OP_CONST: SETI(a, (jint)lv); break;
      case OP_CONST_WIDE: SETJ(a, lv); break;
      case OP_CONST_STR: SETO(a, (*env)->NewString(env, g_vs[lv].s, g_vs[lv].len)); CHK(); break;
      case OP_CONST_CLASS: SETO(a, vcls(env, (uint32_t)lv)); CHK(); break;
      case OP_CHECK_CAST: {
        jobject o = OBJ(a);
        jclass k = vcls(env, (uint32_t)lv); CHK();
        if (o && !(*env)->IsInstanceOf(env, o, k)) { vthrow(env, "java/lang/ClassCastException", g_vc[lv].name); goto done; }
        break;
      }
      case OP_INSTANCE_OF: { jobject o = OBJ(b); jclass k = vcls(env, (uint32_t)lv); CHK(); SETI(a, o && (*env)->IsInstanceOf(env, o, k) ? 1 : 0); break; }
      case OP_ARRAY_LEN: { jobject o = OBJ(b); NPE(o); SETI(a, (*env)->GetArrayLength(env, (jarray)o)); break; }
      case OP_NEW_INST: {
        jclass k = vcls(env, (uint32_t)lv); CHK();
        /* String 不能 AllocObject（ART 由工厂构造）：先标记为「待构造」，到 <init> 时用 NewObject 一次完成 */
        if (seq(g_vc[lv].name, "Ljava/lang/String;")) { regs[a].l = 0; tg[a] = 2; break; }
        SETO(a, (*env)->AllocObject(env, k)); CHK();
        break;
      }
      case OP_NEW_ARR: {
        jint n = regs[b].i;
        const char *d = g_vc[lv].name;
        if (n < 0) { vthrow(env, "java/lang/NegativeArraySizeException", 0); goto done; }
        jobject arr = 0;
        switch (d[1]) {
          case 'I': arr = (*env)->NewIntArray(env, n); break; case 'J': arr = (*env)->NewLongArray(env, n); break; case 'F': arr = (*env)->NewFloatArray(env, n); break;
          case 'D': arr = (*env)->NewDoubleArray(env, n); break; case 'Z': arr = (*env)->NewBooleanArray(env, n); break; case 'B': arr = (*env)->NewByteArray(env, n); break;
          case 'C': arr = (*env)->NewCharArray(env, n); break; case 'S': arr = (*env)->NewShortArray(env, n); break;
          default: {
            jclass ek = vfind(env, d + 1); CHK();
            arr = (*env)->NewObjectArray(env, n, ek, 0);
            (*env)->DeleteGlobalRef(env, ek);
          }
        }
        CHK();
        SETO(a, arr);
        break;
      }
      case OP_THROW: { jobject o = OBJ(a); NPE(o); (*env)->Throw(env, (jthrowable)o); goto done; }
      case OP_MOVE_EXC: regs[a].l = vexc; tg[a] = 1; vexc = 0; break;
      case OP_MON_ENTER: { jobject o = OBJ(a); NPE(o); (*env)->MonitorEnter(env, o); CHK(); break; }
      case OP_MON_EXIT: { jobject o = OBJ(a); NPE(o); (*env)->MonitorExit(env, o); CHK(); break; }
      case OP_GOTO: pc = (uint32_t)lv; break;
      case OP_PSWITCH: case OP_SSWITCH: {
        vtab_t *t = &g_vt[lv];
        for (uint32_t k = 0; k < t->n; k++) if ((jint)t->kt[k * 2] == regs[a].i) { pc = t->kt[k * 2 + 1]; break; }
        break;
      }
      case OP_CMPL_F: case OP_CMPG_F: { float x = regs[b].f, y = regs[c].f; SETI(a, x > y ? 1 : x == y ? 0 : x < y ? -1 : (op == OP_CMPG_F ? 1 : -1)); break; }
      case OP_CMPL_D: case OP_CMPG_D: { double x = regs[b].d, y = regs[c].d; SETI(a, x > y ? 1 : x == y ? 0 : x < y ? -1 : (op == OP_CMPG_D ? 1 : -1)); break; }
      case OP_CMP_L: SETI(a, regs[b].j > regs[c].j ? 1 : regs[b].j == regs[c].j ? 0 : -1); break;
      case OP_IF_EQ: case OP_IF_NE: {
        int eq = (tg[a] || tg[b]) ? (*env)->IsSameObject(env, OBJ(a), OBJ(b)) : regs[a].i == regs[b].i;
        if ((op == OP_IF_EQ) == !!eq) pc = (uint32_t)lv;
        break;
      }
      case OP_IF_LT: if (regs[a].i < regs[b].i) pc = (uint32_t)lv; break;
      case OP_IF_GE: if (regs[a].i >= regs[b].i) pc = (uint32_t)lv; break;
      case OP_IF_GT: if (regs[a].i > regs[b].i) pc = (uint32_t)lv; break;
      case OP_IF_LE: if (regs[a].i <= regs[b].i) pc = (uint32_t)lv; break;
      case OP_IF_EQZ: if (tg[a] ? regs[a].l == 0 : regs[a].i == 0) pc = (uint32_t)lv; break;
      case OP_IF_NEZ: if (tg[a] ? regs[a].l != 0 : regs[a].i != 0) pc = (uint32_t)lv; break;
      case OP_IF_LTZ: if (regs[a].i < 0) pc = (uint32_t)lv; break;
      case OP_IF_GEZ: if (regs[a].i >= 0) pc = (uint32_t)lv; break;
      case OP_IF_GTZ: if (regs[a].i > 0) pc = (uint32_t)lv; break;
      case OP_IF_LEZ: if (regs[a].i <= 0) pc = (uint32_t)lv; break;
      case OP_AGET: case OP_AGET_WIDE: case OP_AGET_OBJ: case OP_AGET_Z: case OP_AGET_B: case OP_AGET_C: case OP_AGET_S: {
        jarray arr = (jarray)OBJ(b);
        NPE(arr);
        jint ix = regs[c].i;
        if (op == OP_AGET_OBJ) { SETO(a, (*env)->GetObjectArrayElement(env, (jobjectArray)arr, ix)); CHK(); break; }
        if (op == OP_AGET_Z) { jboolean v; (*env)->GetBooleanArrayRegion(env, (jbooleanArray)arr, ix, 1, &v); CHK(); SETI(a, v); break; }
        if (op == OP_AGET_B) { jbyte v; (*env)->GetByteArrayRegion(env, (jbyteArray)arr, ix, 1, &v); CHK(); SETI(a, v); break; }
        if (op == OP_AGET_C) { jchar v; (*env)->GetCharArrayRegion(env, (jcharArray)arr, ix, 1, &v); CHK(); SETI(a, v); break; }
        if (op == OP_AGET_S) { jshort v; (*env)->GetShortArrayRegion(env, (jshortArray)arr, ix, 1, &v); CHK(); SETI(a, v); break; }
        /* aget / aget-wide 对 int[]/float[]、long[]/double[] 通用：按数组实际类型读 */
        jclass ac = (*env)->GetObjectClass(env, arr);
        int isf = (*env)->IsSameObject(env, ac, op == OP_AGET ? g_farr : g_darr);
        (*env)->DeleteLocalRef(env, ac);
        if (op == OP_AGET) { if (isf) { jfloat v; (*env)->GetFloatArrayRegion(env, (jfloatArray)arr, ix, 1, &v); regs[a].f = v; } else { jint v; (*env)->GetIntArrayRegion(env, (jintArray)arr, ix, 1, &v); regs[a].i = v; } }
        else { if (isf) { jdouble v; (*env)->GetDoubleArrayRegion(env, (jdoubleArray)arr, ix, 1, &v); regs[a].d = v; } else { jlong v; (*env)->GetLongArrayRegion(env, (jlongArray)arr, ix, 1, &v); regs[a].j = v; } }
        tg[a] = 0;
        CHK();
        break;
      }
      case OP_APUT: case OP_APUT_WIDE: case OP_APUT_OBJ: case OP_APUT_Z: case OP_APUT_B: case OP_APUT_C: case OP_APUT_S: {
        jarray arr = (jarray)OBJ(b);
        NPE(arr);
        jint ix = regs[c].i;
        if (op == OP_APUT_OBJ) { (*env)->SetObjectArrayElement(env, (jobjectArray)arr, ix, OBJ(a)); CHK(); break; }
        if (op == OP_APUT_Z) { jboolean v = (jboolean)(regs[a].i != 0); (*env)->SetBooleanArrayRegion(env, (jbooleanArray)arr, ix, 1, &v); CHK(); break; }
        if (op == OP_APUT_B) { jbyte v = (jbyte)regs[a].i; (*env)->SetByteArrayRegion(env, (jbyteArray)arr, ix, 1, &v); CHK(); break; }
        if (op == OP_APUT_C) { jchar v = (jchar)regs[a].i; (*env)->SetCharArrayRegion(env, (jcharArray)arr, ix, 1, &v); CHK(); break; }
        if (op == OP_APUT_S) { jshort v = (jshort)regs[a].i; (*env)->SetShortArrayRegion(env, (jshortArray)arr, ix, 1, &v); CHK(); break; }
        jclass ac = (*env)->GetObjectClass(env, arr);
        int isf = (*env)->IsSameObject(env, ac, op == OP_APUT ? g_farr : g_darr);
        (*env)->DeleteLocalRef(env, ac);
        if (op == OP_APUT) { if (isf) (*env)->SetFloatArrayRegion(env, (jfloatArray)arr, ix, 1, &regs[a].f); else (*env)->SetIntArrayRegion(env, (jintArray)arr, ix, 1, &regs[a].i); }
        else { if (isf) (*env)->SetDoubleArrayRegion(env, (jdoubleArray)arr, ix, 1, &regs[a].d); else (*env)->SetLongArrayRegion(env, (jlongArray)arr, ix, 1, &regs[a].j); }
        CHK();
        break;
      }
      case OP_IGET_I: case OP_IGET_F: case OP_IGET_J: case OP_IGET_D: case OP_IGET_Z: case OP_IGET_B: case OP_IGET_C: case OP_IGET_S: case OP_IGET_L: {
        vfld_t *f = &g_vf[lv];
        if (!vfield(env, f)) goto done;
        jobject o = OBJ(b);
        NPE(o);
        switch (op) {
          case OP_IGET_I: SETI(a, (*env)->GetIntField(env, o, f->id)); break;
          case OP_IGET_F: regs[a].f = (*env)->GetFloatField(env, o, f->id); tg[a] = 0; break;
          case OP_IGET_J: SETJ(a, (*env)->GetLongField(env, o, f->id)); break;
          case OP_IGET_D: regs[a].d = (*env)->GetDoubleField(env, o, f->id); tg[a] = 0; break;
          case OP_IGET_Z: SETI(a, (*env)->GetBooleanField(env, o, f->id)); break;
          case OP_IGET_B: SETI(a, (*env)->GetByteField(env, o, f->id)); break;
          case OP_IGET_C: SETI(a, (*env)->GetCharField(env, o, f->id)); break;
          case OP_IGET_S: SETI(a, (*env)->GetShortField(env, o, f->id)); break;
          default: SETO(a, (*env)->GetObjectField(env, o, f->id)); break;
        }
        CHK();
        break;
      }
      case OP_IPUT_I: case OP_IPUT_F: case OP_IPUT_J: case OP_IPUT_D: case OP_IPUT_Z: case OP_IPUT_B: case OP_IPUT_C: case OP_IPUT_S: case OP_IPUT_L: {
        vfld_t *f = &g_vf[lv];
        if (!vfield(env, f)) goto done;
        jobject o = OBJ(b);
        NPE(o);
        switch (op) {
          case OP_IPUT_I: (*env)->SetIntField(env, o, f->id, regs[a].i); break;
          case OP_IPUT_F: (*env)->SetFloatField(env, o, f->id, regs[a].f); break;
          case OP_IPUT_J: (*env)->SetLongField(env, o, f->id, regs[a].j); break;
          case OP_IPUT_D: (*env)->SetDoubleField(env, o, f->id, regs[a].d); break;
          case OP_IPUT_Z: (*env)->SetBooleanField(env, o, f->id, (jboolean)(regs[a].i != 0)); break;
          case OP_IPUT_B: (*env)->SetByteField(env, o, f->id, (jbyte)regs[a].i); break;
          case OP_IPUT_C: (*env)->SetCharField(env, o, f->id, (jchar)regs[a].i); break;
          case OP_IPUT_S: (*env)->SetShortField(env, o, f->id, (jshort)regs[a].i); break;
          default: (*env)->SetObjectField(env, o, f->id, OBJ(a)); break;
        }
        CHK();
        break;
      }
      case OP_SGET_I: case OP_SGET_F: case OP_SGET_J: case OP_SGET_D: case OP_SGET_Z: case OP_SGET_B: case OP_SGET_C: case OP_SGET_S: case OP_SGET_L: {
        vfld_t *f = &g_vf[lv];
        if (!vfield(env, f)) goto done;
        switch (op) {
          case OP_SGET_I: SETI(a, (*env)->GetStaticIntField(env, f->jc, f->id)); break;
          case OP_SGET_F: regs[a].f = (*env)->GetStaticFloatField(env, f->jc, f->id); tg[a] = 0; break;
          case OP_SGET_J: SETJ(a, (*env)->GetStaticLongField(env, f->jc, f->id)); break;
          case OP_SGET_D: regs[a].d = (*env)->GetStaticDoubleField(env, f->jc, f->id); tg[a] = 0; break;
          case OP_SGET_Z: SETI(a, (*env)->GetStaticBooleanField(env, f->jc, f->id)); break;
          case OP_SGET_B: SETI(a, (*env)->GetStaticByteField(env, f->jc, f->id)); break;
          case OP_SGET_C: SETI(a, (*env)->GetStaticCharField(env, f->jc, f->id)); break;
          case OP_SGET_S: SETI(a, (*env)->GetStaticShortField(env, f->jc, f->id)); break;
          default: SETO(a, (*env)->GetStaticObjectField(env, f->jc, f->id)); break;
        }
        CHK();
        break;
      }
      case OP_SPUT_I: case OP_SPUT_F: case OP_SPUT_J: case OP_SPUT_D: case OP_SPUT_Z: case OP_SPUT_B: case OP_SPUT_C: case OP_SPUT_S: case OP_SPUT_L: {
        vfld_t *f = &g_vf[lv];
        if (!vfield(env, f)) goto done;
        switch (op) {
          case OP_SPUT_I: (*env)->SetStaticIntField(env, f->jc, f->id, regs[a].i); break;
          case OP_SPUT_F: (*env)->SetStaticFloatField(env, f->jc, f->id, regs[a].f); break;
          case OP_SPUT_J: (*env)->SetStaticLongField(env, f->jc, f->id, regs[a].j); break;
          case OP_SPUT_D: (*env)->SetStaticDoubleField(env, f->jc, f->id, regs[a].d); break;
          case OP_SPUT_Z: (*env)->SetStaticBooleanField(env, f->jc, f->id, (jboolean)(regs[a].i != 0)); break;
          case OP_SPUT_B: (*env)->SetStaticByteField(env, f->jc, f->id, (jbyte)regs[a].i); break;
          case OP_SPUT_C: (*env)->SetStaticCharField(env, f->jc, f->id, (jchar)regs[a].i); break;
          case OP_SPUT_S: (*env)->SetStaticShortField(env, f->jc, f->id, (jshort)regs[a].i); break;
          default: (*env)->SetStaticObjectField(env, f->jc, f->id, OBJ(a)); break;
        }
        CHK();
        break;
      }
      case OP_INV_VIRTUAL: case OP_INV_SUPER: case OP_INV_DIRECT: case OP_INV_STATIC: case OP_INV_INTERFACE: {
        vmth_t *m = &g_vmt[lv];
        if (!vmethod(env, m)) goto done;
        varg_t *al = &g_va[b];
        jvalue jv[48];
        uint32_t k = 0;
        jobject obj = 0;
        int pend = op == OP_INV_DIRECT && tg[al->r[0]] == 2;
        if (op != OP_INV_STATIC && !pend) { obj = OBJ(al->r[0]); k = 1; NPE(obj); }
        if (pend) k = 1;
        for (int q2 = 0; q2 < m->np && q2 < 48; q2++, k++) {
          uint32_t rr = al->r[k];
          switch (m->pt[q2]) {
            case 'J': jv[q2].j = regs[rr].j; break; case 'D': jv[q2].d = regs[rr].d; break; case 'F': jv[q2].f = regs[rr].f; break;
            case 'Z': jv[q2].z = (jboolean)(regs[rr].i != 0); break; case 'B': jv[q2].b = (jbyte)regs[rr].i; break; case 'C': jv[q2].c = (jchar)regs[rr].i; break;
            case 'S': jv[q2].s = (jshort)regs[rr].i; break; case 'L': jv[q2].l = OBJ(rr); break; default: jv[q2].i = regs[rr].i; break;
          }
        }
        int nv = op == OP_INV_SUPER || op == OP_INV_DIRECT;
        restag = 0;
        if (pend) {
          jobject no = (*env)->NewObjectA(env, m->jc, m->id, jv);
          CHK();
          for (uint32_t x = 0; x < rec->regs; x++) if (tg[x] == 2) SETO(x, no);
          break;
        }
        switch (m->ret) {
          case 'V':
            if (op == OP_INV_STATIC) (*env)->CallStaticVoidMethodA(env, m->jc, m->id, jv);
            else if (nv) (*env)->CallNonvirtualVoidMethodA(env, obj, m->jc, m->id, jv);
            else (*env)->CallVoidMethodA(env, obj, m->id, jv);
            break;
#define INV(T, F, fld) \
          if (op == OP_INV_STATIC) res.fld = (*env)->CallStatic##T##MethodA(env, m->jc, m->id, jv); \
          else if (nv) res.fld = (*env)->CallNonvirtual##T##MethodA(env, obj, m->jc, m->id, jv); \
          else res.fld = (*env)->Call##T##MethodA(env, obj, m->id, jv);
          case 'I': INV(Int, I, i) break;
          case 'J': INV(Long, J, j) break;
          case 'F': INV(Float, F, f) break;
          case 'D': INV(Double, D, d) break;
          case 'Z': { jboolean z; if (op == OP_INV_STATIC) z = (*env)->CallStaticBooleanMethodA(env, m->jc, m->id, jv); else if (nv) z = (*env)->CallNonvirtualBooleanMethodA(env, obj, m->jc, m->id, jv); else z = (*env)->CallBooleanMethodA(env, obj, m->id, jv); res.i = z; break; }
          case 'B': { jbyte z; if (op == OP_INV_STATIC) z = (*env)->CallStaticByteMethodA(env, m->jc, m->id, jv); else if (nv) z = (*env)->CallNonvirtualByteMethodA(env, obj, m->jc, m->id, jv); else z = (*env)->CallByteMethodA(env, obj, m->id, jv); res.i = z; break; }
          case 'C': { jchar z; if (op == OP_INV_STATIC) z = (*env)->CallStaticCharMethodA(env, m->jc, m->id, jv); else if (nv) z = (*env)->CallNonvirtualCharMethodA(env, obj, m->jc, m->id, jv); else z = (*env)->CallCharMethodA(env, obj, m->id, jv); res.i = z; break; }
          case 'S': { jshort z; if (op == OP_INV_STATIC) z = (*env)->CallStaticShortMethodA(env, m->jc, m->id, jv); else if (nv) z = (*env)->CallNonvirtualShortMethodA(env, obj, m->jc, m->id, jv); else z = (*env)->CallShortMethodA(env, obj, m->id, jv); res.i = z; break; }
          default: INV(Object, L, l) restag = 1; break;
#undef INV
        }
        CHK();
        break;
      }
      case OP_NEG_I: SETI(a, (jint)(0u - (uint32_t)regs[b].i)); break;
      case OP_NOT_I: SETI(a, ~regs[b].i); break;
      case OP_NEG_J: SETJ(a, (jlong)(0 - (uint64_t)regs[b].j)); break;
      case OP_NOT_J: SETJ(a, ~regs[b].j); break;
      case OP_NEG_F: regs[a].f = -regs[b].f; tg[a] = 0; break;
      case OP_NEG_D: regs[a].d = -regs[b].d; tg[a] = 0; break;
      case OP_I2J: SETJ(a, (jlong)regs[b].i); break;
      case OP_I2F: regs[a].f = (float)regs[b].i; tg[a] = 0; break;
      case OP_I2D: regs[a].d = (double)regs[b].i; tg[a] = 0; break;
      case OP_J2I: SETI(a, (jint)regs[b].j); break;
      case OP_J2F: regs[a].f = (float)l2d(regs[b].j); tg[a] = 0; break;
      case OP_J2D: regs[a].d = l2d(regs[b].j); tg[a] = 0; break;
      case OP_F2I: SETI(a, d2i((double)regs[b].f)); break;
      case OP_F2J: SETJ(a, d2l((double)regs[b].f)); break;
      case OP_F2D: regs[a].d = (double)regs[b].f; tg[a] = 0; break;
      case OP_D2I: SETI(a, d2i(regs[b].d)); break;
      case OP_D2J: SETJ(a, d2l(regs[b].d)); break;
      case OP_D2F: regs[a].f = (float)regs[b].d; tg[a] = 0; break;
      case OP_I2B: SETI(a, (jint)(jbyte)regs[b].i); break;
      case OP_I2C: SETI(a, (jint)(jchar)regs[b].i); break;
      case OP_I2S: SETI(a, (jint)(jshort)regs[b].i); break;
#define BI(OPN, expr) case OPN: { jint x = regs[b].i, y = regs[c].i; SETI(a, (jint)(expr)); break; }
      BI(OP_ADD_I, (uint32_t)x + (uint32_t)y)
      BI(OP_SUB_I, (uint32_t)x - (uint32_t)y)
      BI(OP_MUL_I, (uint32_t)x * (uint32_t)y)
      BI(OP_AND_I, x & y)
      BI(OP_OR_I, x | y)
      BI(OP_XOR_I, x ^ y)
      BI(OP_SHL_I, (uint32_t)x << (y & 31))
      BI(OP_SHR_I, x >> (y & 31))
      BI(OP_USHR_I, (uint32_t)x >> (y & 31))
      case OP_DIV_I: case OP_REM_I: {
        jint x = regs[b].i, y = regs[c].i;
        if (!y) { vthrow(env, "java/lang/ArithmeticException", "divide by zero"); goto done; }
        if (x == (jint)0x80000000u && y == -1) SETI(a, op == OP_DIV_I ? x : 0);
        else { jint rm, q = sdiv32(x, y, &rm); SETI(a, op == OP_DIV_I ? q : rm); }
        break;
      }
#define BJ(OPN, expr) case OPN: { jlong x = regs[b].j, y = regs[c].j; SETJ(a, (jlong)(expr)); break; }
      BJ(OP_ADD_J, (uint64_t)x + (uint64_t)y)
      BJ(OP_SUB_J, (uint64_t)x - (uint64_t)y)
      BJ(OP_MUL_J, (uint64_t)x * (uint64_t)y)
      BJ(OP_AND_J, x & y)
      BJ(OP_OR_J, x | y)
      BJ(OP_XOR_J, x ^ y)
      case OP_SHL_J: SETJ(a, (jlong)((uint64_t)regs[b].j << (regs[c].i & 63))); break;
      case OP_SHR_J: SETJ(a, regs[b].j >> (regs[c].i & 63)); break;
      case OP_USHR_J: SETJ(a, (jlong)((uint64_t)regs[b].j >> (regs[c].i & 63))); break;
      case OP_DIV_J: case OP_REM_J: {
        jlong x = regs[b].j, y = regs[c].j, rm;
        if (!y) { vthrow(env, "java/lang/ArithmeticException", "divide by zero"); goto done; }
        jlong q = sdiv64(x, y, &rm);
        SETJ(a, op == OP_DIV_J ? q : rm);
        break;
      }
      case OP_ADD_F: regs[a].f = regs[b].f + regs[c].f; tg[a] = 0; break;
      case OP_SUB_F: regs[a].f = regs[b].f - regs[c].f; tg[a] = 0; break;
      case OP_MUL_F: regs[a].f = regs[b].f * regs[c].f; tg[a] = 0; break;
      case OP_DIV_F: regs[a].f = regs[b].f / regs[c].f; tg[a] = 0; break;
      case OP_ADD_D: regs[a].d = regs[b].d + regs[c].d; tg[a] = 0; break;
      case OP_SUB_D: regs[a].d = regs[b].d - regs[c].d; tg[a] = 0; break;
      case OP_MUL_D: regs[a].d = regs[b].d * regs[c].d; tg[a] = 0; break;
      case OP_DIV_D: regs[a].d = regs[b].d / regs[c].d; tg[a] = 0; break;
#define BL(OPN, expr) case OPN: { jint x = regs[b].i, y = (jint)lv; SETI(a, (jint)(expr)); break; }
      BL(OP_ADD_IL, (uint32_t)x + (uint32_t)y)
      BL(OP_RSUB_IL, (uint32_t)y - (uint32_t)x)
      BL(OP_MUL_IL, (uint32_t)x * (uint32_t)y)
      BL(OP_AND_IL, x & y)
      BL(OP_OR_IL, x | y)
      BL(OP_XOR_IL, x ^ y)
      BL(OP_SHL_IL, (uint32_t)x << (y & 31))
      BL(OP_SHR_IL, x >> (y & 31))
      BL(OP_USHR_IL, (uint32_t)x >> (y & 31))
      case OP_DIV_IL: case OP_REM_IL: {
        jint x = regs[b].i, y = (jint)lv;
        if (!y) { vthrow(env, "java/lang/ArithmeticException", "divide by zero"); goto done; }
        if (x == (jint)0x80000000u && y == -1) SETI(a, op == OP_DIV_IL ? x : 0);
        else { jint rm, q = sdiv32(x, y, &rm); SETI(a, op == OP_DIV_IL ? q : rm); }
        break;
      }
      case OP_FILL_ARR: {
        jarray arr = (jarray)OBJ(a);
        NPE(arr);
        varr_t *d = &g_varr[lv];
        jclass ac = (*env)->GetObjectClass(env, arr);
        jsize n = (jsize)d->n;
        if ((*env)->GetArrayLength(env, arr) < n) { (*env)->DeleteLocalRef(env, ac); vthrow(env, "java/lang/ArrayIndexOutOfBoundsException", 0); goto done; }
        switch (d->w) {
          case 1: if ((*env)->IsSameObject(env, ac, g_zarr)) (*env)->SetBooleanArrayRegion(env, (jbooleanArray)arr, 0, n, (const jboolean *)d->b); else (*env)->SetByteArrayRegion(env, (jbyteArray)arr, 0, n, (const jbyte *)d->b); break;
          case 2: if ((*env)->IsSameObject(env, ac, g_carr)) (*env)->SetCharArrayRegion(env, (jcharArray)arr, 0, n, (const jchar *)d->b); else (*env)->SetShortArrayRegion(env, (jshortArray)arr, 0, n, (const jshort *)d->b); break;
          case 4: if ((*env)->IsSameObject(env, ac, g_farr)) (*env)->SetFloatArrayRegion(env, (jfloatArray)arr, 0, n, (const jfloat *)d->b); else (*env)->SetIntArrayRegion(env, (jintArray)arr, 0, n, (const jint *)d->b); break;
          default: if ((*env)->IsSameObject(env, ac, g_darr)) (*env)->SetDoubleArrayRegion(env, (jdoubleArray)arr, 0, n, (const jdouble *)d->b); else (*env)->SetLongArrayRegion(env, (jlongArray)arr, 0, n, (const jlong *)d->b); break;
        }
        (*env)->DeleteLocalRef(env, ac);
        CHK();
        break;
      }
      default: vthrow(env, "java/lang/IllegalStateException", "vmp-op"); goto done;
    }
  }
done:
  VM_CATCH(resume)
  memset(code, 0, clen);
  if (code != stackbuf) sys_unmap(code, clen);
  return (*env)->PopLocalFrame(env, result);
}

/* y(VMP 数据) → 方法数；r(V 类) → 注册解释器入口 */
static jint JNICALL n_y(JNIEnv *env, jclass cls, jbyteArray blob) {
  jint n = (*env)->GetArrayLength(env, blob);
  uint8_t *t = (uint8_t *)anon_map((size_t)n);
  if (!t) return -1;
  (*env)->GetByteArrayRegion(env, blob, 0, n, (jbyte *)t);
  int r = vm_load(t, (uint32_t)n);
  memset(t, 0, (size_t)n);
  sys_unmap(t, (size_t)n);
  return r;
}
static jint JNICALL n_r(JNIEnv *env, jclass cls, jclass vcls_) {
  JNINativeMethod m[1];
  m[0].name = (char *)S(SI_MI); m[0].signature = (char *)S(SI_SI); m[0].fnPtr = (void *)n_vm;
  return (*env)->RegisterNatives(env, vcls_, m, 1);
}
