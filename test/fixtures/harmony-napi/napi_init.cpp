// NAPI 调用层防护测试模块（test/harmony-napi.mjs）：接口名、密钥串在加固后不应再明文出现，结果必须与原版一致
#include "napi/native_api.h"
#include <string>
#include <cstdint>
#include <cstring>
#include <elf.h>
#include <link.h>
#include <sys/mman.h>
#include <unistd.h>

static const char *kSecret = "NAPI-SECRET-9931";

static napi_value AddNumbers(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value args[2] = {nullptr};
  napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
  double a = 0, b = 0;
  napi_get_value_double(env, args[0], &a);
  napi_get_value_double(env, args[1], &b);
  napi_value r;
  napi_create_double(env, a + b, &r);
  return r;
}

static napi_value SignOrder(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value args[2] = {nullptr};
  napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
  char buf[256] = {0};
  size_t len = 0;
  napi_get_value_string_utf8(env, args[0], buf, sizeof(buf), &len);
  double amount = 0;
  napi_get_value_double(env, args[1], &amount);
  std::string s = std::string(kSecret) + "|" + std::string(buf, len) + "|" + std::to_string((int64_t)(amount * 100));
  uint32_t h = 2166136261u;
  for (unsigned char c : s) h = (h ^ c) * 16777619u;
  char out[16];
  snprintf(out, sizeof(out), "%08x", h);
  napi_value r;
  napi_create_string_utf8(env, out, NAPI_AUTO_LENGTH, &r);
  return r;
}

static napi_value NativeVersion(napi_env env, napi_callback_info info) {
  napi_value r;
  napi_create_string_utf8(env, "napi-demo-2.1", NAPI_AUTO_LENGTH, &r);
  return r;
}

// ── 正样本：模拟攻击（仅测试工程使用）──────────────────────────
// got：像 PLT hook 工具那样把本库 napi_get_value_double 的导入槽改成自己的函数（再转调原函数，功能不变）
// text：尝试改本库代码段 1 字节（mprotect 可写 → 改 → 恢复可执行），返回系统是否允许
static napi_status (*gRealGetDouble)(napi_env, napi_value, double *) = nullptr;
static napi_status FakeGetDouble(napi_env env, napi_value v, double *r) { return gRealGetDouble(env, v, r); }
static int __attribute__((noinline)) UnusedVictim(int x) { return x * 3 + 1; }
struct SimSelf { uintptr_t base; const ElfW(Phdr) *ph; int n; };
static int SimFind(struct dl_phdr_info *info, size_t, void *d) {
  uintptr_t a = (uintptr_t)&SimFind;
  for (int i = 0; i < info->dlpi_phnum; i++) {
    const ElfW(Phdr) &p = info->dlpi_phdr[i];
    if (p.p_type == PT_LOAD && a >= info->dlpi_addr + p.p_vaddr && a < info->dlpi_addr + p.p_vaddr + p.p_memsz) {
      *(SimSelf *)d = SimSelf{info->dlpi_addr, info->dlpi_phdr, info->dlpi_phnum};
      return 1;
    }
  }
  return 0;
}
static std::string SimGot() {
  SimSelf s{0, nullptr, 0};
  dl_iterate_phdr(SimFind, &s);
  if (!s.ph) return "noself";
  const ElfW(Dyn) *dyn = nullptr;
  for (int i = 0; i < s.n; i++) if (s.ph[i].p_type == PT_DYNAMIC) dyn = (const ElfW(Dyn) *)(s.base + s.ph[i].p_vaddr);
  uintptr_t sym = 0, str = 0, rel = 0, sz = 0;
  for (const ElfW(Dyn) *d = dyn; d && d->d_tag != DT_NULL; d++) {
    uintptr_t v = d->d_un.d_ptr;
    if (d->d_tag == DT_SYMTAB) sym = v; else if (d->d_tag == DT_STRTAB) str = v; else if (d->d_tag == DT_JMPREL) rel = v; else if (d->d_tag == DT_PLTRELSZ) sz = v;
  }
  if (sym < s.base) sym += s.base;
  if (str < s.base) str += s.base;
  if (rel < s.base) rel += s.base;
  const ElfW(Rela) *r = (const ElfW(Rela) *)rel;
  for (size_t i = 0; i < sz / sizeof(ElfW(Rela)); i++) {
    const ElfW(Sym) *y = (const ElfW(Sym) *)sym + ELF64_R_SYM(r[i].r_info);
    if (strcmp((const char *)str + y->st_name, "napi_get_value_double") != 0) continue;
    uintptr_t *slot = (uintptr_t *)(s.base + r[i].r_offset);
    long pg = sysconf(_SC_PAGESIZE);
    void *page = (void *)((uintptr_t)slot & ~(uintptr_t)(pg - 1));
    if (mprotect(page, pg, PROT_READ | PROT_WRITE) != 0) return "got-mprotect-denied";
    gRealGetDouble = (napi_status (*)(napi_env, napi_value, double *))*slot;
    *slot = (uintptr_t)&FakeGetDouble;
    mprotect(page, pg, PROT_READ);
    return "got-patched";
  }
  return "got-slot-not-found";
}
static std::string SimText() {
  long pg = sysconf(_SC_PAGESIZE);
  unsigned char *p = (unsigned char *)(uintptr_t)&UnusedVictim;
  void *page = (void *)((uintptr_t)p & ~(uintptr_t)(pg - 1));
  // 只试「可读写可执行」：去掉执行权限会让同页正在执行的代码崩溃
  if (mprotect(page, pg, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) return "text-rwx-denied";
  p[0] = (unsigned char)(p[0] ^ 0xff);  // UnusedVictim 改完后不再调用
  mprotect(page, pg, PROT_READ | PROT_EXEC);
  return "text-patched";
}
// inline：像 inline hook 那样改系统 libace_napi.z.so 里 napi_create_bigint_words 入口 1 字节（本工程从不调用它）
static std::string SimInline() {
  long pg = sysconf(_SC_PAGESIZE);
  volatile uintptr_t a = (uintptr_t)&napi_create_bigint_words;  // 取地址：该函数进入本库导入表
  unsigned char *p = (unsigned char *)a;
  void *page = (void *)((uintptr_t)p & ~(uintptr_t)(pg - 1));
  if (mprotect(page, pg, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) return "inline-rwx-denied";
  p[0] = (unsigned char)(p[0] ^ 0xff);
  mprotect(page, pg, PROT_READ | PROT_EXEC);
  return "inline-patched";
}
static napi_value HookSim(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value args[1] = {nullptr};
  napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
  char kind[16] = {0};
  size_t len = 0;
  napi_get_value_string_utf8(env, args[0], kind, sizeof(kind), &len);
  std::string r = strcmp(kind, "got") == 0 ? SimGot() : strcmp(kind, "inline") == 0 ? SimInline() : SimText();
  if (argc > 9) r += std::to_string(UnusedVictim(1));  // 保留引用，不实际调用
  napi_value out;
  napi_create_string_utf8(env, r.c_str(), NAPI_AUTO_LENGTH, &out);
  return out;
}

EXTERN_C_START
static napi_value Init(napi_env env, napi_value exports) {
  napi_property_descriptor desc[] = {
    { "addNumbers", nullptr, AddNumbers, nullptr, nullptr, nullptr, napi_default, nullptr },
    { "signOrder", nullptr, SignOrder, nullptr, nullptr, nullptr, napi_default, nullptr },
    { "nativeVersion", nullptr, NativeVersion, nullptr, nullptr, nullptr, napi_default, nullptr },
    { "hookSim", nullptr, HookSim, nullptr, nullptr, nullptr, napi_default, nullptr }
  };
  napi_define_properties(env, exports, sizeof(desc) / sizeof(desc[0]), desc);
  return exports;
}
EXTERN_C_END

static napi_module demoModule = { 1, 0, nullptr, Init, "napidemo", ((void *)0), { 0 } };

extern "C" __attribute__((constructor)) void RegisterNapidemoModule(void) { napi_module_register(&demoModule); }
