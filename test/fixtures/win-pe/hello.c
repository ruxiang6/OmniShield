// Windows PE 加壳校验样本（不依赖 CRT / 头文件）：导入 kernel32、.rdata 字符串、重定位（全局函数指针表）、TLS 回调
typedef unsigned long long u64;
typedef __SIZE_TYPE__ uptr; // 指针宽度：x64 为 8 字节、x86 为 4 字节（TLS 目录字段随之变化）
typedef unsigned int u32;
__declspec(dllimport) void *__stdcall GetStdHandle(u32);
__declspec(dllimport) int __stdcall WriteFile(void *, const void *, u32, u32 *, void *);
__declspec(dllimport) void __stdcall ExitProcess(u32);
static const char SECRET[] = "WIN-PE-SECRET-STRING-5d2a";
static const char MSG_TLS[] = "tls ";
static u32 g_tls_hits;
static int add(int a, int b) { return a + b; }
static int mul(int a, int b) { return a * b; }
int (*const OPS[2])(int, int) = {add, mul}; // 绝对地址 → 重定位
static void out(const char *s, u32 n) { u32 w; WriteFile(GetStdHandle((u32)-11), s, n, &w, 0); }
// TLS：_tls_used + 回调表
u32 _tls_index = 0;
__attribute__((section(".tls"))) char _tls_start = 0;
__attribute__((section(".tls$ZZZ"))) char _tls_end = 0;
__attribute__((section(".CRT$XLA"))) void (__stdcall *__xl_a)(void *, u32, void *) = 0;
static void __stdcall tls_cb(void *h, u32 reason, void *r) { if (reason == 1) g_tls_hits += 1 + (u32)OPS[0](1, 2); }
__attribute__((section(".CRT$XLB"))) void (__stdcall *__xl_b)(void *, u32, void *) = tls_cb;
__attribute__((section(".CRT$XLZ"))) void (__stdcall *__xl_z)(void *, u32, void *) = 0;
const struct { uptr a, b, c, d; u32 e, f; } _tls_used = { (uptr)&_tls_start, (uptr)&_tls_end, (uptr)&_tls_index, (uptr)(&__xl_a + 1), 0, 0 };
void mainCRTStartup(void) {
  u32 h = 2166136261u;
  for (const char *p = SECRET; *p; p++) h = (h ^ (unsigned char)*p) * 16777619u;
  h += (u32)OPS[1](6, 7) + g_tls_hits;
  char b[16]; int n = 0;
  for (int i = 7; i >= 0; i--) b[n++] = "0123456789abcdef"[(h >> (i * 4)) & 15];
  b[n++] = '\n';
  out(MSG_TLS, 4); out(b, n);
  ExitProcess(0);
}
#ifdef SLB_CFG
// 加载配置（正常由 CRT 提供）：链接器把 CFG 函数表等填进 __guard_* 符号
typedef unsigned short u16;
extern char __guard_fids_table[], __guard_fids_count[], __guard_flags[], __guard_iat_table[], __guard_iat_count[], __guard_longjmp_table[], __guard_longjmp_count[];
static void cfg_check(void) {}
__attribute__((section(".00cfg"))) void (*const __guard_check_icall_fptr)(void) = cfg_check;
__attribute__((section(".00cfg"))) void (*const __guard_dispatch_icall_fptr)(void) = cfg_check;
const struct { u32 size, ts; u16 maj, min; u32 gfc, gfs, cst; u64 a[6]; u32 phf; u16 csd, dlf; u64 edit, cookie, seh, sehn, chk, disp, fids, nfids; u32 gflags; unsigned char ci[12]; u64 iat, niat, lj, nlj; } _load_config_used = {
  sizeof(_load_config_used), 0, 0, 0, 0, 0, 0, {0}, 0, 0, 0, 0, 0, 0, 0, (u64)&__guard_check_icall_fptr, (u64)&__guard_dispatch_icall_fptr, (u64)__guard_fids_table, (u64)__guard_fids_count, 0x500 /* CF_INSTRUMENTED | FUNCTION_TABLE_PRESENT */, {0}, (u64)__guard_iat_table, (u64)__guard_iat_count, (u64)__guard_longjmp_table, (u64)__guard_longjmp_count };
#endif
