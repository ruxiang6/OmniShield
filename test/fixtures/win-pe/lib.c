// Windows DLL 样本：导出函数 + DllMain + .rdata 字符串
typedef unsigned int u32;
static const char KEY[] = "WIN-DLL-SECRET-KEY-77";
static u32 g_init;
__declspec(dllexport) u32 slb_dll_hash(const char *s) { u32 h = 2166136261u ^ g_init; for (; *s; s++) h = (h ^ (unsigned char)*s) * 16777619u; for (const char *p = KEY; *p; p++) h += (unsigned char)*p; return h; }
int __stdcall _DllMainCRTStartup(void *h, u32 reason, void *r) { if (reason == 1) g_init = 0x5a5a; return 1; }
