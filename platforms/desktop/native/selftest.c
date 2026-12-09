/* 原生核心自测（在 mac 上把要发布的同一份 core.c 编成测试程序）：路径推导 + 代码段哈希解析，任何一项不过加固即失败 */
#include "core.c"

static int fails = 0;
static void chk(const char *name, int ok) {
  printf("%s %s\n", ok ? "OK" : "FAIL", name);
  if (!ok) fails++;
}
static int same(const char *e0, const char *m0, int mode, int fold) {
  char e[4096], m[4096], a[4096], b[4096];
  strcpy(e, e0);
  strcpy(m, m0);
  res_paths(e, m, mode, fold, a, b);
  return a[0] && strcmp(a, b) == 0;
}

int main(int argc, char **argv) {
  /* Windows：Node 用 \\?\ 前缀加载 .node（本次 D06 误报的根因）、盘符大小写不同 */
  chk("win: \\\\?\\ 前缀 + 盘符大小写", same("C:\\Users\\Admin\\AppData\\Local\\Programs\\DemoApp\\DemoApp.exe",
                                         "\\\\?\\c:\\Users\\Admin\\AppData\\Local\\Programs\\DemoApp\\resources\\app.asar.unpacked\\out\\main\\_shield\\x.win32-x64.node", 0, 1));
  chk("win: 普通路径（含空格）", same("D:\\Program Files\\DemoApp\\DemoApp.exe", "D:\\Program Files\\DemoApp\\resources\\app.asar.unpacked\\out\\main\\_shield\\x.win32-ia32.node", 0, 1));
  chk("win: 网络共享 \\\\?\\UNC\\", same("\\\\server\\share\\SLB\\DemoApp.exe", "\\\\?\\UNC\\server\\share\\SLB\\resources\\app.asar.unpacked\\out\\main\\_shield\\x.win32-x64.node", 0, 1));
  chk("win: 中文目录", same("C:\\软件\\DemoApp\\DemoApp.exe", "\\\\?\\C:\\软件\\DemoApp\\resources\\app.asar.unpacked\\out\\main\\_shield\\x.win32-x64.node", 0, 1));
  chk("win: 模块被挪到别处 → 必须不一致", !same("C:\\A\\DemoApp.exe", "\\\\?\\C:\\B\\resources\\app.asar.unpacked\\out\\main\\_shield\\x.node", 0, 1));
  /* Linux：AppImage 挂载目录、deb 安装目录 */
  chk("linux: AppImage", same("/tmp/.mount_SLB-AgXyZ/demoapp", "/tmp/.mount_SLB-AgXyZ/resources/app.asar.unpacked/out/main/_shield/x.linux-x64.node", 0, 0));
  chk("linux: deb", same("/opt/DemoApp/demoapp", "/opt/DemoApp/resources/app.asar.unpacked/out/main/_shield/x.linux-arm64.node", 0, 0));
  chk("linux: 大小写敏感 → 不同目录必须不一致", !same("/opt/DemoApp/demoapp", "/opt/demoapp/resources/app.asar.unpacked/out/main/_shield/x.node", 0, 0));
  /* macOS：主进程与 Helper（utilityProcess）进程 */
  chk("mac: 主进程", same("/Applications/DemoApp.app/Contents/MacOS/DemoApp", "/Applications/DemoApp.app/Contents/Resources/app.asar.unpacked/out/main/_shield/x.darwin-arm64.node", 1, 0));
  chk("mac: Helper 进程", same("/Applications/DemoApp.app/Contents/Frameworks/DemoApp Helper.app/Contents/MacOS/DemoApp Helper",
                              "/Applications/DemoApp.app/Contents/Resources/app.asar.unpacked/out/main/_shield/x.darwin-arm64.node", 1, 0));
  /* 代码段哈希：逐个解析传入的 .node（PE / ELF / Mach-O），打印给构建脚本与 Node 端结果比对 */
  for (int i = 1; i < argc; i++) {
    uint8_t h[32];
    strncpy(mod_path, argv[i], sizeof(mod_path) - 1);
    code_hash(h);
    printf("HASH %s ", argv[i]);
    for (int j = 0; j < 32; j++) printf("%02x", h[j]);
    printf("\n");
  }
  return fails ? 1 : 0;
}
