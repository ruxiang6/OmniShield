# SLB-Shield DevEco Studio 插件（IDE 插件）

在 DevEco Studio 里一键接入鸿蒙加固：装好后顶部出现 **SLB-Shield** 菜单，工程接入一次，之后照常构建 release 包就是加固版；全部加固能力在图形化设置页里调整。插件**自带加固引擎与构建插件**，不需要另装 OmniShield。

图文步骤见 [使用手册](../../../docs/使用手册.md#二鸿蒙-deveco-插件推荐)（或插件菜单「SLB-Shield → 使用引导」）。

## 安装

1. DevEco Studio → 设置 → 插件 → ⚙ → **从磁盘安装插件…** → 选 `SLB-Shield-DevEco插件-<版本>.zip`（不要解压）。
2. 重启 DevEco。「插件 → 已安装」里出现 **SLB-Shield 加固**。

## 功能

| 入口 | 作用 |
|---|---|
| 打开未接入的鸿蒙工程 | 右下角提示「一键接入 / 不再提示」 |
| SLB-Shield → 接入当前工程 | 把构建插件与引擎装进工程（`slbshield/` + `hvigorfile.ts` 一行），并打开设置页 |
| SLB-Shield → 加固设置…（设置 → 工具 → SLB-Shield 加固） | 图形化设置：构建时机、ArkTS 源码加固各项、原生代码 LLVM 混淆（全部 / 关键函数 / 关闭）、NAPI 防护、15 项运行时检测的处置、数据保护、合规检测、风控服务器、签名指纹；写入 `slbshield/config.json` 与 `slbshield/policy.json` |
| SLB-Shield → 立即加固当前工程 | 不构建，直接加固到副本目录；项目视图右键 .hap / .hsp / .app 做安全检测与重签名 |
| SLB-Shield → 打开最近的加固报告 | `slbshield/reports/` 里最新的 HTML 报告 |
| SLB-Shield → 从当前工程移除加固 | 还原 `hvigorfile.ts`，构建记录保留 |
| SLB-Shield → 使用引导 | 打开插件自带的图文引导 |
| 插件升级后打开已接入的工程 | 提示「更新加固引擎」（菜单项同名），设置保留 |
| 高级：指定外部引擎路径… | 使用本机另装的 OmniShield（一般不需要） |

无界面命令（CI / 自检）：

- `devecostudio omnishield [--shield shield.mjs] <工程 | 安装包> [harden 参数]`：在 DevEco 进程里加固，退出码即结果（不给 `--shield` 用插件自带引擎）。
- `devecostudio slbshield-selftest <鸿蒙工程>`：接入 → 设置页读默认值 → 修改并应用 → 核对写入的配置 → 回读 → 空关键函数拒绝保存 → 移除，逐项打印结果。

## 编译

```sh
sh build.sh     # 用 DevEco 自带 JDK 与平台 jar 编译，不需要 Gradle
# → out/omnishield-deveco.jar（只有插件外壳）
# → out/SLB-Shield-DevEco插件-<版本>.zip（完整安装包：插件 + bundle/（构建插件 + 加固引擎 + 使用引导））
```

`build.sh` 会调用 `hvigor-plugin/pack.mjs` 打构建插件包并放进 `bundle/`，引导页取自 `server/guide/`。客户端 / 服务器工具页的「下载 DevEco IDE 插件」提供的就是这个 zip（服务器上没有 DevEco 时需预先在装有 DevEco 的电脑上编译好）。

## 验证（DevEco Studio 6.0.2，构建号 243）

- `node test/deveco-plugin.mjs`：隔离的 DevEco 实例加载插件、菜单已注册、在 DevEco 进程里加固成功。
- `devecostudio slbshield-selftest`：设置页 10 项全过。
- 设置页保存的选项在 release 构建时生效（实测：只混淆关键函数 SignOrder → LLVM 只处理 1 个函数；关闭平坦化 → 平坦化 0 段）。
- 图形界面：插件列表、SLB-Shield 菜单、接入提示、设置页、接入后 release 构建日志均已在真实 DevEco 中确认（见使用手册截图）。
