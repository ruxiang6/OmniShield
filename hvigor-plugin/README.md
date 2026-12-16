# SLB-Shield 鸿蒙构建插件

装进鸿蒙工程后，在 DevEco Studio 里照常构建 **release** 包，得到的就是加固版。不用另开工具，不改动你的源码。

> **推荐优先使用 DevEco IDE 插件**（`SLB-Shield-DevEco插件-版本.zip`，设置 → 插件 → 从磁盘安装）：它自带本构建插件，出现在 DevEco 插件列表里，有「SLB-Shield」菜单一键接入与**图形化设置页**，不用手改 JSON。本独立包适合 CI 机器等不方便装 IDE 插件的场景，效果相同。本构建插件装在每个工程里，**不会**出现在 DevEco「插件」列表中。
>
> 图文步骤：[使用手册](../docs/使用手册.md#6-不装-ide-插件的方式独立构建插件包)

## 安装（一次）

1. 解压插件包。
2. 双击 **「安装到鸿蒙工程（Mac双击）」**（Windows 双击 **「安装到鸿蒙工程（Windows双击）」**），选择鸿蒙工程根目录（含 `hvigorfile.ts`、`AppScope` 的那一层）。
   - macOS 首次打开若提示无法验证开发者：右键 → 打开。
   - 也可以用命令行：`node install.mjs <工程根目录>`（DevEco 自带的 node 即可）。
3. 安装完成后，工程里多了一个 `slbshield/` 文件夹，根目录 `hvigorfile.ts` 多了一行插件（原文件备份为 `hvigorfile.ts.slbshield.bak`）。

## 使用

- DevEco Studio：Build → Build Hap(s) / APP(s)，构建模式选 **release**。构建日志里出现 `[SLB-Shield] 加固完成` 与「模块 xxx：…已替换为加固版并逐个核对一致」即成功，`build/<产品>/outputs` 里的 HAP / HSP 与 `.app` 已是加固版（多产品、签名配置、HSP 共享包都支持）。
- 命令行 / CI：`hvigorw assembleHap -p buildMode=release` 或 `hvigorw assembleApp`，同样自动加固。
- 运行 / 调试（debug 构建）不加固，开发时不变慢。
- 加固在临时目录里对整个工程进行，你的源码文件不会被改动；构建结束（成功或失败）都会删除临时目录。
- 每个安装包替换后都会核对：本次构建输出的安装包必须与加固产物逐字节一致，任何一个没能替换都会让构建失败，不会悄悄输出未加固的包。

## 配置

`slbshield/config.json`：

| 项 | 默认 | 说明 |
|---|---|---|
| `enable` | `true` | 关掉即不加固 |
| `buildModes` | `["release"]` | 哪些构建模式加固 |
| `policy` | `policy.json` | 加固策略文件（放在 `slbshield/` 下，可选；不放则用默认策略） |
| `failOnError` | `true` | 加固失败时让构建失败；`false` 则输出原包并警告 |
| `keepWork` | `false` | 保留临时加固目录（含源码副本），只在排查问题时打开 |
| `nativeObfuscation` | `all` | 原生代码（C/C++）LLVM 编译器级混淆：`all` 全部混淆（最强，原生代码运行约慢 1～2 倍）/ `key` 只混淆 `keyFunctions` 列出的函数（其余保持原性能）/ `off` 关闭 |
| `keyFunctions` | `[]` | `nativeObfuscation` 为 `key` 时的关键函数：函数名、`类名::方法名`，可用 `*` 通配，如 `["SignOrder", "Crypto::Encrypt", "*Sign*"]` |

- 报告：`slbshield/reports/`（每次构建一份 HTML）。
- 构建记录：`slbshield/records/`（含混淆映射，请保存好、不要外传；每次 release 构建一份，约数百 KB 到数 MB，已发布版本的记录要保留，没发布的可以删）。线上崩溃时还原堆栈：`node slbshield/restack.mjs <构建号> <堆栈文件>`（构建号见报告或日志里的 `build=`）。
- 更新插件：重新运行安装脚本（`config.json` / `policy.json` 保留），然后重启 DevEco Studio（或执行 `hvigorw --stop-daemon`），让常驻的构建进程加载新插件。

## 移除

双击 **「从鸿蒙工程移除」**，或 `node install.mjs <工程根目录> --remove`：还原 `hvigorfile.ts`，删除插件与引擎，构建记录保留。

## 说明

- 加固内容与「加固工具」的鸿蒙源码加固完全相同（字符串加密、控制流平坦化、深度混淆、密钥白盒化、运行时防护等），遵守华为应用市场规则：不加壳、不改字节码、不使用第三方虚拟机。
- 每次 release 构建会多花一次编译的时间（加固后要重新编译验证）。
