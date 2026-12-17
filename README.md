<div align="center">

# OmniShield

**开源的全平台应用加固工具 —— 安卓 / iOS / 鸿蒙 / H5 与小程序 / Windows · macOS · Linux**

一套引擎覆盖移动端、Web 与桌面端：免源码安装包加固 + 源码加固 + **LLVM 编译器级混淆** + 运行时防护 + 风控后端，支持服务器私有化部署与本地客户端两种用法。

[English](#english) · [**使用手册**](docs/使用手册.md) · [快速开始](#快速开始) · [能力一览](#能力一览) · [LLVM 混淆（⭐商业版）](#llvm-编译器级混淆商业版) · [部署](deploy/README.md) · [CI 接入](docs/CI接入.md) · [架构](docs/架构说明.md) · [待办](docs/待办清单.md)

> **版本说明（2026-12-17 起）**：OmniShield 开源版提供基础加固。下列核心能力改为**商业版**，开源仓库里对应模块是占位实现：接口不变，调用时会明确提示「商业版能力」，不会静默失效。
> - 安卓：原生防护核心（防内存 dump、原生层反调试 / 注入 / Hook 检测）、函数抽取、DEX 虚拟化（VMP）、Java2C、DEX 控制流平坦化、SO 加壳 / 防盗用 / 防 Hook、SO 虚拟化。
> - iOS / 桌面 / 安卓：Mach-O / ELF / PE 函数虚拟化；Linux ELF 加壳。
> - C / C++ / ObjC / Swift：LLVM 编译器级混淆（`omni-clang` / `omni-swiftc` 在开源版里照常编译，但不做混淆）。
> - 鸿蒙：安装包模式改包加固（.abc 字节码混淆、SO 虚拟化）。
> - H5 / 小程序：JS 代码虚拟化（JSVMP）；H5 资源加密（页面与本地 JS / CSS 加密进加载页，含安卓混合应用的内嵌 H5）。
>
> 开源版照常可用的有：
> - 安卓：DEX 加密加壳、字符串加密、运行时防护、重签名、隐私合规检测；
> - iOS：防护库注入与源码混淆；
> - 鸿蒙：ArkTS 源码加固、安装包检测与重签名；
> - H5 / 小程序：混淆；
> - 桌面：Electron 加固；
> - 风控后端与平台官方设备证明校验。
>
> 下文带 ⭐ 的为商业版能力。`node test/oss-smoke.mjs` 可验证开源版的基础加固与降级提示。
>
> 商业版 = 本仓库 + 闭源核心包（私有，随商业授权提供）：闭源包按路径覆盖本仓库的占位模块，`node apply.mjs <本仓库目录>` 合并、`--restore` 还原；商业版运行需要授权文件（见使用手册「商业授权」）。

![License](https://img.shields.io/badge/license-AGPL--3.0-blue) ![Node](https://img.shields.io/badge/node-%3E%3D20-green) ![Platforms](https://img.shields.io/badge/targets-Android%20%7C%20iOS%20%7C%20HarmonyOS%20%7C%20Web%20%7C%20Desktop-orange) ![LLVM](https://img.shields.io/badge/LLVM-IR%20obfuscation-blueviolet)

</div>

---

## 为什么做 OmniShield

商业加固平台（按年收费、闭源、只能上传到厂商服务器）和开源工具（各管一块：JS 混淆、LLVM 混淆、单一平台加壳）之间缺一个**可以私有化部署、覆盖全端、源码可审计**的方案。OmniShield 把这些能力放进同一个引擎：

- **一个入口，五个方向**：先选方向，再拖入安装包或工程；同一套策略文件、报告格式和风控后端。
- **免源码优先**：APK / AAB / AAR / IPA / ELF / PE / Mach-O 直接加固；有源码时再叠加源码级保护。
- **支持 LLVM 编译器级混淆**（与 OLLVM 同类）：C / C++ / Objective-C / Swift 在 LLVM IR 上做指令替换、基本块分裂、虚假控制流、控制流间接化；**不需要自建 LLVM、不装编译器插件**，直接包装苹果 clang、安卓 NDK clang、鸿蒙 OHOS clang。鸿蒙工程加固时自动接入，一键选择「全部混淆 / 只混淆关键函数 / 关闭」。
- **可验证**：每次加固自动复检（还原比对、校验通过、明文消失），并给出 HTML 报告；仓库附带端到端测试。
- **私有化**：安装包和密钥不离开你的服务器或电脑。

## 能力一览

| 方向 | 免源码（安装包） | 源码 | 运行时防护 |
|---|---|---|---|
| **安卓** APK / AAB / SDK | DEX 整体加密加壳（密钥绑定签名证书）、字符串加密、⭐函数抽取、⭐**DEX 虚拟化（VMP）**、⭐**Java2C**、⭐控制流平坦化、⭐SO 加壳 / 防盗用 / 防 Hook、⭐**SO 虚拟化（arm64，含 NEON 向量指令）**、全文件完整性、数据库与配置透明加密、多渠道 | NDK C/C++ 源码混淆、**LLVM 编译器级混淆**（omni-clang） | 调试 / 注入 / Frida / Root / 模拟器 / 云手机 / 多开 / 代理 / 投屏 / 无障碍滥用 / 远控 / 修改器 / 虚拟定位 / 界面劫持 |
| **iOS** IPA / 源码 | 注入防护动态库 + 重签名 | OC / Swift / C 字符串加密、平坦化、虚假控制流、符号混淆；⭐**LLVM 编译器级混淆**（omni-clang / omni-swiftc） | 越狱 / 调试 / 注入 / Hook / 方法交换 / 代理 / 截屏录屏 / 重签名 / 完整性 |
| **鸿蒙 NEXT** | HAP 安全检测、**隐私合规评估**与重签名（遵守华为规则：不加壳、不改 .abc） | ArkTS 源到源混淆（字符串加密、深度平坦化、虚假控制流、成员改名、密钥白盒化）、C/C++ 源码混淆 + ⭐**LLVM 编译器级混淆**（自动接入）、NAPI 接口名混淆与桥接层 hook 检测、服务卡片 / 元服务、首选项 / 数据库 / rawfile 加密、证书固定、崩溃堆栈还原；**DevEco 构建插件**（打包时自动加固） | 调试 / 注入 / Root / 模拟器 / 代理 / VPN / 投屏 / 无障碍 / 分身 / 完整性 / 变速 |
| **H5 / 小程序** | — | ⭐**JS 虚拟化（JSVMP）**、JS 平坦化、字符串加密、伪代码、防调试、域名绑定、多态 | 禁止控制台、反调试 |
| **桌面** | Electron 安装包；⭐**Linux ELF / Windows PE（x64 / x86）加壳**（代码段加密 + 加载桩 + 反调试 + 完整性）；**macOS Mach-O** 注入防护；⭐**函数虚拟化**（arm64 / x86_64，Linux / Windows / macOS） | Electron JS 深度混淆 + 主进程加壳 | 反调试、反注入、代码与资源完整性 |

另有**安全组件包**（`shield kit`）：AES / SM4 密钥白盒、交易签名（白盒 CMAC）、四端安全键盘、鸿蒙国密 SDK、[动态模块（热更新）签名校验](docs/动态模块签名.md)（iOS / 安卓，防篡改 + 防回滚）；以及**风控后端**：风险上报（ECDSA 签名响应）、策略实时下发、设备吊销、控制台。

## LLVM 编译器级混淆（⭐商业版）

`bin/omni-clang` / `bin/omni-clang++`（C / C++ / Objective-C）与 `bin/omni-swiftc`（Swift）包一层系统编译器：源码 → `clang -emit-llvm` → 在 **LLVM IR** 上改写 → 同一个编译器只做代码生成。不需要自己编译 LLVM，也不用装编译器插件。

| 变换 | 说明 |
|---|---|
| 指令替换 | 整数 add / sub / xor / and / or 换成等价的混合布尔-算术（MBA）表达式 |
| 基本块分裂 | 长基本块切成多段 |
| 虚假控制流 | 不透明谓词 + 永不执行的垃圾块 |
| 控制流间接化 | 分支改为经函数私有跳转表的 `indirectbr` |

| 平台 | 用法 |
|---|---|
| **鸿蒙 NEXT** | 源码加固 / DevEco 构建插件**自动接入**（OHOS clang）：命令行 `--native-obf all\|key\|off --key-funcs SignOrder,Crypto::Encrypt,*Sign*`，客户端与插件 `config.json` 有同样的一键选项；后端出错自动退回源码级变换 |
| iOS（Xcode） | **Xcode 插件一键接入**（右键工程 SLBShieldConnect），Release / Archive 自动对 Swift（整模块）、ObjC、C / C++ 混淆并加密字符串 |
| 安卓 NDK / CMake / Makefile | `CC=…/bin/omni-clang CXX=…/bin/omni-clang++`，或设为 CMake 编译器启动器（`CMAKE_C_COMPILER_LAUNCHER`） |

一键选项：**全部混淆**（最强；开启控制流间接化时原生代码运行约慢 1～2 倍，会明确提示）、**只混淆关键函数**（函数名 / 类名::方法名 / 通配，C++ 改编名自动匹配，其余保持原性能）、**关闭**。

实测：Lua 5.4、SQLite 3.46 全量编译后运行一致（SQLite 间接跳转 293 → 4639）；Swift 综合样本随机混淆 5 次一致；鸿蒙 NAPI 模块 .so 间接跳转 68 → 161、条件分支 611 → 1468、指令 7320 → 23199，设备上调用结果与原版逐字一致。详见 [docs/编译器级混淆.md](docs/编译器级混淆.md)。

## 快速开始

### 本地客户端（推荐个人使用）

从 [Releases](../../releases) 下载：macOS（Apple 芯片 / Intel）`.dmg`，Windows（64 / 32 位）安装包。打开 → 勾选方向 → 拖入文件 → 下载加固包。详见 [deploy/client](deploy/client/README.md)。

### 鸿蒙 DevEco 插件（鸿蒙团队推荐）

DevEco → 设置 → 插件 → 从磁盘安装 `SLB-Shield-DevEco插件-版本.zip` → 顶部菜单「SLB-Shield → 接入当前工程」→ 照常构建 release 包即为加固版；「加固设置」图形化调整全部能力（原生代码混淆：全部 / 只混淆关键函数 / 关闭）。插件自带引擎，编译：`sh platforms/harmony/deveco-plugin/build.sh`。图文步骤见 [使用手册](docs/使用手册.md#二鸿蒙-deveco-插件推荐)。

### iOS Xcode 插件（iOS 团队推荐）

Xcode → File → Add Package Dependencies… → Add Local… 选 `xcode-plugin/`（或下载的插件包）→ 右键工程 →「SLBShieldConnect」→ 之后 Product → Archive 即加固版：Swift / ObjC / C 编译器级混淆 + 字符串加密 + 运行时防护，Debug 不受影响。命令行：`node xcode-plugin/install.mjs <工程目录>`。见 [使用手册](docs/使用手册.md#三ios-xcode-插件)。

### 安卓 Android Studio 插件 / Gradle 插件（安卓团队推荐）

Android Studio → Settings → Plugins → Install Plugin from Disk… 选 `SLB-Shield-AndroidStudio插件-版本.zip`（`sh android-plugin/studio/build.sh` 编译）→ 顶部菜单「SLB-Shield → 接入当前工程」，图形化设置页调整全部能力。不装 IDE 插件或在 CI 里：`node android-plugin/install.mjs <工程根目录>`（下载的插件包里可以双击「安装到安卓工程」）→ Android Studio Sync → 之后「Generate Signed Bundle / APK」或 `assembleRelease` / `bundleRelease` 产出的就是加固版，加固内容同客户端 APK / AAB 加固，用工程自己的 release 证书签名，debug 不受影响。见 [使用手册](docs/使用手册.md#四安卓-android-studio-插件推荐-gradle-插件)。

### 服务器（团队 / CI）

```bash
openssl rand -base64 32 > deploy/server/master.key && chmod 600 deploy/server/master.key   # 数据加密主密钥（首次）
docker compose -f deploy/server/docker-compose.yml up -d
```

打开 `https://你的域名/tool`（图文引导 `https://你的域名/guide/`），或用接口接入 CI。详见 [deploy/server](deploy/server/README.md)。

### 命令行

```bash
npm install
node shield.mjs doctor                                   # 检查各方向需要的工具
node shield.mjs                                          # 菜单：选方向 → 拖入路径
node shield.mjs harden app-release.apk --target android  # 直接加固
node shield.mjs harden MyApp.ipa --target ios
node shield.mjs harden ./server-bin --target desktop     # Linux ELF / Windows PE / macOS Mach-O
node shield.mjs harden ./MyHarmonyApp --native-obf key --key-funcs 'SignOrder,*Encrypt*'  # 鸿蒙工程 + LLVM 只混淆关键函数
CC=$PWD/bin/omni-clang CXX=$PWD/bin/omni-clang++ make    # 任意 C/C++ 工程接入 LLVM 编译器级混淆
```

策略：默认 `policy.json`，用 `--policy 你的策略.json` 深合并覆盖（检测项处置、虚拟化范围、风控服务器地址等）。

## 适用场景

- 金融 / 政务 / 医疗 App 上架前的加固与等保、行业检测（防反编译、防二次打包、防调试注入、数据加密）
- 企业内部私有化加固平台，接入 CI 自动出加固包
- SDK 厂商保护 AAR / JAR / SO，并限制只给授权宿主使用
- 游戏与工具类 App 防修改器、防外挂注入
- 桌面客户端（Electron / 原生）防破解、防篡改
- 安全研究与教学：可审计的加壳、虚拟化、混淆实现

## 实测

- 安卓：NewPipe、KeePassDX 等开源应用加固后在 Android 10 / 13 运行正常；控制流平坦化后系统 dex2oat 全量校验 0 失败；DEX 虚拟化 / Java2C 结果与 JVM 逐字一致；SO 虚拟化 666 个函数（含静态 libc++）结果一致
- 鸿蒙：自检工程 26 项在 API 10 – 22 共 13 个版本加固前后一致；NAPI 模块经源码级 + LLVM 编译器级混淆后设备运行一致，GOT / inline / 代码段 hook 检测命中
- LLVM 编译器级混淆：Lua 5.4、SQLite 3.46 全量编译运行一致；Swift 综合样本随机 5 次一致
- 桌面：Linux ELF / Windows PE 静态复检通过；macOS arm64 与 Rosetta x86_64 运行一致，注入 / 篡改 / 调试全部拦截；x86_64 函数虚拟化后 Lua 全部 680 个函数、SQLite 全部 2139 个函数输出与原版一致

回归测试在 `test/`（部分需要模拟器 / 设备，见各文件开头说明）。

## 限制

如实说明，见 [docs/待办清单.md](docs/待办清单.md)：安卓 SO 虚拟化只支持 arm64，桌面函数虚拟化支持 arm64 / x86_64（不含 AVX / x87），Linux / Windows 上的虚拟化目前只做了静态校验；Windows 不支持 ARM64 PE；Xcode 逐文件编译的 Swift 不经 LLVM 层（需用 omni-swiftc 整模块构建），开启控制流间接化时原生代码有性能代价；鸿蒙按华为规则不做加壳与虚拟机；root / 管理员权限下的外部内存读写无法从应用内完全阻止。**任何加固都只是提高逆向成本，不能替代服务端校验。**

## 参与贡献

欢迎提 Issue 和 Pull Request：修 Bug、补平台、加检测项、完善文档都可以。请先看 [CONTRIBUTING.md](CONTRIBUTING.md)。安全问题请按 [SECURITY.md](SECURITY.md) 私下报告。

## 许可协议

[GNU AGPL-3.0](LICENSE)：

- ✅ 可以自由使用、学习、修改、分发，包括商业使用。
- ✅ 可以私有化部署给自己公司用。
- ⚠️ 分发修改后的版本，或把修改后的版本作为网络服务（如在线加固平台）提供给他人，**必须以 AGPL-3.0 公开完整源码**，并保留版权与许可声明。
- ⚠️ 不提供任何担保。

需要闭源集成或商业授权，请通过 Issue 联系。

**合法使用声明**：本项目用于保护你**有权处理**的应用。请勿用于加固恶意软件、规避安全检测或侵犯他人权益；使用者自行承担由此产生的法律责任。

---

<a id="english"></a>

## English

**OmniShield** is an open-source, all-platform application hardening toolkit: **Android, iOS, HarmonyOS NEXT, H5 / mini-programs, and desktop (Windows, macOS, Linux)** — one engine, one policy format, one risk-control backend, deployable on your own server or used as a local desktop client.

- **No source needed**: harden APK / AAB / AAR / IPA / ELF / PE / Mach-O directly; add source-level protection when you have the code.
**Editions (since 2026-12-17):** items marked ⭐ are commercial-edition capabilities. In this open-source repository their modules are stubs with the same interface that report "commercial edition" instead of silently doing nothing. These are the native protection core, method extraction, DEX VMP / Java2C / CFF, SO packing & virtualization, Mach-O / ELF / PE function virtualization, LLVM IR obfuscation, HarmonyOS package-mode modification and JSVMP and H5 resource encryption. Run `node test/oss-smoke.mjs` to check the open-source edition. CI integration (GitHub Actions / GitLab CI / Jenkins templates and the zero-dependency `ci/shield-ci.mjs` client): see `docs/CI接入.md`. The commercial edition is this repository plus a private core package (provided with a commercial license) that overlays the stubs by path (`node apply.mjs <repo dir>`, `--restore` to revert); it requires a license file.

- ⭐ **LLVM IR obfuscation (OLLVM-style)**: `omni-clang` / `omni-clang++` / `omni-swiftc` wrap the stock compiler (Apple clang, Android NDK clang, HarmonyOS OHOS clang) — instruction substitution (MBA), basic-block splitting, bogus control flow and indirect branching on LLVM IR, **no custom LLVM build, no compiler plugin**. Auto-enabled for HarmonyOS native modules with one-click modes: obfuscate everything (with a clear performance warning) / only key functions (C++ mangled names matched automatically) / off.
- **Android**: DEX encryption & packing bound to the signing certificate, string encryption, method extraction, **DEX virtualization (VMP)**, **Java2C**, control-flow flattening, SO packing / anti-theft / anti-hook, **arm64 SO virtualization (incl. NEON SIMD)**, full-file integrity, transparent SQLite & SharedPreferences encryption, multi-channel builds.
- **iOS / macOS**: guard dylib injection + re-signing; ObjC / Swift / C source obfuscation; jailbreak, debugger, injection, hook, swizzle, re-sign and integrity checks.
- **HarmonyOS NEXT**: ArkTS source-to-source obfuscation, C/C++ source + LLVM IR obfuscation, NAPI interface renaming and bridge-layer hook detection, privacy-compliance scanning, DevEco build plugin, data encryption, certificate pinning, crash-stack restoration — fully compliant with Huawei's rules (no packing, no .abc rewriting).
- **H5 / mini-programs**: JS virtualization (JSVMP, no eval), control-flow flattening, string encryption, anti-debug, domain lock.
- **Desktop**: Electron hardening; Linux ELF and Windows PE (x64 / x86) packing with anti-debug and integrity; macOS Mach-O guard injection; arm64 / x86_64 function virtualization.
- **Hot-update module signing**: ECDSA-signed manifests verified by the iOS / Android SDK (tamper, bundle binding, expiry and anti-rollback checks).
- **Verifiable**: every build is self-checked (round-trip decryption, verifier passes, plaintext gone) and produces an HTML report.

User manual (Chinese, with screenshots): [docs/使用手册.md](docs/使用手册.md). HarmonyOS teams can install the DevEco Studio IDE plugin (menu “SLB-Shield”, one-click project hook-up, graphical settings incl. LLVM obfuscation mode: all / key functions only / off).

Quick start: `npm install && node shield.mjs doctor && node shield.mjs harden app.apk --target android`. Server: `openssl rand -base64 32 > deploy/server/master.key && docker compose -f deploy/server/docker-compose.yml up -d` (the master key encrypts server keys, config and build records at rest; keep it apart from the data volume). Desktop client: see Releases (macOS arm64/x64, Windows x64/ia32).

License: **AGPL-3.0** — free to use and modify (including commercially); if you distribute a modified version or offer it as a network service, you must publish its full source under AGPL-3.0. Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Use it only on applications you are authorized to protect.
