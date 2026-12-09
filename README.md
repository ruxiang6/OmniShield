<div align="center">

# OmniShield

**开源的全平台应用加固工具 —— 安卓 / iOS / 鸿蒙 / H5 与小程序 / Windows · macOS · Linux**

一套引擎覆盖移动端、Web 与桌面端：免源码安装包加固 + 源码加固 + 运行时防护 + 风控后端，支持服务器私有化部署与本地客户端两种用法。

[English](#english) · [快速开始](#快速开始) · [能力一览](#能力一览) · [部署](deploy/README.md) · [架构](docs/架构说明.md) · [待办](docs/待办清单.md)

![License](https://img.shields.io/badge/license-AGPL--3.0-blue) ![Node](https://img.shields.io/badge/node-%3E%3D20-green) ![Platforms](https://img.shields.io/badge/targets-Android%20%7C%20iOS%20%7C%20HarmonyOS%20%7C%20Web%20%7C%20Desktop-orange)

</div>

---

## 为什么做 OmniShield

商业加固平台（按年收费、闭源、只能上传到厂商服务器）和开源工具（各管一块：JS 混淆、LLVM 混淆、单一平台加壳）之间缺一个**可以私有化部署、覆盖全端、源码可审计**的方案。OmniShield 把这些能力放进同一个引擎：

- **一个入口，五个方向**：先选方向，再拖入安装包或工程；同一套策略文件、报告格式和风控后端。
- **免源码优先**：APK / AAB / AAR / IPA / ELF / PE / Mach-O 直接加固；有源码时再叠加源码级保护。
- **可验证**：每次加固自动复检（还原比对、校验通过、明文消失），并给出 HTML 报告；仓库附带端到端测试。
- **私有化**：安装包和密钥不离开你的服务器或电脑。

## 能力一览

| 方向 | 免源码（安装包） | 源码 | 运行时防护 |
|---|---|---|---|
| **安卓** APK / AAB / SDK | DEX 整体加密加壳（密钥绑定签名证书）、字符串加密、函数抽取、**DEX 虚拟化（VMP）**、**Java2C**、控制流平坦化、SO 加壳 / 防盗用 / 防 Hook、**SO 虚拟化（arm64，含 NEON 向量指令）**、全文件完整性、数据库与配置透明加密、多渠道 | NDK C/C++ 混淆 | 调试 / 注入 / Frida / Root / 模拟器 / 云手机 / 多开 / 代理 / 投屏 / 无障碍滥用 / 远控 / 修改器 / 虚拟定位 / 界面劫持 |
| **iOS** IPA / 源码 | 注入防护动态库 + 重签名 | OC / Swift / C 字符串加密、平坦化、虚假控制流、符号混淆 | 越狱 / 调试 / 注入 / Hook / 方法交换 / 代理 / 截屏录屏 / 重签名 / 完整性 |
| **鸿蒙 NEXT** | HAP 安全检测与重签名（遵守华为规则：不加壳、不改 .abc） | ArkTS 源到源混淆、C/C++ 混淆、首选项 / 数据库 / rawfile 加密、证书固定、崩溃堆栈还原 | 调试 / 注入 / Root / 模拟器 / 代理 / VPN / 投屏 / 无障碍 / 分身 / 完整性 / 变速 |
| **H5 / 小程序** | — | **JS 虚拟化（JSVMP）**、JS 平坦化、字符串加密、伪代码、防调试、域名绑定、多态 | 禁止控制台、反调试 |
| **桌面** | Electron 安装包；**Linux ELF / Windows PE（x64 / x86）加壳**（代码段加密 + 加载桩 + 反调试 + 完整性）；**macOS Mach-O** 注入防护；**函数虚拟化**（arm64 / x86_64，Linux / Windows / macOS） | Electron JS 深度混淆 + 主进程加壳 | 反调试、反注入、代码与资源完整性 |

另有**安全组件包**（`shield kit`）：AES / SM4 密钥白盒、交易签名（白盒 CMAC）、四端安全键盘、鸿蒙国密 SDK、[动态模块（热更新）签名校验](docs/动态模块签名.md)（iOS / 安卓，防篡改 + 防回滚）；以及**风控后端**：风险上报（ECDSA 签名响应）、策略实时下发、设备吊销、控制台。

## 快速开始

### 本地客户端（推荐个人使用）

从 [Releases](../../releases) 下载：macOS（Apple 芯片 / Intel）`.dmg`，Windows（64 / 32 位）安装包。打开 → 勾选方向 → 拖入文件 → 下载加固包。详见 [deploy/client](deploy/client/README.md)。

### 服务器（团队 / CI）

```bash
docker compose -f deploy/server/docker-compose.yml up -d
```

打开 `https://你的域名/tool`，或用接口接入 CI。详见 [deploy/server](deploy/server/README.md)。

### 命令行

```bash
npm install
node shield.mjs doctor                                   # 检查各方向需要的工具
node shield.mjs                                          # 菜单：选方向 → 拖入路径
node shield.mjs harden app-release.apk --target android  # 直接加固
node shield.mjs harden MyApp.ipa --target ios
node shield.mjs harden ./server-bin --target desktop     # Linux ELF / Windows PE / macOS Mach-O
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
- 鸿蒙：自检工程 26 项在 API 10 – 22 共 13 个版本加固前后一致
- 桌面：Linux ELF / Windows PE 静态复检通过；macOS arm64 与 Rosetta x86_64 运行一致，注入 / 篡改 / 调试全部拦截；x86_64 函数虚拟化后 Lua 全部 680 个函数、SQLite 全部 2139 个函数输出与原版一致

回归测试在 `test/`（部分需要模拟器 / 设备，见各文件开头说明）。

## 限制

如实说明，见 [docs/待办清单.md](docs/待办清单.md)：安卓 SO 虚拟化只支持 arm64，桌面函数虚拟化支持 arm64 / x86_64（不含 AVX / x87），Linux / Windows 上的虚拟化目前只做了静态校验；Windows 不支持 ARM64 PE；iOS 编译器级混淆需要自建 LLVM；鸿蒙按华为规则不做加壳与虚拟机；root / 管理员权限下的外部内存读写无法从应用内完全阻止。**任何加固都只是提高逆向成本，不能替代服务端校验。**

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
- **Android**: DEX encryption & packing bound to the signing certificate, string encryption, method extraction, **DEX virtualization (VMP)**, **Java2C**, control-flow flattening, SO packing / anti-theft / anti-hook, **arm64 SO virtualization (incl. NEON SIMD)**, full-file integrity, transparent SQLite & SharedPreferences encryption, multi-channel builds.
- **iOS / macOS**: guard dylib injection + re-signing; ObjC / Swift / C source obfuscation; jailbreak, debugger, injection, hook, swizzle, re-sign and integrity checks.
- **HarmonyOS NEXT**: ArkTS source-to-source obfuscation, C/C++ obfuscation, data encryption, certificate pinning, crash-stack restoration — fully compliant with Huawei's rules (no packing, no .abc rewriting).
- **H5 / mini-programs**: JS virtualization (JSVMP, no eval), control-flow flattening, string encryption, anti-debug, domain lock.
- **Desktop**: Electron hardening; Linux ELF and Windows PE (x64 / x86) packing with anti-debug and integrity; macOS Mach-O guard injection; arm64 / x86_64 function virtualization.
- **Hot-update module signing**: ECDSA-signed manifests verified by the iOS / Android SDK (tamper, bundle binding, expiry and anti-rollback checks).
- **Verifiable**: every build is self-checked (round-trip decryption, verifier passes, plaintext gone) and produces an HTML report.

Quick start: `npm install && node shield.mjs doctor && node shield.mjs harden app.apk --target android`. Server: `docker compose -f deploy/server/docker-compose.yml up -d`. Desktop client: see Releases (macOS arm64/x64, Windows x64/ia32).

License: **AGPL-3.0** — free to use and modify (including commercially); if you distribute a modified version or offer it as a network service, you must publish its full source under AGPL-3.0. Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Use it only on applications you are authorized to protect.
