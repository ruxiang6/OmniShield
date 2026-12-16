# SLB-Shield Xcode 插件

在 Xcode 里右键工程一键接入，之后 **Product → Archive**（或任何 Release 构建）得到的就是加固版；Debug 运行调试不受影响，源码不改动。

- **编译器级混淆（LLVM IR）**：Swift（Release 整模块编译）、Objective-C、C / C++——指令替换、基本块分裂、虚假控制流、控制流间接化
- **字符串加密**：字符串加密存放，App 加载时最先运行的构造函数原地解密（ObjC 运行库直接读取的类名 / 方法名等自动保留）
- **运行时防护**：越狱、调试器、注入、Hook、方法交换、重签名、代理、截屏录屏等检测，处置按 `slbshield/policy.json`

图文步骤见 [使用手册](../docs/使用手册.md#三ios-xcode-插件)（或客户端 / 服务器的「使用引导」）。

## 使用

1. 解压插件包（放在长期保留的位置）。
2. Xcode → File → Add Package Dependencies… → 左下角 **Add Local…** → 选本目录 → Add Package。
3. 项目导航栏右键工程 → **SLBShieldConnect** → Run → Allow Command to Change Files。
4. Product → Archive。构建日志里有「omni-swiftc：已混淆 Swift 模块…」「SLB-Shield：已生成运行时防护库…」即生效。
5. 移除：右键工程 → **SLBShieldRemove**。

不用 Xcode 包插件时：`node install.mjs <工程目录>`（`--remove` 移除），或本地客户端「iOS Xcode 插件」卡片填目录接入，效果相同。

要求：Xcode 14 及以上；构建机需要 Node.js 20+（`brew install node`；找不到 node 时本次构建不加固并在日志里提示）。

## 配置（工程目录 slbshield/config.json）

| 项 | 默认 | 说明 |
|---|---|---|
| `enable` | `true` | 临时关掉加固 |
| `configurations` | `["Release"]` | 加固的构建配置（改后重新执行 SLBShieldConnect） |
| `nativeObfuscation` | `all` | `all` 全部混淆（原生代码运行约慢 1～2 倍）/ `key` 只混淆 `keyFunctions` / `off` 不做控制流混淆 |
| `keyFunctions` | `[]` | Swift `Signer.sign` / `sign`，ObjC / C 函数名，C++ `类名::方法`，可用 `*` |
| `strings` | `true` | 字符串加密 |
| `guard` | `true` | 运行时防护（处置见 `slbshield/policy.json`） |

## 接入改了什么

- 工程目录 `slbshield/`：`engine/`（加固引擎）、`bin/clang`、`bin/swiftc`（编译器包装）、`run.mjs`、`config.json`、`policy.json`；构建时生成 `lib/`（运行时防护静态库，真机 / 模拟器各一份）与 `reports/`。
- `project.pbxproj` 只在 Release 配置里加：工程级 `CC`、`SWIFT_EXEC`、`SWIFT_USE_INTEGRATED_DRIVER = NO`；App 目标 `SLBSHIELD_GUARD_LIB[sdk=…]` 与 `OTHER_LDFLAGS += -force_load $(SLBSHIELD_GUARD_LIB)`；每处带 `SLBSHIELD = YES`。移除时只删这些内容（原有的 OTHER_LDFLAGS 等保留）。

## 验证

`node test/ios-xcode.mjs`（14 项）：普通 Release 构建即加固、模拟器运行结果与原版一致、密钥串 / 防护特征不再明文、调试器附加时加固版退出、Debug 不受影响、关键函数 / 关闭两种配置、已有 OTHER_LDFLAGS 的工程、移除后 pbxproj 逐字节还原。Xcode 26.3 图形界面实测：添加本地包、右键菜单、运行确认、允许修改、接入结果。

## 打包

`node pack.mjs` → `dist/SLB-Shield-Xcode插件-<版本>.zip`（带顶层目录与加固引擎）。
