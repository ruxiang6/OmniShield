# 本地客户端

把安装包或工程拖进窗口就能加固，全程在本机完成，不上传任何文件。

## 1. 支持的系统

| 系统 | 安装包 |
|---|---|
| macOS Apple 芯片（M1 及以后） | `OmniShield-<版本>-arm64.dmg` |
| macOS Intel | `OmniShield-<版本>-x64.dmg` |
| Windows 64 位 | `OmniShield-Setup-<版本>-x64.exe` |
| Windows 32 位 | `OmniShield-Setup-<版本>-ia32.exe` |

从 GitHub Releases 下载对应安装包。macOS 未签名版本首次打开：右键 → 打开（或「系统设置 → 隐私与安全性」里允许）。

## 2. 使用

> 图文版：客户端顶部「使用引导」（第一次打开会提示），或 [docs/使用手册.md](../../docs/使用手册.md)。

1. 打开 OmniShield。
2. 第一步：勾选本次要加固的方向（安卓 / iOS / 鸿蒙 / H5 小程序 / 桌面）。本机缺工具的方向会置灰，并写明缺少什么。
3. 第二步：把安装包（.apk .aab .aar .jar .ipa .hap .exe .dll .dmg 等）或工程 zip 拖进窗口，选加固强度，开始加固。
4. 完成后下载加固包；「最近任务」里可以重新下载。
5. 鸿蒙工程 zip 多一个「原生代码（C/C++）混淆」选项：全部混淆（最强，原生代码运行约慢 1～2 倍，页面会提示）/ 只混淆关键函数（填函数名，其余保持原性能）/ 关闭。
6. iOS 开发团队：页面底部「iOS Xcode 插件」卡片 → 下载 Xcode 插件，解压后在 Xcode「File → Add Package Dependencies… → Add Local…」添加，右键工程 → SLBShieldConnect 接入，之后 Product → Archive 即加固版；也可以直接填工程目录 → 接入工程。
7. 安卓开发团队：页面底部的「安卓」卡片 →「下载 Android Studio 插件（推荐）」。在 Android Studio「Settings → Plugins → Install Plugin from Disk…」安装后，顶部会有 SLB-Shield 菜单与图形化设置页。不装 IDE 插件时，点「下载 Gradle 构建插件」，解压后双击「安装到安卓工程」选工程根目录，在 Android Studio 里 Sync 一次，之后「Generate Signed Bundle / APK」或 assembleRelease 产出的就是加固版，用工程自己的 release 证书签名；也可以直接填工程目录 → 接入工程。
8. 鸿蒙开发团队：页面底部「鸿蒙 DevEco 插件」卡片 →「下载 DevEco IDE 插件（推荐）」，在 DevEco「设置 → 插件 → 从磁盘安装」后，DevEco 里有 SLB-Shield 菜单与图形化设置页；也可以下载独立构建插件包，或直接填工程目录一键装入。

数据位置（构建记录、报告、缓存）：macOS `~/Library/Application Support/OmniShield/`，Windows `%APPDATA%\OmniShield\`。构建记录里有混淆映射（还原崩溃堆栈用），不要外传。

## 3. 需要另外安装的工具（按方向）

| 方向 | 需要 |
|---|---|
| 安卓 | JDK 17、Android SDK（设置 `ANDROID_HOME`，含 build-tools 与 platforms）、apktool；原生核心（虚拟化 / SO 加壳）另需 clang |
| iOS、macOS 原生程序 | Xcode（仅 macOS） |
| 鸿蒙 | DevEco Studio |
| Linux ELF / Windows PE 原生程序 | clang（Windows 可装 LLVM 官方安装包）+ Android SDK 里的 lld |
| H5 / 小程序、桌面 Electron | 不需要 |

## 4. 自己打包客户端

```bash
npm install                      # 引擎依赖
npm install -D electron-builder  # 打包工具
node deploy/client/build.mjs                                   # 全部：mac-arm64, mac-x64, win-x64, win-ia32
node deploy/client/build.mjs --targets mac-arm64,win-x64       # 指定目标
```

产物在 `deploy/client/dist/`。在 macOS 上可以一次打出全部四个目标；正式发布 macOS 版请设置 `CSC_NAME`（Developer ID 证书）并公证，Windows 版请用代码签名证书签名。

## 5. 开发模式

不打包、直接用源码运行：`node shield.mjs gui`（或双击本目录的「开发模式启动」脚本）。
