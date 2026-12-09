# 部署方式

OmniShield 是同一套加固引擎（仓库根目录的 `shield.mjs`、`core/`、`platforms/`、`server/`），提供两种使用方式：

| 方式 | 目录 | 适合 | 运行环境 |
|---|---|---|---|
| **服务器部署** | [`deploy/server/`](server/README.md) | 团队 / 企业私有化：网页上传安装包加固、接口接入 CI、运行时风控后端（风险上报、策略下发、设备吊销）、控制台 | Linux 服务器（Docker 或裸机 Node.js） |
| **本地客户端** | [`deploy/client/`](client/README.md) | 个人 / 开发者在自己电脑上拖拽加固，安装包不出本机 | macOS（Apple 芯片 / Intel）、Windows（64 位 / 32 位） |

另外，命令行可以直接用：`node shield.mjs`（菜单）或 `node shield.mjs harden <文件> --target <方向>`，见根目录 README。

## 各方向在哪里能加固

| 方向 | 服务器（Docker 镜像） | macOS 客户端 | Windows 客户端 |
|---|---|---|---|
| 安卓 APK / AAB / SDK | ✔（镜像内置 JDK、Android SDK、apktool、clang/lld） | ✔（需本机 JDK、Android SDK、apktool） | ✔（需本机 JDK、Android SDK、apktool） |
| iOS IPA / 源码 | ✖（需要 Xcode） | ✔（需 Xcode） | ✖ |
| 鸿蒙 HAP / 源码 | ✖（需要 DevEco SDK，可自行装进镜像） | ✔（需 DevEco Studio） | ✔（需 DevEco Studio） |
| H5 / 小程序 | ✔ | ✔ | ✔ |
| 桌面 Electron | ✔ | ✔ | ✔ |
| Linux ELF / Windows PE 原生程序 | ✔ | ✔（需 clang + lld） | ✔（需 clang + lld） |
| macOS 原生程序 | ✖ | ✔（需 Xcode） | ✖ |

客户端启动后会自动检查本机工具链，缺什么就把对应方向置灰并写明缺少哪个工具；命令行用 `node shield.mjs doctor` 查看同样的结果。
