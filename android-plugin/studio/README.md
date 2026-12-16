# SLB-Shield Android Studio 插件（IDE 插件）

装好插件后，Android Studio 顶部会出现 **SLB-Shield** 菜单。工程接入一次，之后照常「Build → Generate Signed Bundle / APK」或 assembleRelease / bundleRelease，产出的就是加固版，用工程自己的 release 证书签名。全部加固能力都在图形化设置页里调整。

插件**自带加固引擎与 Gradle 构建插件**（`../`，和独立插件包是同一份代码）。构建机需要 Node.js 20+ 与 apktool。

图文步骤见 [使用手册](../../docs/使用手册.md#四安卓-android-studio-插件推荐-gradle-插件)，也可以在插件菜单「SLB-Shield → 使用引导」里查看。

## 安装

1. Android Studio → Settings → Plugins → ⚙ → **Install Plugin from Disk…** → 选 `SLB-Shield-AndroidStudio插件-<版本>.zip`（不要解压）。
2. 重启 Android Studio。

## 功能

- **顶部菜单 SLB-Shield**：
  - 接入当前工程（插件升级后变为「更新工程里的加固引擎」）
  - 加固设置…
  - 打开最近的加固报告
  - 从当前工程移除加固
  - 使用引导
- **打开未接入的安卓工程时**：右下角提示「一键接入 / 不再提示」。接入或移除后会自动 Gradle Sync。
- **Settings → Tools → SLB-Shield 加固**（图形化设置，Apply 后写入工程 `slbshield/config.json`、`policy.json`）：
  - 构建：是否加固、构建类型、失败策略
  - DEX：字符串加密、日志删除、函数抽取、防内存 dump、控制流平坦化、VMP、Java2C
  - SO：加壳、落地即删、虚拟化
  - 数据与界面：本地数据加密、完整性、防劫持、防截屏（默认关）
  - 19 个运行时检测项各自的处置
  - 风控服务器

## 编译

```sh
sh build.sh [Android Studio 安装目录，默认 /Applications/Android Studio.app/Contents]
```

用 Android Studio 自带的 JDK 与平台 jar 编译，不需要 Gradle。产出 `out/SLB-Shield-AndroidStudio插件-<版本>.zip`，里面带构建插件、加固引擎和使用引导。

## 验证

`node test/android-studio-plugin.mjs` 共 6 项（另含 12 项 IDE 内自检），在隔离的 Android Studio 实例里运行，不碰本机设置：
- 编译与打包
- 无界面自检：菜单注册、自带引擎、找到 Node、接入、设置页默认值 / 修改 / 写入 / 回读 / 校验、移除
- 插件已加载，日志里没有本插件引起的错误
- 移除后 build.gradle 逐字节还原
- 插件接入的工程用 Gradle 真实 assembleRelease，得到加固版

另在 Android Studio Rabbit 3（2026.2.3）图形界面实测：
- 打开工程时的接入提示
- 一键接入，自动 Gradle Sync 并打开设置页
- 顶部菜单
- 设置页（无横向滚动）
