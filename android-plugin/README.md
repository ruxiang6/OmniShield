# SLB-Shield 安卓构建插件（Gradle）

接入一次，之后 **assembleRelease / bundleRelease**，以及 Android Studio **Build → Generate Signed Bundle / APK**，产出的 APK / AAB 就是加固版。Debug 运行调试不受影响，源码不改动。

- **加固内容**：和客户端加固 APK / AAB 相同，包括 DEX 加壳（防内存 dump）、字符串加密、代码虚拟化（VMP）、Java2C、SO 加壳、完整性校验、运行时防护（Root、调试、注入、Hook、模拟器、重打包、代理等）。处置方式按 `slbshield/policy.json`。
- **签名**：沿用工程 release 的 `signingConfig`。Android Studio「Generate Signed APK」里选的证书同样生效。加固包原地替换原产物，直接拿去上架或分发即可。

装了 Android Studio 的团队推荐用 [Android Studio 插件](studio/README.md)：从磁盘安装后，可在顶部菜单一键接入，并在图形化设置页调整全部能力（内部用的就是本构建插件）。

图文步骤见 [使用手册](../docs/使用手册.md#四安卓-android-studio-插件推荐-gradle-插件)（也可在客户端或服务器的「使用引导」里查看）。

## 使用

1. 解压插件包。
2. 接入工程（选下面任一种，效果相同）：
   - 双击「安装到安卓工程（Mac双击）.command」或「安装到安卓工程（Windows双击）.bat」，然后选工程根目录（含 `settings.gradle` 的那一层）。
   - 命令行：`node install.mjs <工程根目录>`。
   - 本地客户端「安卓 Gradle 插件」卡片：填目录后接入。
3. 在 Android Studio 里点 **Sync Project with Gradle Files**。之后照常打 release 包，构建日志里出现 `[SLB-Shield] 加固完成：…` 即生效。
4. 移除：双击「从安卓工程移除…」，或运行 `node install.mjs <工程根目录> --remove`。

## 要求

构建机需要以下环境：
- Node.js 20 及以上
- JDK：用 Gradle 运行时的那个即可
- Android SDK：用工程的 `sdk.dir` 即可，需要 build-tools 与 platforms
- apktool（`brew install apktool`）
- 原生防护核心需要 clang + lld（Android NDK 或 LLVM）

找不到 Node 时构建会报错并给出提示。配置 `failOnError: false` 可改为输出原包。

## 配置（工程根目录 slbshield/config.json）

| 项 | 默认 | 说明 |
|---|---|---|
| `enable` | `true` | 设为 `false` 可临时关掉加固 |
| `buildTypes` | `["release"]` | 要加固的构建类型。带风味（flavor）的变体按构建类型匹配，例如 `prodRelease` |
| `failOnError` | `true` | 加固失败时让构建失败（推荐）。设为 `false` 时只告警，输出原包 |
| `policy` | `policy.json` | 策略文件，与默认策略深合并。可在里面配置检测项处置、VMP 类 / 方法、风控服务器等 |

## 接入改了什么

- 在工程根目录放入 `slbshield/`，包括：
  - `engine/`：加固引擎
  - `slbshield.gradle`
  - `config.json`、`policy.json`
  - `.gitignore`
  - 构建时生成的 `reports/`（报告）、`records/`（构建记录，含混淆映射，请妥善保存）、`.hardened`（已加固产物的 SHA-256，用来避免重复加固）
- 每个应用模块（应用了 `com.android.application` 的模块）的 `build.gradle` 或 `build.gradle.kts` 末尾加一行 `apply from: "$rootDir/slbshield/slbshield.gradle" // SLB-Shield`。移除时只删掉这一行。

## 验证

`node test/android-gradle-plugin.mjs` 共 12 项，测试环境为 Gradle 8.11.1 + AGP 8.7.3；设置 `ANDROID_SERIAL` 时会在模拟器上运行。覆盖以下内容：
- 加固后业务类与密钥串不再明文出现在 DEX 中
- 加固包用工程 release 证书签名，模拟器运行结果与原版一致
- 重复构建不二次加固；debug 构建不加固；AAB 同样加固
- Android Studio 注入的签名证书生效；`enable=false` 时不加固
- 移除后 `build.gradle` 逐字节还原

## 打包

运行 `node pack.mjs`，得到 `dist/SLB-Shield-安卓构建插件-<版本>.zip`（带顶层目录与加固引擎）。
