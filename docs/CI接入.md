# CI 流水线接入（GitHub Actions / GitLab CI / Jenkins）

本文说明怎样在 CI 流水线里自动加固：构建出安装包后自动加固，再把加固包与加固报告作为流水线产物归档。安卓、iOS、鸿蒙、H5 / 小程序、桌面都支持，构建插件（Android Studio / Gradle、DevEco / hvigor、Xcode）也能在 CI 里用。

模板都在 `ci/` 目录。下面每种模板都已经用真实的 CI 执行器跑通，详见文末「验证情况」。

| 模板 | 用途 |
|---|---|
| `ci/shield-ci.mjs` | CI 客户端：单文件、零依赖，Node 18+ 即可运行 |
| `ci/github-actions/slb-shield-server.yml` | GitHub Actions · 服务器模式 |
| `ci/github-actions/slb-shield-local.yml` | GitHub Actions · 本地模式 |
| `ci/gitlab/.gitlab-ci.yml` | GitLab CI · 两种模式（变量 `SHIELD_MODE`） |
| `ci/jenkins/Jenkinsfile` | Jenkins 声明式流水线 · 两种模式（构建参数 `SHIELD_MODE`） |

---

## 一、选哪种模式

| | 服务器模式（推荐） | 本地模式 |
|---|---|---|
| 加固在哪里做 | 加固服务器（Docker / Mac 上部署的 SLB-Shield 服务器） | 流水线机器上，由构建插件或加固引擎完成 |
| 授权放在哪里 | 加固服务器上，授权须含「服务器部署」 | 流水线密钥 `SHIELD_LICENSE`，需要申请「CI 授权」（见第四节） |
| 流水线需要的密钥 | `SHIELD_TOKEN`（CI 令牌） | `SHIELD_LICENSE` |
| 流水线机器上需要的工具 | 构建工具 + Node 18+ + curl | 构建工具 + Node 18+ + 加固工具：安卓要 apktool、JDK；H5 要 npm |
| 签名 | 加固服务器用流水线上传的证书重签名，证书在任务结束后即删除 | 构建插件沿用工程自己的签名配置 |
| 适合 | 多个团队、多条流水线共用一套加固；授权和加固策略集中管理 | 不方便连加固服务器的环境；已在 IDE 里接入了构建插件的工程 |

两种模式可以混用，例如安卓走服务器模式、iOS 走本地模式。但同一个工程只能选一种：**接入了构建插件的工程，release 构建本身就会加固**。这类工程要用本地模式；要改走服务器模式，先把 `slbshield/config.json` 里的 `enable` 设为 `false`。

### 各方向支持情况

| 方向 | 服务器模式 | 本地模式 |
|---|---|---|
| 安卓 APK / AAB | ✔ Docker 服务器即可 | ✔ Gradle 插件 |
| H5 / 小程序 | ✔ | ✔ 加固引擎命令行 |
| 鸿蒙 HAP / APP | ✔ 服务器要装 DevEco 命令行工具（重签名） | ✔ hvigor 插件（自托管 runner） |
| iOS | 服务器要跑在 Mac 上（重签名要 Xcode） | ✔ Xcode 插件（macOS runner）——**推荐** |
| 桌面（Electron / ELF / PE） | ✔ | ✔ 加固引擎命令行 |

---

## 二、服务器模式：一步一步

### 1. 加固服务器准备（管理员做一次）

1. 部署加固服务器，步骤见 `deploy/server/README.md`。
2. 安装含「服务器部署」的商业授权：在工具页「商业授权」卡片里粘贴授权内容。
3. 在工具页 **「CI 流水线接入」** 卡片里新建 CI 令牌。**每条流水线建一个**，用项目名或流水线名命名，例如 `mobile-bank-gitlab`。令牌只显示这一次，复制后填进流水线密钥。

   ![CI 令牌](../server/guide/img/tool-ci.png)

   也可以用接口新建：

   ```bash
   curl -X POST -H "Authorization: Bearer <管理员令牌>" -H 'content-type: application/json' \
     -d '{"name":"mobile-bank-gitlab"}' https://shield.example.com/api/admin/ci-tokens
   ```

   CI 令牌是**最小权限**的：

   | 能做 | 不能做 |
   |---|---|
   | 提交加固任务、上传签名证书 | 修改策略、吊销设备 |
   | 查看 / 下载**自己提交的**任务（加固包、日志、报告） | 查看设备与风险数据、查看总览 |
   | 下载构建插件、加固引擎、CI 客户端 | 管理 CI 令牌、安装授权 |
   | 查看授权状态 | 看到别的令牌提交的任务 |

   - 吊销：工具页点「吊销」，或 `DELETE /api/admin/ci-tokens/<名称>`，立即生效（401）。
   - 服务器只保存令牌的 SHA-256。
   - 每个 CI 任务都记入审计事件（`type: ci`）。
   - 也可以用环境变量 `SHIELD_CI_TOKEN` 配一个固定的 CI 令牌（名称 `env`），适合 Docker 部署。

### 2. 流水线配置（每条流水线）

| 名称 | 类型 | 内容 |
|---|---|---|
| `SHIELD_SERVER` | 变量 | 加固服务器地址，例如 `https://shield.example.com` |
| `SHIELD_TOKEN` | 密钥 | CI 令牌 |
| `ANDROID_KEYSTORE_BASE64` | 密钥 | 安卓 release 证书：执行 `base64 -i release.jks`。Jenkins 用 Secret file 凭据，直接上传 .jks |
| `ANDROID_KS_PASS` / `ANDROID_KEY_PASS` / `ANDROID_KS_ALIAS` | 密钥 | 证书口令、密钥口令（与证书口令相同时可不填）、别名 |
| `HARMONY_P12_BASE64` / `HARMONY_CER_BASE64` / `HARMONY_P7B_BASE64` | 密钥 | 鸿蒙发布证书 .p12、证书 .cer、Profile .p7b |
| `HARMONY_P12_PASS` / `HARMONY_KEY_PASS` / `HARMONY_KEY_ALIAS` | 密钥 | 鸿蒙证书口令、密钥口令、别名 |

复制模板到业务仓库，删掉用不到的方向，再按工程改模板开头的构建命令和产物路径：

| 变量 | 默认 |
|---|---|
| `ANDROID_BUILD_CMD` | `./gradlew assembleRelease --no-daemon` |
| `ANDROID_APK` | `app/build/outputs/apk/release/app-release*.apk`（签名包、未签名包都能匹配） |
| `WEB_BUILD_CMD` | `npm ci && npm run build` |
| `WEB_DIST` | `dist` |
| `HARMONY_BUILD_CMD` | `hvigorw assembleHap …` |
| `HARMONY_HAP` | `entry/build/default/outputs/default/entry-default-signed.hap` |

各 CI 系统的放置位置：

- **GitHub Actions**：放到 `.github/workflows/slb-shield-server.yml`。
- **GitLab CI**：放到 `.gitlab-ci.yml`，`SHIELD_MODE` 用默认的 `server`。
- **Jenkins**：
  1. `Jenkinsfile` 放到仓库根目录。
  2. 新建 Pipeline 任务，选 Pipeline script from SCM。
  3. 按 Jenkinsfile 开头的说明建凭据：`shield-token`、`android-keystore`、`android-ks-pass`……
  4. 构建参数选 `SHIELD_MODE=server`，`SHIELD_SERVER` 填服务器地址。

### 3. 流水线里实际发生的事

```bash
# 取 CI 客户端（也可以把 ci/shield-ci.mjs 直接提交进仓库）
curl -fsSL -H "Authorization: Bearer $SHIELD_TOKEN" "$SHIELD_SERVER/api/admin/ci-client" -o shield-ci.mjs
node shield-ci.mjs status                     # 检查连通、令牌、服务器授权；授权不含服务器部署时直接失败
SHIELD_KS_PASS=… node shield-ci.mjs harden app/build/outputs/apk/release/app-release*.apk \
  --target android --ks release.jks --ks-alias release --channels huawei,xiaomi --out shield-out/android/
```

`shield-ci harden` 依次完成以下步骤：

1. 上传签名证书（只用于本任务）。
2. 上传安装包。目录会先打成 zip，`.git`、`node_modules`、`build` 等目录自动跳过。
3. 等待加固，同时把加固日志实时输出到流水线日志。
4. 下载加固包。
5. 下载报告 `<加固包>.report.json / .html`，并把报告里的警告和错误打印到流水线日志。
6. 在 GitHub Actions 里，另外写一份任务摘要（Job Summary）。

退出码：

| 退出码 | 含义 |
|---|---|
| 0 | 成功 |
| 1 | 加固失败，日志末尾有原因，例如方向不符、证书口令错、授权问题 |
| 2 | 参数、连接或令牌问题 |
| 3 | 等待超时（`--timeout` 秒，默认 3600） |

完整选项：`node shield-ci.mjs help`。

**敏感信息处理**：

- 口令只从环境变量读取（`SHIELD_KS_PASS`、`SHIELD_KEY_PASS`、`SHIELD_P12_PASS`），通过请求头传给服务器，不出现在 URL、访问日志或任务记录里。
- 上传的证书、Profile 在任务结束后由服务器删除（无论成败）。
- 内网自签名 HTTPS 证书：设置 `NODE_EXTRA_CA_CERTS=/path/ca.pem`。

---

## 三、本地模式：一步一步

### 1. 工程接入构建插件（开发者在 IDE 里做一次，随工程提交）

| 方向 | 接入方式 | 提交进仓库的内容 |
|---|---|---|
| 安卓 | Android Studio 插件「一键接入」，或 Gradle 插件包里的安装脚本 | `slbshield/`（含引擎）+ 各应用模块 build.gradle 末尾的一行 `apply from` |
| 鸿蒙 | DevEco 插件「一键接入」，或 hvigor 插件包里的安装脚本 | `slbshield/` + `hvigorfile.ts` 的改动 |
| iOS | Xcode 插件「SLBShieldConnect」 | `slbshield/`（含 `lib/` 运行时防护库）+ `project.pbxproj` 的改动 |

**插件和引擎建议随工程提交**，这样流水线不依赖加固服务器。

- 升级插件后，重新运行接入、再提交即可。
- 没提交 `slbshield/` 的工程，如果有加固服务器，模板会现场接入：`node shield-ci.mjs plugin android --install .`。
- iOS 的 `slbshield/lib/` 必须提交，因为 Xcode 在规划构建时就要求它存在。新版接入不再忽略这个目录。旧版接入过的工程如果没有它，模板会先执行 `node slbshield/run.mjs --prepare` 现场生成。

### 2. 安卓签名：让工程从环境变量读证书

插件用工程自己的 release 签名配置重签名。签名配置建议这样写：证书与口令来自环境变量；没有证书时产出未签名包，服务器模式下由加固服务器签名。

```groovy
android {
    signingConfigs {
        release {
            storeFile file(System.getenv('ANDROID_KEYSTORE_FILE') ?: 'release.jks')
            storePassword System.getenv('ANDROID_KS_PASS')
            keyAlias System.getenv('ANDROID_KS_ALIAS') ?: 'release'
            keyPassword System.getenv('ANDROID_KEY_PASS') ?: System.getenv('ANDROID_KS_PASS')
        }
    }
    buildTypes {
        release {
            signingConfig System.getenv('ANDROID_KEYSTORE_FILE') ? signingConfigs.release : null
        }
    }
}
```

模板会把 `ANDROID_KEYSTORE_BASE64` 解码成文件，再设置 `ANDROID_KEYSTORE_FILE`。Jenkins 的 Secret file 凭据直接给出文件路径。

### 3. 流水线配置

| 名称 | 类型 | 内容 |
|---|---|---|
| `SHIELD_LICENSE` | 密钥 | CI 授权内容，即 .slb 文件里以 `SLBL1.` 开头的那一行。也可以是授权文件的路径 |
| `SHIELD_SERVER` / `SHIELD_TOKEN` | 变量 / 密钥 | 可选。工程没提交 `slbshield/` 时，用来现场接入插件；H5 / 桌面用来下载加固引擎 |
| 安卓证书相关 | 密钥 | 同服务器模式 |

各 CI 系统的放置位置：

- GitHub Actions：用 `slb-shield-local.yml`。
- GitLab：设置 `SHIELD_MODE=local`。
- Jenkins：构建参数选 `local`，并建 `shield-license` 凭据。

各方向在流水线里的做法：

- **安卓**：`./gradlew assembleRelease`。插件加固并重签名，原地替换 `app/build/outputs/apk/release/app-release.apk`，报告在 `slbshield/reports/`。
- **鸿蒙**：`hvigorw assembleApp … -p buildMode=release`，在自托管 runner 上执行，需要 Command Line Tools for HarmonyOS。
- **iOS**：`xcodebuild … archive`，在 macOS runner 上执行。Xcode 的编译任务会继承环境变量，`SHIELD_LICENSE` 直接生效，**不需要把授权写到 runner 本机**。
- **H5 / 桌面**：

  ```bash
  node shield-ci.mjs engine --out slbshield-engine   # 或把供应商给的引擎包解压到这里
  (cd slbshield-engine && npm install --omit=dev)
  SHIELD_REPORTS_DIR=shield-out/reports node slbshield-engine/shield.mjs harden dist --target web --out shield-out/web
  ```

授权不对时（没有授权、过期、不含该方向、应用不在白名单里），构建会失败并写明原因，**不会悄悄产出未加固的包**。

---

## 四、CI 授权（本地模式）

流水线机器通常每次都是新机器，机器码不固定，所以本地模式要向供应商申请 **CI 授权**：

| 项 | CI 授权的写法 |
|---|---|
| 绑定机器 | 不绑定 |
| 应用白名单 | **必填**：包名 / Bundle ID，支持 `*` 通配，例如 `com.bank.mobile`、`com.bank.*` |
| 加固方向 | 按需，例如 `android,ios,harmony` |
| 期限 | 建议较短，例如 90 天，到期续签 |

应用标识的取法：

| 方向 | 应用标识 |
|---|---|
| 安卓 | 包名 |
| iOS | Bundle ID |
| 鸿蒙 | `AppScope/app.json5` 的 bundleName |
| 小程序 | `project.config.json` 的 appid |
| H5 | 发布目录或上一级目录里 `package.json` 的 `name` |

所以 CI 检出的目录名、`dist` 这类目录名都不影响应用标识。

CI 授权泄露的影响：

- 只能加固白名单里的应用。
- 到期自动失效。
- 发现泄露请联系供应商，换发新授权并缩短期限。

厂商签发 CI 授权：

```bash
node license-issue.mjs --customer 某银行-CI --days 90 --platforms android,ios,harmony --apps com.bank.mobile
```

不绑机器又不带 `--apps` 时，签发工具会给出警告。

> 编译器级混淆也校验授权，包括 Xcode 插件、NDK / CMake 里的 `omni-clang` / `omni-swiftc`：没有授权或授权不含该方向时编译失败。这项检查只读，可以并发编译。

---

## 五、常见问题

| 现象 | 原因与处理 |
|---|---|
| `令牌无效（SHIELD_TOKEN）`，退出码 2 | 令牌填错或已被吊销：在工具页「CI 流水线接入」重新新建 |
| `没有权限`（403） | 用 CI 令牌调了管理接口。CI 令牌只能提交与下载加固任务 |
| `服务器授权无效` / `不含服务器部署` | 加固服务器上的授权问题：管理员在工具页「商业授权」处理 |
| `匹配到多个文件` | `ANDROID_APK` 之类的通配匹配到了多个安装包，改成更精确的路径 |
| 本地模式 `没有授权文件` | 流水线没有传 `SHIELD_LICENSE`。检查密钥名，以及这个任务或分支能否读到受保护变量（GitLab Protected 变量只在受保护分支可用） |
| 本地模式 `本授权只允许加固 …，xxx 不在其中` | 应用不在 CI 授权的白名单里，联系供应商加上 |
| iOS `Build input file cannot be found: …/libslbguard-*.a` | 工程没提交 `slbshield/lib/`：xcodebuild 前执行 `node slbshield/run.mjs --prepare`（模板里已带），或重新接入后提交 |
| 服务器模式鸿蒙构建失败 `SlbShieldHarden` | 工程接了 hvigor 插件，release 构建会在本机加固。要么改用本地模式，要么把 `slbshield/config.json` 的 `enable` 设为 false |
| 本地模式报「检测到分析 / 注入类启动参数」 | 发布版引擎不在带 `--inspect` / `--require` / `--import` / `--loader` 的 Node 进程里运行（包括 `NODE_OPTIONS`）。加固步骤里去掉这类设置，例如 APM 探针的 `NODE_OPTIONS=--require …` |
| 本地模式的授权是在线租约授权 | 流水线机器要能访问供应商的授权服务器（领租约）；不能访问时，用供应商签发的离线续期文件：`node slbshield/engine/shield.mjs license lease <文件>`。CI 授权一般建议用普通的 CI 授权（不绑机器 + 应用白名单） |
| Jenkins 归档了旧的加固包 | Jenkins 工作区在多次构建间保留。模板的「准备」阶段会清掉 `shield-out/`，自己改写时要保留这一步 |
| Jenkins 启动报 Java 版本过低 | Jenkins 2.5xx 需要 Java 21 / 25；安卓构建仍用 JDK 17（在构建机上配置 JDK 工具或 JAVA_HOME） |
| GitLab Runner 用 Docker 执行器 | 安卓默认镜像为 `cimg/android:2024.10.1-node`（带 Android SDK + Node），可换成内网镜像；鸿蒙用打了 harmony 标签的 shell runner |

---

## 六、验证情况（2026-12-17）

用一个演示业务仓库（安卓 Gradle 工程 + H5 工程 + Xcode 工程 + 真实的 DevEco 鸿蒙工程）放入上述模板，用真实的 CI 执行器运行。只改了「工程目录 / 构建命令」这类本来就要按工程改的变量，步骤原样执行。脚本：`test/ci-templates.mjs`。

验证环境：

- 加固服务器：真实启动，临时数据目录，带含服务器部署的授权，新建 CI 令牌。
- 本地模式：流水线机器上**没有任何授权文件**，只有流水线密钥 `SHIELD_LICENSE`（不绑机器 + 应用白名单）。

**GitLab CI**（gitlab-ci-local 4.77，shell 执行器）

| 场景 | 结果 |
|---|---|
| 服务器模式 · 安卓 | build（未签名包）→ harden：上传证书、多渠道，3 个加固包都带原生核心、用流水线证书签名，报告随产物归档 |
| 服务器模式 · H5 | 通过 |
| 服务器模式 · 鸿蒙 | hvigorw 构建 HAP → 加固并用流水线上传的发布证书重签名，`hap-sign-tool verify-app` 独立验签通过 |
| 本地模式 · 安卓 | 现场接入插件，release 构建即加固，用工程证书签名 |
| 本地模式 · H5 | 下载引擎 → npm install → 加固 |
| 本地模式 · 鸿蒙 | hvigor 插件 release 构建即加固，应用标识取 bundleName，在白名单内 |
| CI 授权不含该方向 | 任务失败，并写明原因 |

**GitHub Actions**（act 0.2.99，`-self-hosted` 直接在本机运行；setup-java、setup-node、upload-artifact 都是真实执行）

| 场景 | 结果 |
|---|---|
| 服务器模式 · 安卓 | 构件里有 3 个渠道加固包（已加固、流水线证书签名）和报告 |
| 服务器模式 · H5 | 通过 |
| 本地模式 · 安卓 | 通过 |
| 本地模式 · H5 | 通过 |
| 本地模式 · iOS | Xcode 插件只靠 `SHIELD_LICENSE`，Swift 与 C 都已混淆，构件里有 App；验证的是工程没提交 `lib/`、靠 `--prepare` 现场生成的情况 |

**Jenkins**（2.580.3 LTS，Java 21 + Pipeline / Credentials Binding / Git / Timestamper，Pipeline script from SCM）

| 场景 | 结果 |
|---|---|
| 服务器模式（安卓 + H5） | 归档 3 个渠道加固包（已加固、流水线证书签名）、H5 加固包与报告 |
| 本地模式（安卓插件 + H5 引擎，只靠 `shield-license` 凭据） | 归档的 APK 已加固，并用工程证书签名；不混入上次构建的产物 |
| 凭据遮蔽 | 令牌、授权、证书口令都没有明文出现在构建日志里 |

服务器接口与客户端（`test/ci-server.mjs`）另有 18 项检查：

- CI 令牌的最小权限、任务隔离、吊销；
- 签名材料用完即删，口令不进日志；
- 方向不符时退出码 1，令牌错误时退出码 2；
- 多渠道包用上传的证书签名；
- 插件现场接入，引擎下载后本地加固。

**没有验证的部分**：

- GitHub、GitLab 的托管 runner 实机（act 与 gitlab-ci-local 是在本机按同样的步骤执行）；
- Windows 构建机（Jenkins `bat`）；
- 鸿蒙的 GitHub Actions / Jenkins 任务（与 GitLab 鸿蒙任务的命令相同）。
