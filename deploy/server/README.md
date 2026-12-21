# 服务器部署

服务器模式 = 加固服务 + 运行时风控后端 + 管理控制台，一个进程（`node shield.mjs serve`），默认端口 8790。

## 1. Docker（推荐）

```bash
git clone <仓库地址> omnishield && cd omnishield
openssl rand -base64 32 > deploy/server/master.key && chmod 600 deploy/server/master.key   # 数据加密主密钥（首次）
docker compose -f deploy/server/docker-compose.yml up -d
docker compose -f deploy/server/docker-compose.yml logs | grep 管理员令牌   # 首次启动生成的管理员令牌（只显示这一次）
```

- 数据（服务端密钥、配置、构建记录、报告、缓存）在 `deploy/server/data/`，其中的密钥、配置、构建记录是密文，见下面「数据加密与主密钥」。
- **主密钥 `deploy/server/master.key` 与数据目录分开保存、分开备份**，丢了数据目录里的密文就解不开。
- 镜像内置 JDK 17、Android SDK（build-tools + platform）、apktool、clang/lld，支持安卓、H5 / 小程序、桌面 Electron、Linux ELF、Windows PE 方向。
- 端口默认只绑定 `127.0.0.1`，请在前面加 HTTPS 反向代理（`nginx.conf.example`）。

### 商业版镜像 / 安装包

商业版由供应商提供**发布形态的引擎**：闭源核心实现与核心 C 源码只有密文，由商业授权里的引擎密钥在运行时解密；授权相关代码经过混淆，并参与解密密钥派生，被改动即无法解密。客户拿到的是镜像或引擎包，不是源码。

- 供应商生成发布引擎与镜像：`node scripts/build-engine.mjs /tmp/omnishield-release && docker build -f /tmp/omnishield-release/deploy/server/Dockerfile -t omnishield /tmp/omnishield-release`。
- 客户部署后，在工具页「商业授权」安装授权。授权须含服务器部署，并且要带本版本引擎的密钥：新签发的授权都带；更早的授权会提示「授权文件里没有本版本引擎的密钥」，需要找供应商换发。
- 发布引擎的文件不要改动（包括格式化、加日志）。改了以后加固会报「引擎文件被改动……解密校验失败」，重新安装即可。

### 数据加密与主密钥

服务器在磁盘上加密以下数据：

- 服务端私钥（`server-key.pem`、`server-ec.pem`）；
- 平台设备证明密钥（`attest-secret`）；
- 全部配置（`config.json`、`riskctl.json`、CI 令牌、SaaS 账号等）；
- 构建记录（`builds/*/build.json`，含在线托管密钥与混淆种子）；
- 设备与风险事件库 `shield.db` 里每条记录的内容（字段级，详见下文「5. 安全建议」）；
- 崩溃堆栈还原映射（桌面源码映射 `maps/*.map`、鸿蒙行号 / sourceMaps / 名称缓存、iOS 符号表、SDK 的 R8 `mapping.txt`）：它们等于反混淆对照表。`shield restack` 用主密钥照常还原，查看可用 `shield datafile cat`。

算法是 AES-256-GCM，以文件名作为附加数据，互换文件会被识别。

**主密钥来源**（按顺序）：

1. 环境变量 `SHIELD_MASTER_KEY`；
2. `SHIELD_MASTER_KEY_FILE` 指向的文件，例如 Docker secret、密钥管理系统 / KMS 挂载的文件；
3. 都没有时，在数据目录生成 `master.key`。这样只能防部分泄露，启动日志会提示改用前两种。

| 情况 | 结果 |
|---|---|
| 老版本的明文数据 | 首次启动时自动转成密文 |
| 主密钥不对 | 拒绝启动，并说明原因（不会把数据当坏的覆盖） |
| 构建目录（`SHIELD_BUILDS_DIR`）已归属另一个主密钥 | 拒绝启动，并说明原因（构建目录里有校验块，不会混用两个密钥） |
| 数据目录是全新的，而数据目录之外的构建目录里已有记录 | 不认领、不加密，日志提示（防止临时起的服务器用临时主密钥加密本机构建记录）；确认是本服务器的构建目录后设 `SHIELD_MIGRATE_BUILDS=1` 启动一次 |

运维命令（在服务器停止时执行；Docker 部署用 `docker compose run --rm omnishield node shield.mjs …`）：

| 命令 | 用途 |
|---|---|
| `node shield.mjs datafile cat config.json` | 查看加密的配置。数据目录里的配置是密文，不能直接用编辑器改 |
| `node shield.mjs datafile put config.json < 新配置.json` | 修改配置：校验 JSON 后加密写回 |
| `SHIELD_NEW_MASTER_KEY=$(openssl rand -base64 32) node shield.mjs rekey` | 更换主密钥：先用当前主密钥全部解开，再用新主密钥重新加密，任何一个解不开就不动 |
| `node shield.mjs admin-token --reset` | 重置管理员令牌。令牌在数据目录里只存摘要；首次生成时只在启动日志里显示一次 |

`--data <数据目录>` 可指定数据目录，默认取 `SHIELD_DATA`。

**数据保留**：

- 加固任务目录（客户上传的安装包、产物、日志）默认保留 14 天，由 `SHIELD_JOB_RETENTION_DAYS` 设置，0 表示不自动清理；
- 上传的签名证书默认保留 24 小时，由 `SHIELD_UPLOAD_TTL_HOURS` 设置；
- CI 带来的签名材料在任务结束时即删；
- 启动时清理一次，之后每小时清理一次；运行中的任务不动。

**容器加固**（`docker-compose.yml`）：

- 以非 root 用户运行；
- 根文件系统只读，可写的只有数据卷和内存里的 `/tmp`；
- 去掉全部 Linux 能力，禁止提权，限制进程数；
- 数据目录权限 700，新建文件 600。

## 2. 裸机（不用 Docker）

1. 安装 Node.js 20+、JDK 17、Android SDK（设置 `ANDROID_HOME`）、apktool、clang + lld。
2. `cd /opt/omnishield && npm install --omit=dev`
3. `node shield.mjs doctor` 确认各方向工具齐全。
4. 用 `omnishield.service`（systemd）托管：`sudo cp deploy/server/omnishield.service /etc/systemd/system/ && sudo systemctl enable --now omnishield`

## 3. 使用

| 入口 | 地址 | 说明 |
|---|---|---|
| 加固工具页 | `https://域名/tool` | 输入管理员令牌 → 选择加固方向 → 拖入安装包或工程 zip → 下载加固包 |
| 使用引导 | `https://域名/guide/` | 客户端 / DevEco 插件 / Xcode 插件 / 安卓 Gradle 插件 / 服务器部署 / CI 的图文引导（无需令牌；工具页与控制台顶部有入口） |
| Android Studio 插件下载 | 工具页「安卓」卡片，或 `GET /api/admin/studio-plugin` | 服务器上没有 Android Studio 时，需要先在装有 Android Studio 的电脑上运行 `sh android-plugin/studio/build.sh`，再把生成的包放到 `android-plugin/studio/out/` |
| 安卓 Gradle 插件下载 | 工具页「安卓 Gradle 插件」卡片，或 `GET /api/admin/android-plugin` | Gradle 脚本插件 + 自带引擎；首次请求时自动打包 |
| Xcode 插件下载 | 工具页「iOS Xcode 插件」卡片，或 `GET /api/admin/xcode-plugin` | Swift 包 + 自带引擎；首次请求时自动打包 |
| DevEco IDE 插件下载 | 工具页「鸿蒙 DevEco 插件」卡片，或 `GET /api/admin/deveco-plugin` | 服务器上没有 DevEco 时需先在装有 DevEco 的电脑上 `sh platforms/harmony/deveco-plugin/build.sh` 生成并放到 `platforms/harmony/deveco-plugin/out/` |
| 控制台 | `https://域名/console` | 设备、风险事件、构建记录、策略下发、设备 / 授权吊销 |
| 接口 | `POST /api/admin/jobs/auto?name=文件名&target=android&preset=standard`（可选 `nativeObf=all\|key\|off&keyFuncs=SignOrder,*Sign*` 原生代码混淆、`channels`、`vmp`） | 请求体为文件内容，`Authorization: Bearer 管理员令牌`；轮询 `GET /api/admin/jobs/<id>`，完成后 `GET /api/admin/jobs/<id>/result` 下载 |
| 运行时后端 | `/api/v1/...` | 加固后的 App 风险上报、策略拉取（响应 ECDSA 签名），在加固策略 `server.url` 里填这个服务器地址 |

CI 示例：

```bash
# CI 令牌：工具页「CI 流水线接入」新建（最小权限），或 POST /api/admin/ci-tokens {"name":"…"}（管理员令牌）
curl -fsSL -H "Authorization: Bearer $SHIELD_TOKEN" "$SHIELD_SERVER/api/admin/ci-client" -o shield-ci.mjs
node shield-ci.mjs status
SHIELD_KS_PASS=*** node shield-ci.mjs harden app-release.apk --target android --ks release.jks --ks-alias release --out shield-out/
```

GitHub Actions / GitLab CI / Jenkins 模板见 `ci/`，完整步骤见 `docs/CI接入.md`。

## 4. 环境变量

| 变量 | 作用 |
|---|---|
| `PORT` / `SHIELD_HOST` | 监听端口 / 地址（默认 8790 / 0.0.0.0） |
| `SHIELD_ADMIN_TOKEN` | 管理员令牌（不设则自动生成） |
| `SHIELD_CI_TOKEN` | 可选：一个固定的 CI 令牌（最小权限，名称 env）；也可以在工具页「CI 流水线接入」里新建多个 |
| `SHIELD_DATA`、`SHIELD_BUILDS_DIR`、`SHIELD_REPORTS_DIR`、`SHIELD_CACHE_DIR` | 数据、构建记录、报告、缓存目录 |
| `ANDROID_HOME`、`JAVA_HOME`、`DEVECO_SDK_HOME` | 外部工具链位置 |
| `SHIELD_LICENSE_PUBKEY` | 授权公钥（可选） |
| `SLBAGENT_SIGN_KEY` | 桌面 Electron 签名清单用的私钥（可选） |

## 5. 安全建议

- 管理员令牌等同于服务器全部权限，只在 HTTPS 下使用，定期更换（`node shield.mjs admin-token --reset`）。
- 构建记录含加壳种子与托管密钥，已加密存放；混淆映射文件（`mapping.txt`、`maps/`）是明文，`data/builds/` 不要外传。
- 设备与风险事件库（`shield.db`）是字段级加密：每条事件 / 设备记录的内容（风险详情、设备指纹、IP 等）用主密钥 AES-256-GCM 加密；用于查询的列（时间、类型、设备号、构建号、检测项、风险代码、是否被改）保持明文。老的明文记录在启动后由后台分批转成密文，完成后清理空闲页并重建库文件，旧明文不残留。`shield rekey` 会一并重新加密库里的记录。加密后本机实测端到端持续约 7500 TPS（未加密约 10600），接入峰值约 2.4 万 TPS。需要整盘保护时仍建议放在加密卷上。
- 客户自带的 TLS 证书私钥（`config.json` 里 `tls.key` 指向的文件）按客户自己的方式保管。
- 加固任务会执行客户上传的工程构建（源码模式），建议服务器单独部署、不与其他业务混用。

## 风控引擎（特征库、熔断、风险情报、预警）

数据目录里的两个文件（也可用管理接口修改）：

- `signatures.json`：外挂特征库，按平台写，如 `{"android": {"memtool": ["包名"], "inject": ["内存映射关键词"], "multiopen": [], "cloudphone": [], "remote": [], "rootfiles": []}}`。`PUT /api/admin/signatures` 更新后版本号自动加一，客户端下次拉策略时取到并缓存（安卓 11+ 新包名需要应用声明了包可见性才能查到，内存映射 / 文件类特征不受限）。
- `riskctl.json`：
  ```json
  {
    "fuse": { "enabled": true, "windowMin": 60, "minDevices": 20, "ratio": 0.3, "downgradeTo": "report", "holdMin": 360 },
    "escalate": { "enabled": false, "windowMin": 10, "hits": 20 },
    "intelKey": "给业务系统的接口密钥",
    "alerts": [
      { "url": "https://你的告警网关/hook", "minLevel": "medium", "secret": "HMAC 密钥" },
      { "url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=…", "format": "wecom", "minLevel": "high" }
    ]
  }
  ```
  熔断：同一构建的某项检测在窗口内打断（warn / block / exit）的设备数 ≥ minDevices 且占活跃设备 ≥ ratio 时，自动降级为 downgradeTo，holdMin 分钟后恢复；`DELETE /api/admin/fuse?build=…&name=…` 人工复位。
- 业务系统查设备风险：`GET /api/intel/device/<设备号>`，请求头 `x-api-key`；返回 0–100 分、等级与原因（设备指纹变化、同一指纹多设备号、账号换设备、IP 波动、启动频率 / 规律、高危环境、篡改）。客户端上报里带 `fp`（硬件指纹）/ `account`（账号）时参与交叉分析。
- 预警格式：通用 JSON（请求头 `x-omnishield-signature` = HMAC-SHA256）、`wecom` 企业微信、`dingtalk` 钉钉、`feishu` 飞书；短信 / 邮件用你们的网关接通用 JSON。

## 盗版仿冒监测（BK-102）

控制台「盗版仿冒」页，用法见《使用手册》服务器部署一节。接口（管理员令牌）：

| 接口 | 作用 |
|---|---|
| `GET /api/admin/piracy` | 概况：配置、总数、按类型 / 状态统计、未关闭数、最近一次巡检 |
| `PUT /api/admin/piracy/config` | 配置：`sources`（market / feed / dir / urls）、`intervalMin`、`thresholds`（name / icon / prefilter）、`slaHours`、`owner` / `contact`、`maxDownloadMB`、`keepSamples` |
| `POST /api/admin/piracy/genuine?name=&keywords=a,b` | 上传正版安装包登记（请求体为安装包） |
| `DELETE /api/admin/piracy/genuine/<id>` | 删除正版登记 |
| `POST /api/admin/piracy/check?market=&page=` | 上传可疑安装包即时判定并记录 |
| `POST /api/admin/piracy/scan?source=` | 立即巡检（全部或指定来源），末尾自动复查 |
| `POST /api/admin/piracy/recheck` | 只做复查（核实下架、超时预警） |
| `GET /api/admin/piracy/findings?kind=&status=&open=1` | 发现列表 |
| `GET /api/admin/piracy/findings/<id>?format=json\|html\|letter` | 单条记录 / 证据 / 下架申请函 |
| `POST /api/admin/piracy/findings/<id>/status` | 改状态：`{ "status": "confirmed\|takedown-requested\|removed\|false-positive\|ignored", "note": "" }` |
| `GET /api/admin/piracy/report?month=YYYY-MM&format=html\|md\|json` | 月报 |

数据在数据目录：`piracy.json`（配置与正版登记）、`piracy-findings.json`（发现与处置记录），有主密钥时加密；`piracy/icons/`（图标）、`piracy/samples/`（取证留存的安装包，`keepSamples: false` 可关）。

## 容量与存储（BK-082）

- 存储：数据目录下 `shield.db`（SQLite，Node 自带 `node:sqlite`，WAL + 批量事务写入）；运行环境没有 `node:sqlite` 时自动退回 JSON 文件。旧版 `devices.json` 首次启动自动导入。
- 多进程：`node shield.mjs serve --workers 4`（或环境变量 `SHIELD_WORKERS=4`）。工作进程共享对外端口，自己处理风险上报和策略拉取（校验、限流、签名），写入每 100 ms 汇总给主进程；主进程是唯一写入者，负责入库和风控（熔断计数、评分、预警结果在多进程下保持一致），控制台 / 管理 / 在线证明由主进程处理。工作进程异常退出会自动拉起。
- 限流：默认每个 IP 每分钟 120 次，运营商 NAT 下可在 `config.json`（`datafile put`）设 `ratePerMin`（或环境变量 `SHIELD_RATE_PER_MIN`）。
- 压测：`node test/loadtest.mjs --workers 1,4,8 --seconds 10`（真实签名接口，上报 90% + 拉策略 10%，10 万台模拟设备；压完核对入库数）。

本机实测（10 核 Apple M4，压测进程与服务端同机，2026-12-10）：

| 工作进程 | 前端接入 TPS | 端到端持续入库 TPS | p50 / p99 | 失败 | 入库核对 |
|---|---|---|---|---|---|
| 1 | 9,463 | 8,810 | 16.4 / 65.9 ms | 0 | 一致 |
| 4 | 22,502 | 12,218 | 7.3 / 37.5 ms | 0 | 一致 |
| 8 | 19,777 | 11,446 | 4.8 / 104.2 ms | 0 | 一致 |

解读：日 2 亿笔（平均约 2.3k TPS）单机余量约 5 倍；峰值 2 万 TPS 前端能接住，积压在峰值过后数秒内入库完成；长时间持续 2 万 TPS 超过单机主进程的入库速率（约 1.2 万），需多台实例按设备号分流（各自独立数据目录）或换集中式数据库。

## SaaS 自助注册与试用（可选）

`config.json`（`node shield.mjs datafile put config.json`）加 `"saas": { "enabled": true, "codeWebhook": "https://你的邮件或短信网关", "trialJobs": 3, "trialMaxMB": 50, "dailyJobs": 50, "maxMB": 1024, "retentionDays": 180, "scanCmd": "clamscan --no-summary {file}" }`。
用户接口 `/api/saas/register | verify | login | me | realname | apikey | jobs`；管理接口 `/api/admin/saas/accounts | review | suspend | blocklist`。
合规（YD/T 3474）：实名（企业 + 统一社会信用代码，管理员审核）、加固前哈希黑名单与扫描器、每次提交 / 完成写审计（原包与产物 SHA-256），原包按 retentionDays 保留。

## 平台官方设备证明（可选，默认关闭）

除了加固代码自己的检测，还可以让应用向**系统 / 平台厂商**要一份签过名的「设备与应用真实性证明」，由本服务端用厂商的根证书或密钥校验。
攻击者改了应用、在模拟器 / 云手机 / 越狱 / Root 环境里运行时，这份证明伪造不了。

| 平台 | 系统能力 | 服务端校验 | 客户需要准备 |
|---|---|---|---|
| 鸿蒙 | Device Security Kit 系统完整性检测（`safetyDetect.checkSysIntegrity`，API 12+） | JWS 三级证书链 → 华为 CBG 根证书 G2；叶证书域名 sysintegrity.platform.hicloud.com；挑战、包名、签名证书、basicIntegrity | AppGallery Connect 开通 Device Security 服务；可选填签名证书 SHA-256 |
| iOS | Apple App Attest（`DCAppAttestService`，iOS 14+ 真机） | CBOR 证明对象 → Apple App Attestation 根证书；nonce 扩展、keyId、App ID（TeamID.BundleID）、计数器、开发 / 生产环境 | Xcode 工程开启 App Attest 能力（entitlement `com.apple.developer.devicecheck.appattest-environment`）；填 Team ID |
| 安卓 | Google Play Integrity（经典接口） | 本地解密 JWE（A256KW + A256GCM）、验 ES256 签名；应用识别、签名证书、设备完整性、挑战、时间 | 应用集成 `com.google.android.play:integrity`；Play 管理中心下载**解密密钥**与**验证密钥**（只放服务端）。国内无 Google Play 服务的设备会记为「不可用」 |

**开启**：加固策略里 `{"attest": {"enable": true}}`（或按端 `{"attest": {"harmony": true}}`），并配置 `server.url`。

**服务端参数**：写在数据目录的 `config.json`（密文存放，用 `node shield.mjs datafile cat|put config.json` 查看 / 修改）：

```json
{
  "attest": {
    "apps": {
      "com.bank.app": {
        "harmony": { "certSha256": "鸿蒙签名证书 SHA-256（可选）" },
        "apple": { "teamId": "ABCDE12345", "allowDevelopment": false },
        "play": { "decryptionKey": "Play 管理中心的解密密钥（base64）", "verificationKey": "验证密钥（base64）", "certSha256": "安卓签名证书 SHA-256", "requireDevice": true }
      }
    }
  }
}
```

**流程**：

1. 应用启动后向 `POST /api/v1/challenge` 要一次性挑战：5 分钟有效、只能用一次、与设备绑定。
2. 应用取到平台签名的证明后发到 `POST /api/v1/platform-attest`，由服务端校验。
3. 校验结果按下表处理：

| 结果 | 记录 | 处置 |
|---|---|---|
| 校验失败 | 设备风险 **D23**（风险情报 `/api/intel` 与控制台可见） | 按各端 `detections.attest`（默认上报；设为提示 / 阻断 / 退出时应用本地同时执行） |
| 设备不支持（模拟器、无 Google Play 服务、系统版本低、没集成库） | `attest-unavailable`，附原因 | 不计风险；业务可按需对待，例如要求这类设备补充人脸核验 |
| 服务端没配参数 | `attest-config` | 属于部署问题，不计设备风险 |

**验证情况**：
- **服务端校验**：test/attest-platform.mjs 32 项，覆盖三端格式的通过与各种失败、模糊测试；默认只信任内置的官方根证书。
- **三端客户端**：模拟器上跑通了「挑战 → 调用 → 上报 → 服务端记录」的全流程。三端模拟器都不支持平台证明，因此记为「不可用」。
- **未实测**：真机上的真实证明数据，尚待有开发者账号与真机时复测。

## 风控通道双向认证（可选）

客户端上报与策略拉取（`/api/v1/*`）可以要求客户端证书，防止伪造客户端直接调用接口：

1. 生成证书：`node shield.mjs mtls --out mtls --hosts 你的域名 --client 应用包名`（客户端 CA、服务端证书、应用客户端证书）。
2. 服务端二选一：
   - 直接由本服务做 TLS：`config.json` 加 `"tls": { "cert": "mtls/server.crt", "key": "mtls/server.key", "clientCa": "mtls/client-ca.crt" }`（路径相对数据目录或写绝对路径）；
   - 放在 nginx 后面：按 `nginx.conf.example` 里注释掉的 `ssl_client_certificate` / `ssl_verify_client` / `location /api/v1/` 配置，由 nginx 校验。
3. 加固策略（iOS 与安卓相同用 p12；鸿蒙用 PEM：`"clientCert": { "cert": "mtls/包名.crt", "key": "mtls/包名.key" }`，需 API 11 及以上设备）：安卓 `"server": { "url": "https://…", "ca": "mtls/server-ca.crt", "clientCert": { "p12": "mtls/包名.p12", "pass": "生成时给的口令" } }`。客户端证书随加密配置打进安装包，只信任 `ca` 指定的服务端 CA。

控制台、管理接口和加固工具页不要求客户端证书。回归测试：`test/android-mtls.mjs`（服务端 4 项 + 安卓端到端 2 项）。

