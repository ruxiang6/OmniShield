# 服务器部署

服务器模式 = 加固服务 + 运行时风控后端 + 管理控制台，一个进程（`node shield.mjs serve`），默认端口 8790。

## 1. Docker（推荐）

```bash
git clone <仓库地址> omnishield && cd omnishield
docker compose -f deploy/server/docker-compose.yml up -d
docker compose -f deploy/server/docker-compose.yml logs | grep 管理员令牌   # 首次启动生成的管理员令牌
```

- 数据（管理员令牌、服务端密钥、构建记录、报告、缓存）在 `deploy/server/data/`，备份这个目录即可。
- 镜像内置 JDK 17、Android SDK（build-tools + platform）、apktool、clang/lld，支持安卓、H5 / 小程序、桌面 Electron、Linux ELF、Windows PE 方向。
- 端口默认只绑定 `127.0.0.1`，请在前面加 HTTPS 反向代理（`nginx.conf.example`）。

## 2. 裸机（不用 Docker）

1. 安装 Node.js 20+、JDK 17、Android SDK（设置 `ANDROID_HOME`）、apktool、clang + lld。
2. `cd /opt/omnishield && npm install --omit=dev`
3. `node shield.mjs doctor` 确认各方向工具齐全。
4. 用 `omnishield.service`（systemd）托管：`sudo cp deploy/server/omnishield.service /etc/systemd/system/ && sudo systemctl enable --now omnishield`

## 3. 使用

| 入口 | 地址 | 说明 |
|---|---|---|
| 加固工具页 | `https://域名/tool` | 输入管理员令牌 → 选择加固方向 → 拖入安装包或工程 zip → 下载加固包 |
| 控制台 | `https://域名/console` | 设备、风险事件、构建记录、策略下发、设备 / 授权吊销 |
| 接口 | `POST /api/admin/jobs/auto?name=文件名&target=android&preset=standard` | 请求体为文件内容，`Authorization: Bearer 管理员令牌`；轮询 `GET /api/admin/jobs/<id>`，完成后 `GET /api/admin/jobs/<id>/result` 下载 |
| 运行时后端 | `/api/v1/...` | 加固后的 App 风险上报、策略拉取（响应 ECDSA 签名），在加固策略 `server.url` 里填这个服务器地址 |

CI 示例：

```bash
ID=$(curl -s -H "Authorization: Bearer $TOKEN" -H 'content-type: application/octet-stream' \
  --data-binary @app-release.apk "https://shield.example.com/api/admin/jobs/auto?name=app.apk&target=android" | jq -r .id)
until [ "$(curl -s -H "Authorization: Bearer $TOKEN" https://shield.example.com/api/admin/jobs/$ID | jq -r .state)" != running ]; do sleep 5; done
curl -s -H "Authorization: Bearer $TOKEN" -o app-shield.apk https://shield.example.com/api/admin/jobs/$ID/result
```

## 4. 环境变量

| 变量 | 作用 |
|---|---|
| `PORT` / `SHIELD_HOST` | 监听端口 / 地址（默认 8790 / 0.0.0.0） |
| `SHIELD_ADMIN_TOKEN` | 管理员令牌（不设则自动生成） |
| `SHIELD_DATA`、`SHIELD_BUILDS_DIR`、`SHIELD_REPORTS_DIR`、`SHIELD_CACHE_DIR` | 数据、构建记录、报告、缓存目录 |
| `ANDROID_HOME`、`JAVA_HOME`、`DEVECO_SDK_HOME` | 外部工具链位置 |
| `SHIELD_LICENSE_PUBKEY` | 授权公钥（可选） |
| `SLBAGENT_SIGN_KEY` | 桌面 Electron 签名清单用的私钥（可选） |

## 5. 安全建议

- 管理员令牌等同于服务器全部权限，只在 HTTPS 下使用，定期更换（删掉 `data/config.json` 里的 `adminToken` 后重启会重新生成）。
- 构建记录含加壳种子与混淆映射，`data/builds/` 不要外传。
- 加固任务会执行客户上传的工程构建（源码模式），建议服务器单独部署、不与其他业务混用。
