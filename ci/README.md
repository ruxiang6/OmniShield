# CI 流水线接入

| 文件 | 用途 |
|---|---|
| `shield-ci.mjs` | CI 客户端（单文件、零依赖，Node 18+）：`status` / `harden` / `plugin` / `engine`，`node shield-ci.mjs help` 看全部选项 |
| `github-actions/slb-shield-server.yml` | GitHub Actions · 服务器模式（构建 → 上传加固服务器 → 取回加固包与报告） |
| `github-actions/slb-shield-local.yml` | GitHub Actions · 本地模式（构建插件 / 加固引擎在 runner 上加固，授权用 `SHIELD_LICENSE`） |
| `gitlab/.gitlab-ci.yml` | GitLab CI · 两种模式（变量 `SHIELD_MODE=server|local`） |
| `jenkins/Jenkinsfile` | Jenkins 声明式流水线 · 两种模式（构建参数 `SHIELD_MODE`） |

步骤、密钥配置、CI 授权、常见问题与验证情况见 [docs/CI接入.md](../docs/CI接入.md)。
