// SLB-Shield 服务端（私有化部署，零第三方依赖，只用 Node 内置模块）
//
//  一、加固服务（H-01 本地化/私有化部署、H-03 不限次数自动化、H-05 命令行+服务两种接入、H-11 策略与日志可视化）
//      POST /api/admin/jobs/harden   上传工程 zip（含 out/ 与 package.json）→ 后台加固 → 下载加固后的 zip
//      POST /api/admin/jobs/scan     上传安装包（.exe .dmg .AppImage .deb）→ 后台复检
//      GET  /api/admin/jobs[/:id[/log|/result]]
//  二、客户端运行时后端（D-06 环境上报、D-15 策略下发、D-19 重打包识别、E-08 防中间人）
//      POST /api/v1/risk     风险事件上报
//      POST /api/v1/policy   拉取下发策略（处置动作覆盖、设备吊销、外挂特征库、熔断降级）
//      GET  /api/intel/device/<id>   风险情报（业务系统，x-api-key）：设备指纹 × 行为交叉分析的风险分与原因
//      POST /api/v1/attest   在线证明：度量值（加载器哈希 / 清单摘要 / Fuse）+ 授权码 → 下发托管密钥
//      POST /api/v1/challenge        平台官方设备证明的一次性挑战（5 分钟有效、只能用一次）
//      POST /api/v1/platform-attest  平台官方设备证明校验：鸿蒙 Device Security Kit / Apple App Attest / Google Play Integrity（server/attest/platform.mjs）
//                                    失败计为设备风险 D23「平台证明未通过」；设备不支持（无 GMS、模拟器、系统版本低）记为不可用、不计风险
//                                    各应用的校验参数在 config.json 的 attest.apps["包名"]：{ harmony: { certSha256 }, apple: { teamId, allowDevelopment }, play: { decryptionKey, verificationKey, certSha256, requireDevice } }
//      所有响应都带服务端 Ed25519 签名并回显客户端随机数，客户端验签通过才采信
//  三、控制台：GET /  （统计报表 H-04、风险事件、设备、构建、策略编辑、加固任务）
//
// 启动：node shield.mjs serve --port 8790 [--data 数据目录]   或 docker compose up -d（见 server/Dockerfile）
import http from 'http'
import { spawn } from 'child_process'
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, timingSafeEqual, verify, sign, diffieHellman, hkdfSync, createCipheriv } from 'crypto'
import { appendFileSync, chmodSync, copyFileSync, createReadStream, createWriteStream, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
import { dirname, join, basename, relative, resolve, sep } from 'path'
import { fileURLToPath } from 'url'
import { canonical, edSign, PROJECT_ROOT } from '../core/util.mjs'
import { listBuilds, loadBuild, saveBuild, BUILDS_DIR } from '../core/build-record.mjs'
import { stats as hardenStats, history } from '../core/report.mjs'

import { createRiskCtl, translateDetections, consistency } from './riskctl.mjs'
import { createTokenService } from './token.mjs'
import { aggregate as forensicsAggregate, deviceProfile, monthlyReport } from './forensics.mjs'
import { advise, applyAdvice } from './advisor.mjs'
import { createPiracy, KIND as PIRACY_KIND, STATUS as PIRACY_STATUS } from './piracy.mjs'
import { makeChallenge } from './attest/platform.mjs'
import { createServerFor, clientCert } from './tls.mjs'
import { createStore } from './store.mjs'
import { createSaas } from './saas.mjs'
const HERE = dirname(fileURLToPath(import.meta.url))
// 「金融严格」预设：银行招标通常要求 Root / 越狱 / 模拟器 / 虚拟机 / 多开 / 代理一律阻断
const STRICT = {
  runtime: { detections: { vm: { action: 'block' }, proxy: { action: 'block' }, remoteControl: { action: 'warn' }, analysisTools: { action: 'block' } } },
  android: { vmp: { auto: true, maxMethods: 200 }, detections: { remoteControl: { action: 'warn' }, memoryTool: { action: 'warn' }, root: { action: 'block' }, emulator: { action: 'block' }, multiOpen: { action: 'block' }, proxy: { action: 'block' }, fridaPort: { action: 'block' }, screenCapture: { action: 'ignore', protectWindows: true }, mockLocation: { action: 'block' }, accessibility: { action: 'warn' }, screenShare: { action: 'block' }, usbDebug: { action: 'report' } } },
  ios: { vmp: { auto: true }, detections: { jailbreak: { action: 'block' }, fridaPort: { action: 'block' }, screenCapture: { action: 'report' }, mockLocation: { action: 'block' } } },
  harmony: { detections: { root: { action: 'block' }, emulator: { action: 'block' }, usbDebug: { action: 'report' }, screenCapture: { action: 'report', protectWindows: true }, proxy: { action: 'block' }, screenShare: { action: 'block' }, accessibility: { action: 'warn' }, multiOpen: { action: 'block' } } }
}
const SHIELD = join(HERE, '..')

export async function start({ port = 8790, data, local = false, token, host, quiet = false, plain = false } = {}) {
  const DATA = data || process.env.SHIELD_DATA || join(SHIELD, 'server-data')
  mkdirSync(join(DATA, 'jobs'), { recursive: true })
  const F = (n) => join(DATA, n)
  // 现场数据保护：服务器部署（或配置了主密钥的本机客户端）时，密钥、配置、构建记录在磁盘上加密；数据目录只有本用户可读写
  const SS = await import('../core/secure-store.mjs')
  let masterSource = ''
  if (!local || process.env.SHIELD_MASTER_KEY || process.env.SHIELD_MASTER_KEY_FILE) {
    // 数据目录是不是全新的（首次启动）：决定要不要迁移外部构建目录（见下）
    const freshData = !existsSync(F('master.check')) && !readdirSync(DATA).some((f) => /\.json$|\.pem$|^shield\.db$|^events\.jsonl$/.test(f))
    masterSource = SS.initMasterKey(DATA, F).source
    try {
      chmodSync(DATA, 0o700)
    } catch {}
    // 迁移：老版本留下的明文转成密文
    for (const f of readdirSync(DATA)) if (/\.json$|^server-key\.pem$|^server-ec\.pem$|^attest-secret$/.test(f) && statSync(F(f)).isFile()) SS.sealInPlace(F(f))
    const { BUILDS_DIR: BD } = await import('../core/build-record.mjs')
    // 构建目录归属：目录里的校验块记录它属于哪个主密钥。
    //   · 校验块解不开 → 构建目录是另一个主密钥加密的，拒绝启动（否则新老记录混着两个密钥，老记录再也读不出）
    //   · 没有校验块：数据目录是全新的（刚生成主密钥）而构建目录在数据目录之外且已有记录 → 不迁移、不认领，只提示
    //     （典型是同一台机器上临时起的服务器 / 测试：用临时主密钥把本机的构建记录加密，密钥随临时目录丢失，记录就再也读不出）
    const bchk = join(BD, '.master.check')
    let migrateBuilds = false
    if (existsSync(BD)) {
      const entries = readdirSync(BD).filter((d) => !d.startsWith('.'))
      if (existsSync(bchk)) {
        if (!SS.openSealed(readFileSync(bchk), '.master.check')) throw new Error(`构建目录 ${BD} 是另一个主密钥加密的：请用原主密钥启动（或设置 SHIELD_BUILDS_DIR 指向本服务器自己的构建目录）`)
        migrateBuilds = true
      } else if (process.env.SHIELD_MIGRATE_BUILDS !== '1' && ((entries.length && freshData && !resolve(BD).startsWith(resolve(DATA) + sep)) || (existsSync(F('builds.skip')) && readFileSync(F('builds.skip'), 'utf8') === resolve(BD)))) {
        // 记下这次没认领（之后用同一个数据目录重启也不认领，除非显式 SHIELD_MIGRATE_BUILDS=1）
        writeFileSync(F('builds.skip'), resolve(BD))
        if (!quiet) console.warn(`[shield] 构建目录 ${BD} 里已有 ${entries.length} 条记录、但数据目录是新的：不迁移加密（避免用新生成的主密钥加密别处的构建记录）。确认这是本服务器的构建目录后，设置 SHIELD_MIGRATE_BUILDS=1 再启动一次`)
      } else migrateBuilds = true
      if (migrateBuilds && !existsSync(bchk)) writeFileSync(bchk, SS.seal(Buffer.from('ok'), '.master.check'), { mode: 0o600 })
    }
    if (migrateBuilds)
      for (const d of readdirSync(BD)) {
        if (d.startsWith('.')) continue
        if (existsSync(join(BD, d, 'build.json'))) SS.sealInPlace(join(BD, d, 'build.json'))
        // 崩溃堆栈还原映射（源码映射 / 鸿蒙行号与名称缓存 / iOS 符号表 / SDK mapping）：等于反混淆对照表，同样加密
        const walk = (p) => {
          if (!existsSync(p)) return
          if (statSync(p).isDirectory()) for (const e of readdirSync(p)) walk(join(p, e))
          else if (/\.map$|^(lines|sourceMaps|nameCache|symbols)\.json$|^mapping\.txt$/.test(basename(p))) SS.sealInPlace(p)
        }
        for (const x of ['maps', 'harmony', 'symbols.json', 'mapping.txt']) walk(join(BD, d, x))
      }
  }
  // 配置类 JSON 读取缓存 1 秒（高并发上报时不再逐条读盘）；本进程写入时同步更新缓存
  const jcache = new Map()
  const readJson = (n, d) => {
    const c = jcache.get(n)
    if (c && Date.now() - c.t < 1000) return c.v === undefined ? d : c.v
    let v
    try {
      v = JSON.parse(SS.readMaybeSealed(F(n)).toString('utf8'))
    } catch {
      v = undefined
    }
    jcache.set(n, { t: Date.now(), v })
    return v === undefined ? d : v
  }
  const writeJson = (n, v) => {
    SS.writeMaybeSealed(F(n), JSON.stringify(v, null, 2))
    jcache.set(n, { t: Date.now(), v })
  }

  // ── 密钥与配置 ────────────────────────────────
  if (!existsSync(F('server-key.pem'))) {
    const { privateKey } = generateKeyPairSync('ed25519')
    SS.writeMaybeSealed(F('server-key.pem'), privateKey.export({ type: 'pkcs8', format: 'pem' }))
  }
  const serverKey = createPrivateKey(SS.readMaybeSealed(F('server-key.pem')))
  const serverPub = createPublicKey(serverKey).export({ type: 'spki', format: 'pem' }).toString()
  // 移动端用 ECDSA P-256 验签（Android 13 以下没有 Ed25519；iOS / 鸿蒙同样原生支持 P-256）
  if (!existsSync(F('server-ec.pem'))) {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
    SS.writeMaybeSealed(F('server-ec.pem'), privateKey.export({ type: 'pkcs8', format: 'pem' }))
  }
  const serverEc = createPrivateKey(SS.readMaybeSealed(F('server-ec.pem')))
  const serverEcPub = createPublicKey(serverEc).export({ type: 'spki', format: 'der' }).toString('base64')
  // 管理员令牌：只存摘要（adminTokenHash）；首次生成时在启动日志里显示一次，忘记了用 node shield.mjs admin-token --reset 重置
  let newAdminToken = ''
  const cfg = readJson('config.json', null) || (() => {
    newAdminToken = randomBytes(24).toString('base64url')
    const c = { adminTokenHash: createHash('sha256').update(newAdminToken).digest('hex'), maxDevicesPerLicense: 2, ticketHours: 24 }
    writeJson('config.json', c)
    return c
  })()
  if (cfg.adminToken && !cfg.adminTokenHash) {
    // 老版本明文存的令牌：转成摘要（令牌本身不变，管理员照常使用）
    cfg.adminTokenHash = createHash('sha256').update(cfg.adminToken).digest('hex')
    delete cfg.adminToken
    writeJson('config.json', cfg)
  }
  const adminToken = token || process.env.SHIELD_ADMIN_TOKEN || ''
  // 授权公钥：用来验证客户的 RUA1 授权码（与应用内置公钥同一把）
  const licensePub = (() => {
    if (process.env.SHIELD_LICENSE_PUBKEY) return process.env.SHIELD_LICENSE_PUBKEY
    for (const f of [F('license-public.pem'), join(PROJECT_ROOT, '密钥与密钥生成与步骤', '私钥', 'public.pem')]) if (existsSync(f)) return readFileSync(f, 'utf8')
    return ''
  })()

  // ── 存储 ────────────────────────────────────
  // 存储（BK-082）：SQLite（node:sqlite，批量事务写入）；没有 node:sqlite 时退回 JSON 文件
  const store = createStore(DATA)
  const event = (e) => store.event(e)
  const events = (limit = 300, type) => store.events(limit, type)
  const revoked = () => readJson('revoked.json', { devices: [], licenses: [] })
  const overrides = () => readJson('policy-overrides.json', { global: {}, builds: {} })
  // 风控引擎（BK-079 / 080）：特征库下发、熔断、交叉分析评分、风险情报、预警推送
  const rc = createRiskCtl({
    readJson,
    writeJson,
    event,
    deviceInfo: (id) => store.device(id),
    isRevoked: (id) => revoked().devices.includes(id),
    revokeDevice: (id) => {
      const r = revoked()
      if (!r.devices.includes(id)) r.devices.push(id)
      writeJson('revoked.json', r)
    }
  })

  // 盗版仿冒监测（BK-102）：渠道巡检 + 运行时上报（重签名的应用一启动就知道）+ 处置流程 + 下架时效 + 月报
  const piracy = createPiracy({ dataDir: DATA, readJson, writeJson, event, alert: (...a) => rc.alert(...a), log: (m) => !quiet && console.warn(m) })
  piracy.startTimer()

  // 应用完整性令牌（真 App + 真设备才签发；业务后台 / WAF 在线或离线验证）
  const tokenSvc = createTokenService({ readJson, writeJson, serverEc, serverEcPub, score: (id) => rc.score(id), deviceInfo: (id) => store.device(id), event })

  // ── 工具 ────────────────────────────────────
  const send = (res, code, body, type = 'application/json') => {
    const b = Buffer.isBuffer(body) ? body : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body))
    res.writeHead(code, { 'content-type': type, 'content-length': b.length, 'x-content-type-options': 'nosniff', 'cache-control': 'no-store' })
    res.end(b)
  }
  const signed = (res, req, data) => {
    const d = { ...data, nonce: req.body?.nonce, ts: Date.now() }
    const raw = canonical(d)
    // sig：Ed25519（桌面端，对 canonical(data) 验签）；raw + sigEc：ECDSA P-256（移动端，对 raw 原文验签后再解析）
    send(res, 200, { data: d, sig: edSign(serverKey, raw), raw, sigEc: sign('sha256', Buffer.from(raw), serverEc).toString('base64') })
  }
  const readBody = (req, limit = 2 << 20) =>
    new Promise((resolve, reject) => {
      const chunks = []
      let n = 0
      req.on('data', (c) => {
        n += c.length
        if (n > limit) {
          reject(new Error('body too large'))
          req.destroy()
        } else chunks.push(c)
      })
      req.on('end', () => resolve(Buffer.concat(chunks)))
      req.on('error', reject)
    })
  const saveUpload = (req, file, limit = 1 << 30) =>
    new Promise((resolve, reject) => {
      let n = 0
      const w = createWriteStream(file, { mode: 0o600 })
      req.on('data', (c) => {
        n += c.length
        if (n > limit) {
          req.destroy()
          reject(new Error('文件过大'))
        }
      })
      req.pipe(w)
      w.on('finish', () => resolve(n))
      w.on('error', reject)
    })
  const isAdmin = (req) => {
    const h = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '')
    if (!h) return false
    // 指定了令牌（参数 / 环境变量）就比令牌，否则比数据目录里存的摘要
    const a = adminToken ? Buffer.from(h) : Buffer.from(createHash('sha256').update(h).digest('hex'))
    const b = Buffer.from(adminToken || readJson('config.json', cfg).adminTokenHash || '')
    return b.length > 0 && a.length === b.length && timingSafeEqual(a, b)
  }

  // 构建插件包：优先用预先打好的（插件目录 dist/、数据目录缓存），但比引擎源码旧就重新打包——插件自带引擎，旧包会把旧引擎发给客户
  let srcStamp = { t: 0, at: 0 }
  const engineMtime = () => {
    if (Date.now() - srcStamp.at < 60000) return srcStamp.t
    let m = 0
    const walk = (p) => {
      let st
      try {
        st = statSync(p)
      } catch {
        return
      }
      if (st.isDirectory()) {
        for (const e of readdirSync(p)) if (!/^(node_modules|dist|out|build|test|fixtures|\.\w+)$/.test(e)) walk(join(p, e))
      } else if (/\.(mjs|ts|json|gradle|swift|c|h|inc|java)$/.test(p)) m = Math.max(m, st.mtimeMs)
    }
    for (const x of ['shield.mjs', 'policy.json', 'package.json', 'core', 'platforms', 'bin', 'android-plugin', 'hvigor-plugin', 'xcode-plugin']) walk(join(SHIELD, x))
    srcStamp = { t: m, at: Date.now() }
    return m
  }
  const pluginZip = async (kind, re, build) => {
    const cands = [join(SHIELD, kind, 'dist'), join(DATA, kind)].filter(existsSync).flatMap((d) => readdirSync(d).filter((x) => re.test(x)).map((x) => join(d, x)))
    const f = cands.sort((a, b) => statSync(a).mtimeMs - statSync(b).mtimeMs).pop()
    if (f && statSync(f).mtimeMs >= engineMtime()) return f
    return await build(join(DATA, kind))
  }

  // CI 令牌（最小权限，给流水线用）：只能提交加固任务、上传签名材料、查看 / 下载自己提交的任务、下载构建插件与 CI 客户端、查看授权状态；
  // 不能改策略、吊销、看设备与风险数据。数据目录 ci-tokens.json 只存令牌的 SHA-256；环境变量 SHIELD_CI_TOKEN 可再配一个（名称 env）
  const tokenHash = (t) => createHash('sha256').update(String(t)).digest('hex')
  const ciTokens = () => readJson('ci-tokens.json', [])
  const ciOf = (req) => {
    const h = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '')
    if (!h) return null
    const eq = (a, b) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b))
    if (process.env.SHIELD_CI_TOKEN && eq(h, process.env.SHIELD_CI_TOKEN)) return 'env'
    const hh = tokenHash(h)
    const t = ciTokens().find((x) => eq(x.sha256, hh))
    return t ? t.name : null
  }
  const CI_ALLOWED = (method, seg) =>
    (seg[0] === 'jobs' && method === 'POST' && seg[1] === 'auto') ||
    (seg[0] === 'jobs' && method === 'GET' && (!seg[2] || ['log', 'result', 'report'].includes(seg[2]))) ||
    (seg[0] === 'uploads' && method === 'POST') ||
    (['license', 'ci-client', 'engine', 'android-plugin', 'hvigor-plugin', 'xcode-plugin'].includes(seg[0]) && method === 'GET' && !seg[1])

  // 简单限流：每个 IP 每分钟 120 次客户端请求
  const rate = new Map()
  const limited = (ip) => {
    const m = Math.floor(Date.now() / 60000)
    const k = `${ip}|${m}`
    const n = (rate.get(k) || 0) + 1
    rate.set(k, n)
    if (rate.size > 5000) for (const key of rate.keys()) if (!key.endsWith(`|${m}`)) rate.delete(key)
    return n > (+process.env.SHIELD_RATE_PER_MIN || cfg.ratePerMin || 120)
  }

  // ── 客户端度量值核对（D-19 重打包 / 被改客户端识别） ───────────────
  const bcache = new Map() // 构建记录缓存 10 秒（含不存在）
  function checkMeasure(body) {
    const bid = String(body.buildId || '').replace(/[^\w-]/g, '')
    let c = bcache.get(bid)
    if (!c || Date.now() - c.t > 10_000) {
      let b = null
      try {
        b = loadBuild(bid)
      } catch {}
      c = { t: Date.now(), b }
      bcache.set(bid, c)
      if (bcache.size > 5000) bcache.clear()
    }
    const build = c.b
    if (!build) return { ok: false, reason: 'unknown-build' }
    const m = body.measure || {}
    const problems = []
    // 移动端构建：按构建记录里的 expect 逐项比对（安卓 = 签名证书 SHA-256）
    if (build.platform && build.platform !== 'electron') {
      for (const [k, v] of Object.entries(build.expect || {})) if (m[k] !== v) problems.push(k)
      return { ok: !problems.length, build, problems }
    }
    if (build.shell?.loaderHash && m.loader !== build.shell.loaderHash) problems.push('loader')
    if (m.wire !== undefined && m.wire !== build.fusePrefix) problems.push('fuse')
    const digests = Object.values(build.platforms || {}).map((p) => p.manifestDigest)
    if (digests.length && m.manifest && !digests.includes(m.manifest)) problems.push('manifest')
    if (!m.manifest) problems.push('manifest-missing')
    const headers = Object.values(build.platforms || {}).map((p) => p.asarHeaderHash)
    if (m.asarHeader && headers.length && !headers.includes(m.asarHeader)) problems.push('asar')
    return { ok: !problems.length, build, problems }
  }

  /** 客户端 IP：多进程模式下工作进程在本机转发，真实地址放在 x-forwarded-for（只信任来自 127.0.0.1 的） */
  const ipOf = (req) => {
    const r = req.socket.remoteAddress || ''
    if ((r === '127.0.0.1' || r === '::1' || r === '::ffff:127.0.0.1') && req.headers['x-forwarded-for']) return String(req.headers['x-forwarded-for']).split(',')[0].trim()
    return r
  }
  function touchDevice(body, req, extra = {}) {
    const id = String(body.device || '').slice(0, 64)
    if (!id) return
    const d = store.device(id)
    store.touch(id, { last: new Date().toISOString(), buildId: body.buildId, platform: body.platform, arch: body.arch, appVersion: body.appVersion, channel: body.channel || d?.channel || '', ip: req && typeof req === 'object' ? ipOf(req) : String(req || ''), ...extra })
  }
  /** 风险上报入库 + 风控（HTTP 与多进程汇总共用） */
  function ingestRisk(body, evs, ip, mc = checkMeasure(body)) {
    for (const e of evs) event({ type: 'risk', device: body.device, buildId: body.buildId, platform: body.platform, appVersion: body.appVersion, channel: body.channel || '', code: e.code, name: e.name, detail: e.detail, action: e.action })
    touchDevice(body, ip, { risks: (store.device(body.device)?.risks || 0) + evs.length, tampered: !mc.ok ? mc.problems : undefined })
    rc.onRisk(body, evs, ip, { tampered: !mc.ok && mc.reason !== 'unknown-build' })
    if (!mc.ok && mc.reason !== 'unknown-build') event({ type: 'tampered', device: body.device, buildId: body.buildId, problems: mc.problems })
  }

  // ── 平台官方设备证明 ──
  const attestSecret = () => {
    const f = F('attest-secret')
    if (!existsSync(f)) SS.writeMaybeSealed(f, randomBytes(32).toString('hex'))
    return Buffer.from(SS.readMaybeSealed(f).toString('utf8').trim(), 'hex')
  }
  const usedChallenges = new Map() // 挑战 → 过期时间（一次性；多进程模式下本接口只在主进程处理）
  async function platformAttest(body, ip, mc) {
    const { checkChallenge, verifyHarmony, verifyAppAttest, verifyPlayIntegrity } = await import('./attest/platform.mjs')
    const platform = String(body.platform || '')
    const app = String(body.app || '')
    const base = { device: body.device, buildId: body.buildId, platform, app }
    if (body.unavailable) {
      // 设备不支持（无 GMS / 模拟器 / 系统版本低 / 未在开发者后台开通）：如实记录，不计风险
      event({ type: 'attest-unavailable', ...base, reason: String(body.unavailable).slice(0, 200) })
      return { ok: false, unavailable: true }
    }
    const now = Date.now()
    for (const [c, t] of usedChallenges) if (t < now) usedChallenges.delete(c)
    const bad = checkChallenge(attestSecret(), String(body.challenge || ''), body.device)
    if (bad) return { ok: false, reason: bad }
    if (usedChallenges.has(body.challenge)) return { ok: false, reason: 'challenge-reused' }
    usedChallenges.set(body.challenge, now + 6 * 60_000)
    const conf = ((readJson('config.json', cfg).attest || {}).apps || {})[app] || {}
    let r
    try {
    if (platform === 'harmony') r = verifyHarmony(String(body.token || ''), { challenge: body.challenge, bundleName: app, certSha256: conf.harmony?.certSha256 })
    else if (platform === 'ios') r = conf.apple?.teamId ? verifyAppAttest(String(body.attestation || ''), String(body.keyId || ''), { challenge: body.challenge, teamId: conf.apple.teamId, bundleId: app, allowDevelopment: !!conf.apple.allowDevelopment }) : { ok: false, reason: 'server-no-apple-team' }
    else if (platform === 'android') r = verifyPlayIntegrity(String(body.token || ''), { challenge: body.challenge, packageName: app, ...(conf.play || {}) })
    else r = { ok: false, reason: 'platform' }
    } catch (e) {
      r = { ok: false, reason: `malformed:${String(e.message || e).slice(0, 60)}` } // 任何畸形输入都按校验失败处理，不让接口出错
    }
    // 服务端配置缺失属于部署问题，不算设备风险
    const config = /^server-/.test(r.reason || '')
    event({ type: r.ok ? 'attest-platform-ok' : config ? 'attest-config' : 'attest-platform-fail', ...base, reason: r.reason, env: r.environment, warnings: r.warnings })
    // 完整性令牌的 dev = attested 依据：24 小时内平台设备证明通过
    if (!config) touchDevice(body, ip, { pattest: r.ok ? Date.now() : 0 })
    if (!r.ok && !config) ingestRisk(body, [{ code: 'D23', name: 'attest', detail: `${platform}:${r.reason}`, action: 'report' }], ip, mc)
    return { ok: !!r.ok, reason: r.reason || '', ...(r.warnings?.length ? { warnings: r.warnings } : {}) }
  }

  function verifyLicense(token, machine) {
    if (!licensePub) return { ok: false, reason: 'server-no-license-key' }
    const [prefix, body, sig] = String(token || '').replace(/\s+/g, '').split('.')
    if (prefix !== 'RUA1' || !body || !sig) return { ok: false, reason: 'license-format' }
    if (!verify(null, Buffer.from(`${prefix}.${body}`), createPublicKey(licensePub), Buffer.from(sig, 'base64url'))) return { ok: false, reason: 'license-signature' }
    const p = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'))
    if (machine && p.m !== machine) return { ok: false, reason: 'license-machine' }
    if (Date.now() >= p.exp) return { ok: false, reason: 'license-expired' }
    if (revoked().licenses.includes(p.id)) return { ok: false, reason: 'license-revoked' }
    return { ok: true, payload: p }
  }

  // ── 加固任务（子进程运行 shield.mjs，日志实时落盘） ───────────────
  const jobs = new Map()
  for (const d of readdirSync(F('jobs'))) {
    const j = readJson(`jobs/${d}/job.json`, null)
    if (j) jobs.set(j.id, { ...j, state: j.state === 'running' ? 'failed' : j.state })
  }
  const saveJob = (j) => writeFileSync(join(F('jobs'), j.id, 'job.json'), JSON.stringify(j, null, 2))
  // 数据保留：加固任务目录（客户的安装包、产物、日志）超过保留天数删除；上传的签名材料超过保留小时删除（运行中的任务不动）
  const RETAIN_DAYS = process.env.SHIELD_JOB_RETENTION_DAYS !== undefined ? +process.env.SHIELD_JOB_RETENTION_DAYS : local ? 0 : 14
  const UPLOAD_TTL_H = +(process.env.SHIELD_UPLOAD_TTL_HOURS || 24)
  const sweep = (now = Date.now()) => {
    let jobsGone = 0
    let upsGone = 0
    if (RETAIN_DAYS > 0)
      for (const [id, j] of jobs) {
        const t = Date.parse(j.finishedAt || j.createdAt || '')
        if (j.state !== 'running' && t && now - t > RETAIN_DAYS * 86400_000) {
          rmSync(join(F('jobs'), id), { recursive: true, force: true })
          jobs.delete(id)
          jobsGone++
        }
      }
    if (existsSync(F('uploads')))
      for (const u of readdirSync(F('uploads'))) {
        const st = statSync(join(F('uploads'), u))
        if (now - st.mtimeMs > UPLOAD_TTL_H * 3600_000) rmSync(join(F('uploads'), u), { force: true }), upsGone++
      }
    if (jobsGone || upsGone) event({ type: 'retention', jobs: jobsGone, uploads: upsGone })
    return { jobs: jobsGone, uploads: upsGone }
  }
  // SaaS 自助注册与试用（H-12）：config.json 的 saas.enabled 打开
  // 在线租约（厂商授权服务器才开，见 server/lease.mjs）
  const leaseSvc = await (await import('./lease.mjs')).createLeaseService({ DATA, readJson, writeJson, event })
  const saas = createSaas({ DATA, readJson, writeJson, event, cfg: () => readJson('config.json', cfg), autoJob: (...a) => autoJob(...a), jobs, send, readBody })
  function runJob(kind, input, meta = {}) {
    const id = `${Date.now().toString(36)}-${randomBytes(3).toString('hex')}`
    const dir = join(F('jobs'), id)
    mkdirSync(dir, { recursive: true })
    const j = { id, kind, state: 'running', createdAt: new Date().toISOString(), ...meta }
    jobs.set(id, j)
    saveJob(j)
    return { id, dir, j }
  }
  function spawnShield(j, dir, args, cwd, after) {
    const logf = createWriteStream(join(dir, 'log.txt'))
    // 客户端（Electron）里 process.execPath 是 Electron 本身：以 Node 模式运行加固引擎
    // 服务器部署（非本地客户端）：加固时授权须含「服务器部署」
    const p = spawn(process.execPath, [join(SHIELD, 'shield.mjs'), ...args], { cwd, env: { ...process.env, FORCE_COLOR: '0', SHIELD_SERVER_MODE: local ? '' : '1', SHIELD_REPORT_COPY: join(dir, 'report'), ...(process.versions.electron ? { ELECTRON_RUN_AS_NODE: '1' } : {}) } })
    p.stdout.pipe(logf, { end: false })
    p.stderr.pipe(logf, { end: false })
    p.on('close', async (code) => {
      try {
        if (code === 0 && after) await after()
        j.state = code === 0 ? 'done' : 'failed'
      } catch (e) {
        logf.write(`\n✖ ${e.message}\n`)
        j.state = 'failed'
      }
      j.finishedAt = new Date().toISOString()
      // 用完即删的上传（CI 每次带来的签名证书等，cleanup=1）：不在服务器上长期留存签名材料
      for (const f of j.cleanup || []) rmSync(f, { force: true })
      delete j.cleanup
      logf.end()
      saveJob(j)
    })
  }
  /** 自动加固任务（管理员上传与 SaaS 共用）：hooks.meta 附加到任务、hooks.pre(输入文件, 任务) 返回拒绝原因、hooks.post(任务, 产物) 加固完成后、hooks.maxBytes 上传上限 */
  async function autoJob(req, u, hooks = {}) {
    // 拖进来什么都行：安装包（.apk .ipa .exe .dmg .AppImage .deb）或工程 zip（Xcode / 鸿蒙 / Electron），产出加固后的安装包或工程
    const name = basename(u.searchParams.get('name') || 'input.bin').replace(/[^\w.\-\u4e00-\u9fa5]/g, '_')
    const { id, dir, j } = runJob('auto', null, { name, preset: u.searchParams.get('preset') || 'standard', ...(hooks.meta || {}) })
    const input = join(dir, name)
    await saveUpload(req, input, hooks.maxBytes)
    // SaaS 合规检查（恶意样本哈希 / 扫描器 / 额度）：不通过直接拒绝，不进入加固
    if (hooks.pre) {
      const why = await hooks.pre(input, j)
      if (why) {
        j.state = 'rejected'
        j.error = why
        j.finishedAt = new Date().toISOString()
        saveJob(j)
        return { id, error: why }
      }
    }
    let target = input
    if (/\.zip$/i.test(name)) {
      const work = join(dir, 'in')
      mkdirSync(work)
      const { unzipSync } = await importFflate()
      for (const [n, b] of Object.entries(unzipSync(readFileSync(input)))) {
        if (n.endsWith('/') || n.split('/').includes('..') || n.startsWith('__MACOSX/')) continue
        const p = join(work, n)
        mkdirSync(dirname(p), { recursive: true })
        writeFileSync(p, b)
      }
      const isRoot = (d) => readdirSync(d).some((f) => f.endsWith('.xcodeproj') || f === 'build-profile.json5' || f === 'settings.gradle' || f === 'settings.gradle.kts' || f === 'app.json' || /\.html?$/i.test(f)) || (existsSync(join(d, 'package.json')) && existsSync(join(d, 'out')))
      // 混合应用包（同时有安卓与鸿蒙的安装包 / 工程）：整个解压目录交给加固，逐个产物处理
      const { isBundle } = await import('../platforms/bundle.mjs')
      if (isBundle(work)) {
        target = work
        j.bundle = true
      } else target = isRoot(work) ? work : join(work, readdirSync(work).find((d) => statSync(join(work, d)).isDirectory() && isRoot(join(work, d))) || '')
    }
    const ext = /\.(apk|ipa|aab|aar|jar|hap|hsp|exe|dmg|appimage|deb)$/i.exec(name)?.[1]
    const outName = ext ? name.replace(new RegExp(`\\.${ext}$`, 'i'), `-shield.${ext}`) : j.bundle ? `${basename(name).replace(/\.zip$/i, '')}-shield` : `${basename(target)}-shield`
    const out = join(dir, 'output', outName)
    mkdirSync(join(dir, 'output'), { recursive: true })
    const args = ['harden', target, '--out', out]
    // 参数：查询串或请求头 x-shield-<参数名>（口令等敏感参数请放请求头，查询串会进访问日志 / 代理日志）
    const q = (k) => {
      const h = req.headers[`x-shield-${k.toLowerCase()}`]
      if (h === undefined) return u.searchParams.get(k)
      try {
        return decodeURIComponent(String(h))
      } catch {
        return String(h)
      }
    }
    // 用户在界面上选的加固方向：输入不属于这些方向时直接报错，不会误加固
    if (/^[a-z,]{1,80}$/.test(q('target') || '')) args.push('--target', q('target'))
    if (q('ks')) args.push('--ks', join(F('uploads'), basename(q('ks'))), '--ks-pass', q('ksPass') || '', '--ks-alias', q('ksAlias') || '', '--key-pass', q('keyPass') || q('ksPass') || '')
    if (q('identity')) args.push('--identity', q('identity'))
    // 原生代码（C/C++）编译器级混淆：all 全部（性能损耗）/ key 只混淆关键函数 / off 关闭
    if (/^(all|key|off)$/.test(q('nativeObf') || '')) {
      args.push('--native-obf', q('nativeObf'))
      const kf = (q('keyFuncs') || '').split(/[,\s，、]+/).map((x) => x.trim()).filter((x) => /^[\w*?:.$~]{1,120}$/.test(x)).slice(0, 200)
      if (q('nativeObf') === 'key') args.push('--key-funcs', kf.join(','))
    }
    const chs = ext === 'apk' && (q('channels') || '').split(/[,\s，、]+/).map((x) => x.trim()).filter((x) => x && /^[\w.\-\u4e00-\u9fa5]{1,64}$/.test(x))
    const chDir = join(dir, 'output', 'channels')
    if (chs?.length) args.push('--channels', chs.join(','), '--out-dir', chDir)
    // 鸿蒙安装包：客户证书重签名材料（先经 /api/admin/uploads 上传）；改包加固（默认关闭，有审核风险）
    if (['hap', 'hsp'].includes(ext) && q('p12') && q('cert') && q('profile')) {
      const up = (k) => join(F('uploads'), basename(q(k)))
      args.push('--p12', up('p12'), '--p12-pass', q('p12Pass') || '', '--key-alias', q('keyAlias') || '', '--key-pass', q('hKeyPass') || q('p12Pass') || '', '--cert', up('cert'), '--profile', up('profile'))
    }
    const hapAbc = ['hap', 'hsp'].includes(ext) && q('pkgAbc') === '1'
    const hapSo = ['hap', 'hsp'].includes(ext) ? (q('soVmp') || '').split(/[,\s，、]+/).map((x) => x.trim()).filter((x) => x && /^[\w.$*?#+-]{1,200}$/.test(x)).slice(0, 200) : []
    // 代码虚拟化：指定类 / 方法（类全名、类全名#方法名、包名.*）
    const vmInc = ['apk', 'aab'].includes(ext) ? (q('vmp') || '').split(/[,\s，、]+/).map((x) => x.trim()).filter((x) => x && /^[\w.$*#<>]{1,200}$/.test(x)).slice(0, 200) : []
    if (j.preset === 'strict' || vmInc.length || hapAbc || hapSo.length) {
      const pol = JSON.parse(JSON.stringify(j.preset === 'strict' ? STRICT : {}))
      if (vmInc.length) pol.android = { ...(pol.android || {}), vmp: { ...(pol.android?.vmp || {}), include: vmInc } }
      if (hapAbc) pol.harmony = { ...(pol.harmony || {}), packageAbc: { enable: true } }
      if (hapSo.length) pol.harmony = { ...(pol.harmony || {}), soVmp: { include: hapSo } }
      const pf = join(dir, 'policy.json')
      writeFileSync(pf, JSON.stringify(pol))
      args.push('--policy', pf)
    }
    j.target = relative(dir, target)
    if (q('cleanup') === '1') j.cleanup = ['ks', 'p12', 'cert', 'profile'].filter((k) => q(k)).map((k) => join(F('uploads'), basename(q(k))))
    spawnShield(j, dir, args, dir, async () => {
      if (!existsSync(out)) throw new Error('没有产出文件')
      if (statSync(out).isDirectory()) {
        await zipDir(out, `${out}.zip`)
        j.result = `${outName}.zip`
      } else if (chs?.length && existsSync(chDir)) {
        // 多渠道：主包 + 各渠道包一起打成 zip 下载
        copyFileSync(out, join(chDir, outName))
        await zipDir(chDir, `${out}-channels.zip`)
        j.result = `${outName}-channels.zip`
      } else j.result = outName
      j.output = out
      if (hooks.post) await hooks.post(j, join(dir, 'output', j.result))
    })
    return { id }
  }

  async function zipDir(src, out) {
    const { zipSync } = await importFflate()
    const files = {}
    const walk = (d, pre = '') => {
      for (const e of readdirSync(d, { withFileTypes: true })) {
        const p = join(d, e.name)
        // 符号链接不打包（鸿蒙工程 oh_modules 里是指向目录的链接，读它会 EISDIR；依赖由 ohpm install 重新拉取）
        if (e.isSymbolicLink()) continue
        if (e.isDirectory()) walk(p, `${pre}${e.name}/`)
        else files[`${pre}${e.name}`] = readFileSync(p)
      }
    }
    walk(src)
    writeFileSync(out, Buffer.from(zipSync(files, { level: 6 })))
  }
  async function importFflate() {
    const { createRequire } = await import('module')
    try {
      return createRequire(join(PROJECT_ROOT, 'package.json'))('fflate')
    } catch {
      return createRequire(import.meta.url)('fflate')
    }
  }

  // ── 路由 ────────────────────────────────────
  // plain：多进程模式的内部上游端口（只监听 127.0.0.1），TLS 与客户端证书由前置工作进程负责
  const tlsCfg = plain ? null : cfg
  const server = createServerFor(tlsCfg, DATA, async (req, res) => {
    const u = new URL(req.url, 'http://x')
    const path = u.pathname
    try {
      // 在线租约（厂商授权服务器）
      if (path === '/api/lease' && leaseSvc) {
        if (req.method !== 'POST') return send(res, 405, { error: 'method' })
        if (limited(ipOf(req))) return send(res, 429, { error: 'rate' })
        const b = JSON.parse((await readBody(req, 64 << 10)).toString('utf8') || '{}')
        const r = leaseSvc.issue(b, ipOf(req))
        return send(res, r.status, r.status === 200 ? { lease: r.lease, exp: r.exp } : { error: r.error })
      }
      // 风险情报（BK-080，给业务系统 / 业务风控系统）：GET /api/intel/device/<设备号>，请求头 x-api-key = riskctl.json 的 intelKey
      if (path.startsWith('/api/intel/')) {
        const key = rc.config().intelKey
        if (!key || req.headers['x-api-key'] !== key) return send(res, 401, { error: 'unauthorized' })
        const seg = path.split('/').slice(3)
        if (seg[0] === 'device' && seg[1]) return send(res, 200, rc.score(decodeURIComponent(seg[1])))
        if (seg[0] === 'top') return send(res, 200, rc.topRisk(+(u.searchParams.get('limit') || 50)))
        return send(res, 404, { error: 'not found' })
      }
      // 完整性令牌在线验证（业务后台 / WAF 调用；请求头 x-slb-verifier: 验证方密钥）
      if (path === '/api/token/verify') {
        if (req.method !== 'POST') return send(res, 405, { error: 'method' })
        const b = JSON.parse((await readBody(req, 1 << 16)).toString('utf8') || '{}')
        const r = tokenSvc.verifyOnline(req.headers, b)
        return send(res, r.status, r.body)
      }
      // 客户端接口
      if (path.startsWith('/api/v1/')) {
        // 双向认证：配了 tls.clientCa 时，客户端接口必须出示该 CA 签发的客户端证书
        const cc = clientCert(req, tlsCfg)
        if (!cc.ok) {
          req.resume()
          return send(res, 403, { error: 'client-cert', reason: cc.reason })
        }
        if (req.method !== 'POST') return send(res, 405, { error: 'method' })
        if (limited(ipOf(req))) return send(res, 429, { error: 'rate' })
        req.body = JSON.parse((await readBody(req)).toString('utf8') || '{}')
        const body = req.body
        if (typeof body.nonce !== 'string' || Math.abs(Date.now() - Number(body.ts || 0)) > 10 * 60_000) return send(res, 400, { error: 'stale' })
        const mc = checkMeasure(body)
        if (!mc.ok && mc.problems?.includes('cert')) {
          try {
            piracy.onRuntime(body, ipOf(req), mc.problems)
          } catch {}
        }
        const rv = revoked()
        const devRevoked = rv.devices.includes(body.device)
        if (path === '/api/v1/risk') {
          const evs = Array.isArray(body.events) ? body.events.slice(0, 100) : []
          ingestRisk(body, evs, ipOf(req), mc)
          return signed(res, req, { ok: true })
        }
        if (path === '/api/v1/policy') {
          touchDevice(body, req)
          rc.onSeen(body, ipOf(req), 'policy')
          const o = overrides()
          // 熔断降级优先于人工配置（到期自动恢复）
          // 规范名 / 任一端的名字统一换成该端的名字（root ↔ jailbreak、screenShare ↔ mirror），保证同一策略三端行为一致
          const detections = translateDetections({ ...(o.global?.detections || {}), ...(o.builds?.[body.buildId]?.detections || {}), ...rc.fuseOverrides(body.buildId) }, body.platform)
          return signed(res, req, { policy: { detections, revoked: revoked().devices.includes(body.device), sigs: rc.sigsFor(body.platform) } })
        }
        if (path === '/api/v1/challenge') {
          rc.onSeen(body, ipOf(req), 'challenge')
          return signed(res, req, { challenge: makeChallenge(attestSecret(), body.device) })
        }
        if (path === '/api/v1/platform-attest') {
          rc.onSeen(body, ipOf(req), 'platform-attest')
          const r = await platformAttest(body, ipOf(req), mc)
          return signed(res, req, r)
        }
        if (path === '/api/v1/token') {
          rc.onSeen(body, ipOf(req), 'token')
          touchDevice(body, req)
          return signed(res, req, tokenSvc.issue(body, mc, devRevoked))
        }
        if (path === '/api/v1/attest') {
          rc.onSeen(body, ipOf(req), 'attest')
          const deny = (reason) => {
            event({ type: 'attest-deny', device: body.device, buildId: body.buildId, reason, problems: mc.problems })
            return signed(res, req, { ok: false, reason })
          }
          if (devRevoked) return deny('device-revoked')
          if (!mc.ok) return deny(mc.reason || `tampered:${mc.problems.join(',')}`)
          let lic = null
          if (body.license) {
            const v = verifyLicense(body.license, body.machine)
            if (!v.ok) return deny(v.reason)
            lic = v.payload
            // 一个授权码最多绑定 N 台设备（防共享）
            if (store.licenseDevices(lic.id, body.device) >= (cfg.maxDevicesPerLicense || 2)) return deny('license-device-limit')
          }
          const names = Array.isArray(body.names) ? body.names : []
          const want = names.length ? names : Object.keys(mc.build.secrets || {})
          const eph = generateKeyPairSync('x25519')
          const shared = diffieHellman({ privateKey: eph.privateKey, publicKey: createPublicKey({ key: Buffer.from(String(body.eph), 'base64'), format: 'der', type: 'spki' }) })
          const k = Buffer.from(hkdfSync('sha256', shared, Buffer.from(mc.build.buildId), Buffer.from('slb-shield/secret'), 32))
          const secrets = {}
          for (const n of want) {
            if (!mc.build.secrets?.[n]) continue
            const iv = randomBytes(12)
            const c = createCipheriv('aes-256-gcm', k, iv)
            c.setAAD(Buffer.from(n))
            const ct = Buffer.concat([c.update(Buffer.from(mc.build.secrets[n], 'base64')), c.final()])
            secrets[n] = Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64')
          }
          const ephPub = eph.publicKey.export({ type: 'spki', format: 'der' }).toString('base64')
          touchDevice(body, req, lic ? { licenseId: lic.id } : {})
          event({ type: 'attest-ok', device: body.device, buildId: body.buildId, license: lic?.id })
          return signed(res, req, { ok: true, eph: ephPub, secrets, expiresAt: Date.now() + (cfg.ticketHours || 24) * 3600_000 })
        }
        return send(res, 404, { error: 'not found' })
      }

      if (path === '/api/mode') return send(res, 200, { local })
      if (path === '/api/pubkey') return send(res, 200, serverPub, 'text/plain')
      if (path === '/api/pubkey-ec') return send(res, 200, serverEcPub, 'text/plain')
      if (path === '/healthz') return send(res, 200, { ok: true })
      if (path === '/' || path === '/tool') return send(res, 200, readFileSync(join(HERE, 'tool.html')), 'text/html; charset=utf-8')
      if (path === '/console') return send(res, 200, readFileSync(join(HERE, 'console.html')), 'text/html; charset=utf-8')
      // 使用引导（客户端与服务器共用；IDE 插件里自带同一份）
      if (path === '/guide') {
        res.writeHead(302, { location: '/guide/' })
        return res.end()
      }
      if (path === '/guide/') return send(res, 200, readFileSync(join(HERE, 'guide', 'index.html')), 'text/html; charset=utf-8')
      if (path.startsWith('/guide/img/')) {
        const f = join(HERE, 'guide', 'img', basename(decodeURIComponent(path.slice(11))))
        if (!/\.png$/.test(f) || !existsSync(f)) return send(res, 404, { error: 'not found' })
        res.writeHead(200, { 'content-type': 'image/png', 'content-length': statSync(f).size, 'cache-control': 'max-age=3600' })
        return createReadStream(f).pipe(res)
      }

      // SaaS 用户接口（注册 / 登录 / 实名 / 加固任务）
      if (path.startsWith('/api/saas/')) return await saas.handle(req, res, u, path, ipOf(req))
      // 管理接口
      if (path.startsWith('/api/admin/')) {
        const seg = path.split('/').slice(3)
        const ci = isAdmin(req) ? null : ciOf(req)
        if (!ci && !isAdmin(req)) return send(res, 401, { error: 'unauthorized' })
        if (ci && !CI_ALLOWED(req.method, seg)) return send(res, 403, { error: 'CI 令牌没有这个权限（只能提交 / 查看 / 下载自己的加固任务、下载插件与 CI 客户端、查看授权状态）' })
        // CI 令牌只能看自己提交的任务
        if (ci && seg[0] === 'jobs' && seg[1] && seg[1] !== 'auto' && (jobs.get(seg[1]) || {}).by !== ci) return send(res, 404, { error: 'job' })
        // 在线租约管理（厂商授权服务器）：最近签发、吊销 / 恢复
        if (seg[0] === 'leases' && leaseSvc) return send(res, 200, leaseSvc.recent())
        if (seg[0] === 'lease-revoke' && leaseSvc && req.method === 'POST') {
          const b = JSON.parse((await readBody(req)).toString('utf8') || '{}')
          if (!/^[\w-]{4,64}$/.test(String(b.id || ''))) return send(res, 400, { error: 'id' })
          return send(res, 200, { revoked: leaseSvc.revoke(String(b.id), !!b.undo) })
        }
        // 攻击取证：范围统计（?from=YYYY-MM-DD&to=YYYY-MM-DD，默认近 30 天）、设备画像与时间线、月报（?month=YYYY-MM&format=html|md|json）
        // 线上样本复盘 → 策略建议：GET 查看（?from=&to=&min=，默认近 30 天、≥ 3 台设备）；POST apply { ids, from, to } 按编号写入处置覆盖
        if (seg[0] === 'advice' && !ci) {
          const d = (x) => (/^\d{4}-\d{2}-\d{2}$/.test(x || '') ? x : null)
          const body = req.method === 'POST' ? JSON.parse((await readBody(req)).toString('utf8') || '{}') : {}
          const to = d(body.to) || d(u.searchParams.get('to')) || new Date().toISOString().slice(0, 10)
          const from = d(body.from) || d(u.searchParams.get('from')) || new Date(Date.parse(to) - 29 * 86400_000).toISOString().slice(0, 10)
          if (Date.parse(to) < Date.parse(from) || Date.parse(to) - Date.parse(from) > 400 * 86400_000) return send(res, 400, { error: '时间范围：from ≤ to，最长 400 天' })
          const minDevices = Math.max(1, +(body.min || u.searchParams.get('min') || 3))
          const r = advise({ store, builds: listBuilds(), overrides: overrides() }, { from, to, minDevices })
          if (req.method === 'POST' && seg[1] === 'apply') {
            const a = applyAdvice(overrides(), r.suggestions, Array.isArray(body.ids) ? body.ids : [])
            if (a.applied.length) {
              writeJson('policy-overrides.json', a.overrides)
              event({ type: 'admin', action: 'advice-apply', applied: a.applied.map((x) => `${x.id}:${x.name}:${x.from}->${x.to}`), from, to })
            }
            return send(res, 200, { applied: a.applied, skipped: a.skipped, overrides: a.overrides })
          }
          return send(res, 200, r)
        }
        if (seg[0] === 'forensics' && !ci) {
          const fd = { store, score: (id) => rc.score(id), revoked, ipsOf: (id) => rc.ipsOf(id), builds: listBuilds(), overrides: overrides() }
          if (seg[1] === 'device' && seg[2]) return send(res, 200, deviceProfile(fd, decodeURIComponent(seg[2])))
          if (seg[1] === 'report') {
            const month = u.searchParams.get('month') || new Date().toISOString().slice(0, 7)
            let r
            try {
              r = monthlyReport(fd, month)
            } catch (e) {
              return send(res, 400, { error: e.message })
            }
            const fmt = u.searchParams.get('format') || 'html'
            if (fmt === 'md') return send(res, 200, r.md, 'text/markdown; charset=utf-8')
            if (fmt === 'json') return send(res, 200, r.data)
            return send(res, 200, r.html, 'text/html; charset=utf-8')
          }
          const d = (s) => (/^\d{4}-\d{2}-\d{2}$/.test(s || '') ? s : null)
          const to = d(u.searchParams.get('to')) || new Date().toISOString().slice(0, 10)
          const from = d(u.searchParams.get('from')) || new Date(Date.parse(to) - 29 * 86400_000).toISOString().slice(0, 10)
          if (Date.parse(to) - Date.parse(from) > 400 * 86400_000 || Date.parse(to) < Date.parse(from)) return send(res, 400, { error: '时间范围：from ≤ to，最长 400 天' })
          return send(res, 200, forensicsAggregate(fd, from, to))
        }
        // 盗版仿冒监测：GET 概况；PUT config；POST genuine（上传正版安装包，?name=&keywords=a,b）；DELETE genuine/<id>；
        //   POST check（上传可疑安装包即时判定，?market=&page=）；POST scan（立即巡检，?source=）；POST recheck；GET findings（?kind=&status=&open=1）；
        //   GET findings/<id>（?format=json|html|letter 证据 / 下架申请函）；GET findings/<id>/icon；POST findings/<id>/status {status, note}；
        //   GET report?month=YYYY-MM&format=html|md|json；GET genuine/<id>/icon
        if (seg[0] === 'piracy' && !ci) {
          const q = (k) => u.searchParams.get(k) || ''
          try {
            if (!seg[1] && req.method === 'GET') {
              const all = piracy.list({ all: true })
              const by = (f) => all.reduce((o, x) => ((o[f(x)] = (o[f(x)] || 0) + 1), o), {})
              return send(res, 200, { config: piracy.config(), kinds: PIRACY_KIND, statuses: PIRACY_STATUS, total: all.filter((x) => x.kind !== 'genuine').length, byKind: by((x) => x.kind), byStatus: by((x) => x.status), open: piracy.list({ open: true }).length, lastScan: piracy.lastScan() })
            }
            if (seg[1] === 'config' && req.method === 'PUT') {
              event({ type: 'admin', action: 'piracy-config' })
              return send(res, 200, piracy.setConfig(JSON.parse((await readBody(req)).toString('utf8') || '{}')))
            }
            if (seg[1] === 'genuine' && req.method === 'POST') {
              const buf = await readBody(req, (piracy.config().maxDownloadMB || 300) << 20)
              return send(res, 200, piracy.addGenuine(buf, { name: q('name') || undefined, keywords: q('keywords') ? q('keywords').split(/[,，]/).map((s) => s.trim()) : [], file: q('file') }))
            }
            if (seg[1] === 'genuine' && seg[2] && seg[3] === 'icon') {
              const b = piracy.iconOf(seg[2])
              return b ? send(res, 200, b, 'image/png') : send(res, 404, { error: 'icon' })
            }
            if (seg[1] === 'genuine' && seg[2] && req.method === 'DELETE') return send(res, 200, { removed: piracy.removeGenuine(decodeURIComponent(seg[2])) })
            if (seg[1] === 'check' && req.method === 'POST') {
              const buf = await readBody(req, (piracy.config().maxDownloadMB || 300) << 20)
              return send(res, 200, piracy.analyze(buf, { type: 'manual', market: q('market'), page: q('page'), url: q('url'), file: q('file') }))
            }
            if (seg[1] === 'scan' && req.method === 'POST') return send(res, 200, await piracy.scan(q('source') || undefined))
            if (seg[1] === 'recheck' && req.method === 'POST') return send(res, 200, await piracy.recheck())
            if (seg[1] === 'report') {
              const r = piracy.monthlyReport(q('month') || new Date().toISOString().slice(0, 7))
              const fmt = q('format') || 'html'
              if (fmt === 'md') return send(res, 200, r.md, 'text/markdown; charset=utf-8')
              if (fmt === 'json') return send(res, 200, r.data)
              return send(res, 200, r.html, 'text/html; charset=utf-8')
            }
            if (seg[1] === 'findings' && !seg[2]) return send(res, 200, piracy.list({ kind: q('kind'), status: q('status'), open: q('open') === '1', all: q('all') === '1' }))
            if (seg[1] === 'findings' && seg[2] && seg[3] === 'icon') {
              const b = piracy.iconOf(seg[2])
              return b ? send(res, 200, b, 'image/png') : send(res, 404, { error: 'icon' })
            }
            if (seg[1] === 'findings' && seg[2] && seg[3] === 'status' && req.method === 'POST') {
              const b = JSON.parse((await readBody(req)).toString('utf8') || '{}')
              return send(res, 200, piracy.setStatus(decodeURIComponent(seg[2]), String(b.status || ''), b.note || ''))
            }
            if (seg[1] === 'findings' && seg[2]) {
              const fmt = q('format')
              if (!fmt) {
                const x = piracy.get(decodeURIComponent(seg[2]))
                return x ? send(res, 200, x) : send(res, 404, { error: 'finding' })
              }
              const e = piracy.evidence(decodeURIComponent(seg[2]), fmt)
              return send(res, 200, e.body, e.type)
            }
          } catch (e) {
            return send(res, 400, { error: e.message })
          }
          return send(res, 404, { error: 'not found' })
        }
        // 完整性令牌：POST 新建验证方密钥（只这次显示）；GET 离线验证材料（服务端公钥、令牌密钥，只给管理员）
        if (seg[0] === 'token-verifier' && !ci && req.method === 'POST') {
          event({ type: 'admin', action: 'token-verifier-create' })
          return send(res, 200, { key: tokenSvc.newVerifierKey() })
        }
        if (seg[0] === 'token-keys' && !ci) return send(res, 200, { ecPub: serverEcPub, tokenKey: tokenSvc.tokenKey(), conf: tokenSvc.conf() })
        // CI 令牌管理（只有管理员）：GET 列表、POST {name} 新建（令牌只在这次返回）、DELETE /ci-tokens/<名称> 吊销
        if (seg[0] === 'ci-tokens') {
          const list = ciTokens()
          if (req.method === 'POST') {
            const b = JSON.parse((await readBody(req)).toString('utf8') || '{}')
            const name = String(b.name || '').trim()
            if (!/^[\w.\-\u4e00-\u9fa5]{1,40}$/.test(name) || name === 'env') return send(res, 400, { error: '名称：1–40 个字母、数字、汉字、. _ -' })
            if (list.some((x) => x.name === name)) return send(res, 400, { error: '已有同名令牌' })
            const token = `slbci_${randomBytes(24).toString('base64url')}`
            writeJson('ci-tokens.json', [...list, { name, sha256: tokenHash(token), createdAt: new Date().toISOString() }])
            event({ type: 'admin', action: 'ci-token-create', name })
            return send(res, 200, { name, token })
          }
          if (req.method === 'DELETE' && seg[1]) {
            const name = decodeURIComponent(seg[1])
            writeJson('ci-tokens.json', list.filter((x) => x.name !== name))
            event({ type: 'admin', action: 'ci-token-revoke', name })
            return send(res, 200, { ok: true })
          }
          return send(res, 200, [...list.map(({ name, createdAt }) => ({ name, createdAt })), ...(process.env.SHIELD_CI_TOKEN ? [{ name: 'env', createdAt: '', fromEnv: true }] : [])])
        }
        // 加固引擎包（CI 本地加固用：流水线下载后 npm install --omit=dev，再 node shield.mjs harden …；授权用 SHIELD_LICENSE）
        if (seg[0] === 'engine') {
          const f = await pluginZip('engine', /\.zip$/, async (d) => {
            const { engineDir } = await import('../hvigor-plugin/lib.mjs')
            const src = engineDir()
            mkdirSync(d, { recursive: true })
            for (const x of readdirSync(d)) rmSync(join(d, x), { force: true })
            const ver = JSON.parse(readFileSync(join(SHIELD, 'package.json'), 'utf8')).version || '1.0.0'
            const out = join(d, `SLB-Shield-engine-${ver}.zip`)
            await zipDir(src, out)
            return out
          })
          res.writeHead(200, { 'content-type': 'application/zip', 'content-length': statSync(f).size, 'content-disposition': `attachment; filename*=UTF-8''${encodeURIComponent(basename(f))}` })
          return createReadStream(f).pipe(res)
        }
        // CI 客户端（单文件、零依赖）：流水线里下载后 node shield-ci.mjs harden …
        if (seg[0] === 'ci-client') {
          const f = join(SHIELD, 'ci', 'shield-ci.mjs')
          if (!existsSync(f)) return send(res, 404, { error: 'no ci client' })
          return send(res, 200, readFileSync(f), 'text/javascript; charset=utf-8')
        }
        if (seg[0] === 'saas') return await saas.admin(req, res, seg.slice(1))
        // 商业授权：查看状态 / 安装授权（开源版没有授权检查）
        if (seg[0] === 'license') {
          const { EDITION } = await import('../core/edition.mjs')
          if (EDITION !== 'commercial') return send(res, 200, { edition: EDITION, ok: true })
          const L = await import('../core/license.mjs')
          if (req.method === 'POST') {
            const b = JSON.parse((await readBody(req)).toString('utf8') || '{}')
            const r = L.installLicense(String(b.token || ''))
            if (!r.ok) return send(res, 400, { ok: false, error: r.reason })
          }
          const st = L.licenseStatus()
          const l = st.lic || {}
          return send(res, 200, { edition: EDITION, ok: st.ok, reason: st.reason || '', machine: st.machine, customer: l.customer, id: l.id, expires: l.expires, daysLeft: st.daysLeft, platforms: l.platforms, server: !!l.server, serverNeeded: !local, maxApps: l.maxApps || 0, apps: st.apps || 0, allowApps: l.apps || [] })
        }
        if (seg[0] === 'overview') {
          const ds = store.deviceStats()
          const byCode = {}
          for (const r of store.countByName('risk', 5000)) byCode[`${r.code} ${r.name}`] = r.n
          return send(res, 200, {
            serverPublicKey: serverPub,
            serverEcPublicKey: serverEcPub,
            store: store.kind,
            devices: ds.total,
            activeToday: ds.activeToday,
            tamperedDevices: ds.tampered,
            riskEvents: store.count('risk'),
            byCode,
            harden: hardenStats(),
            builds: listBuilds().length,
            jobs: [...jobs.values()].filter((j) => j.state === 'running').length
          })
        }
        if (seg[0] === 'directions') {
          // 加固方向（统一入口用）：公共能力 + 各方向专用实现 + 本机环境是否满足
          const { COMMON, DIRECTIONS } = await import('../platforms/index.mjs')
          const env = (await import('../core/env.mjs')).checkEnv()
          return send(res, 200, { common: COMMON, platform: env.platform, directions: Object.entries(DIRECTIONS).map(([id, d]) => ({ id, name: d.name, dir: d.dir, status: d.status, inputs: d.inputs, features: d.features, uses: d.uses, env: env.directions[id] })) })
        }
        if (seg[0] === 'events') return send(res, 200, events(+(u.searchParams.get('limit') || 300), u.searchParams.get('type') || undefined))
        if (seg[0] === 'devices') return send(res, 200, store.devices(+(u.searchParams.get('limit') || 1000)))
        if (seg[0] === 'history') return send(res, 200, history().slice(-300).reverse())
        if (seg[0] === 'builds' && req.method === 'GET') return send(res, 200, listBuilds().map(({ seed, secrets, ...b }) => ({ ...b, secrets: Object.keys(secrets || {}) })))
        if (seg[0] === 'builds' && req.method === 'POST') {
          // 本地加固后把构建记录推到服务端（含在线托管密钥）
          const rec = JSON.parse((await readBody(req, 8 << 20)).toString('utf8'))
          if (!/^[\w-]+$/.test(rec.buildId || '')) return send(res, 400, { error: 'buildId' })
          saveBuild(rec)
          return send(res, 200, { ok: true })
        }
        if (seg[0] === 'policy') {
          if (req.method === 'PUT') {
            const v = JSON.parse((await readBody(req)).toString('utf8'))
            writeJson('policy-overrides.json', v)
            event({ type: 'admin', action: 'policy-update' })
          }
          return send(res, 200, overrides())
        }
        if (seg[0] === 'revoke') {
          const v = JSON.parse((await readBody(req)).toString('utf8') || '{}')
          const r = revoked()
          const list = v.kind === 'license' ? r.licenses : r.devices
          if (v.undo) list.splice(list.indexOf(v.id) >>> 0, list.includes(v.id) ? 1 : 0)
          else if (v.id && !list.includes(v.id)) list.push(v.id)
          writeJson('revoked.json', r)
          event({ type: 'admin', action: v.undo ? 'unrevoke' : 'revoke', kind: v.kind, id: v.id })
          return send(res, 200, r)
        }
        if (seg[0] === 'revoked') return send(res, 200, revoked())
        if (seg[0] === 'signatures') {
          if (req.method === 'PUT') return send(res, 200, rc.setSignatures(JSON.parse((await readBody(req)).toString('utf8'))))
          return send(res, 200, rc.signatures())
        }
        if (seg[0] === 'riskctl') {
          if (req.method === 'PUT') {
            rc.setConfig(JSON.parse((await readBody(req)).toString('utf8')))
            event({ type: 'admin', action: 'riskctl-update' })
          }
          return send(res, 200, { config: rc.config(), fuses: rc.state.fuses })
        }
        if (seg[0] === 'fuse' && req.method === 'DELETE') {
          rc.resetFuse(u.searchParams.get('build') || '', u.searchParams.get('name') || '')
          return send(res, 200, { ok: true })
        }
        if (seg[0] === 'consistency') {
          const o = overrides()
          return send(res, 200, consistency(listBuilds(), (id) => ({ ...(o.global?.detections || {}), ...(o.builds?.[id]?.detections || {}) })))
        }
        if (seg[0] === 'intel') return send(res, 200, seg[1] ? rc.score(decodeURIComponent(seg[1])) : rc.topRisk(+(u.searchParams.get('limit') || 50)))
        if (seg[0] === 'uploads' && req.method === 'POST') {
          // 先上传签名证书等附件，返回引用号；加固任务里用 ks=<引用号>
          mkdirSync(F('uploads'), { recursive: true })
          const ref = `${Date.now().toString(36)}-${randomBytes(4).toString('hex')}-${basename(u.searchParams.get('name') || 'file').replace(/[^\w.\-]/g, '_')}`
          await saveUpload(req, join(F('uploads'), ref), 64 << 20)
          return send(res, 200, { ref })
        }
        // 鸿蒙构建插件：下载插件包；本地客户端还可一键装进 / 移出指定工程（只在本机模式开放，会写本机磁盘）
        if (seg[0] === 'hvigor-plugin') {
          const plug = await import('../hvigor-plugin/lib.mjs')
          if (req.method === 'POST' && seg[1] === 'install') {
            if (!local) return send(res, 403, { error: '只有本地客户端可以直接装进工程，请下载插件包后在本机安装' })
            const b = JSON.parse((await readBody(req)).toString('utf8') || '{}')
            try {
              if (b.remove) {
                plug.uninstall(String(b.dir || ''))
                return send(res, 200, { ok: true, msg: '已移除：hvigorfile.ts 已还原，slbshield/records 构建记录保留' })
              }
              const r = plug.install(String(b.dir || ''))
              return send(res, 200, { ok: true, msg: `已装入 ${r.home}${r.hvigorfile === 'already' ? '（hvigorfile.ts 已含插件）' : '；hvigorfile.ts 已加入插件（原文件已备份）'}。在 DevEco 里构建 release 包即自动加固。` })
            } catch (e) {
              return send(res, 400, { ok: false, error: e.message })
            }
          }
          const f = await pluginZip('hvigor-plugin', /\.zip$/, async (d) => (await import('../hvigor-plugin/pack.mjs')).pack(d))
          res.writeHead(200, { 'content-type': 'application/zip', 'content-length': statSync(f).size, 'content-disposition': `attachment; filename*=UTF-8''${encodeURIComponent(basename(f))}` })
          return createReadStream(f).pipe(res)
        }
        // iOS Xcode 插件：下载插件包（Swift 包 + 自带引擎）；本地客户端还可直接把加固接入 / 移出指定 Xcode 工程
        if (seg[0] === 'xcode-plugin') {
          const xp = await import('../xcode-plugin/lib.mjs')
          if (req.method === 'POST' && seg[1] === 'install') {
            if (!local) return send(res, 403, { error: '只有本地客户端可以直接接入工程，请下载插件包后在 Xcode 里添加' })
            const b = JSON.parse((await readBody(req)).toString('utf8') || '{}')
            try {
              if (b.remove) {
                const r = xp.uninstall(String(b.dir || ''))
                return send(res, 200, { ok: true, msg: `已从 ${r.proj} 移除：编译设置已还原（slbshield/config.json 等保留）` })
              }
              const r = await xp.install(String(b.dir || ''))
              return send(res, 200, { ok: true, msg: `已接入 ${r.proj}（改动 ${r.changed} 个构建配置）。之后 Release 构建 / Product → Archive 即自动加固，Debug 不受影响。` })
            } catch (e) {
              return send(res, 400, { ok: false, error: e.message })
            }
          }
          const f = await pluginZip('xcode-plugin', /\.zip$/, async (d) => {
            const { spawnSync } = await import('child_process')
            spawnSync(process.execPath, [join(HERE, '..', 'xcode-plugin', 'pack.mjs'), d], { encoding: 'utf8', timeout: 300000 })
            return existsSync(d) ? readdirSync(d).filter((x) => x.endsWith('.zip')).map((x) => join(d, x)).pop() : null
          }).catch(() => null)
          if (!f) return send(res, 500, { error: '生成 Xcode 插件包失败' })
          res.writeHead(200, { 'content-type': 'application/zip', 'content-length': statSync(f).size, 'content-disposition': `attachment; filename*=UTF-8''${encodeURIComponent(basename(f))}` })
          return createReadStream(f).pipe(res)
        }
        // 安卓 Gradle 构建插件：下载插件包（Gradle 脚本插件 + 自带引擎）；本地客户端还可直接把加固接入 / 移出指定安卓工程
        if (seg[0] === 'android-plugin') {
          const ap = await import('../android-plugin/lib.mjs')
          if (req.method === 'POST' && seg[1] === 'install') {
            if (!local) return send(res, 403, { error: '只有本地客户端可以直接接入工程，请下载插件包后运行里面的安装脚本' })
            const b = JSON.parse((await readBody(req)).toString('utf8') || '{}')
            try {
              const rel = (r, a) => a.map((f) => f.slice(r.length + 1)).join('、')
              if (b.remove) {
                const r = ap.uninstall(String(b.dir || ''))
                return send(res, 200, { ok: true, msg: `已从 ${r.root} 移除：${rel(r.root, r.apps)} 已还原（slbshield/config.json、policy.json、报告与构建记录保留）` })
              }
              const r = await ap.install(String(b.dir || ''))
              return send(res, 200, { ok: true, msg: `已接入 ${r.root}：${rel(r.root, r.apps)}${r.patched.length ? '' : '（已接入过，引擎已更新）'}。在 Android Studio 里 Sync 一次，之后 assembleRelease / bundleRelease / Generate Signed Bundle / APK 即自动加固，debug 不受影响。` })
            } catch (e) {
              return send(res, 400, { ok: false, error: e.message })
            }
          }
          const f = await pluginZip('android-plugin', /\.zip$/, async (d) => (await import('../android-plugin/pack.mjs')).pack(d))
          res.writeHead(200, { 'content-type': 'application/zip', 'content-length': statSync(f).size, 'content-disposition': `attachment; filename*=UTF-8''${encodeURIComponent(basename(f))}` })
          return createReadStream(f).pipe(res)
        }
        // 鸿蒙 DevEco IDE 插件（出现在 DevEco 插件列表、带图形化设置页）：用预先打好的安装包；本机装了 DevEco 时现场编译
        if (seg[0] === 'deveco-plugin') {
          const out = join(HERE, '..', 'platforms', 'harmony', 'deveco-plugin', 'out')
          const pick = () => (existsSync(out) ? readdirSync(out).filter((x) => /^SLB-Shield-DevEco.*\.zip$/.test(x)).map((x) => join(out, x)).sort().pop() : null)
          let f = pick()
          if (!f && existsSync('/Applications/DevEco-Studio.app/Contents/jbr')) {
            const { spawnSync } = await import('child_process')
            spawnSync('sh', [join(HERE, '..', 'platforms', 'harmony', 'deveco-plugin', 'build.sh')], { encoding: 'utf8', timeout: 300000 })
            f = pick()
          }
          if (!f) return send(res, 404, { error: '这台服务器上没有 DevEco，无法生成 IDE 插件：请从发布页下载，或在装有 DevEco 的电脑上执行 sh platforms/harmony/deveco-plugin/build.sh' })
          res.writeHead(200, { 'content-type': 'application/zip', 'content-length': statSync(f).size, 'content-disposition': `attachment; filename*=UTF-8''${encodeURIComponent(basename(f))}` })
          return createReadStream(f).pipe(res)
        }
        // Android Studio 插件（出现在插件列表、顶部 SLB-Shield 菜单、图形化设置页）：用预先打好的安装包；本机装了 Android Studio 时现场编译
        if (seg[0] === 'studio-plugin') {
          const out = join(HERE, '..', 'android-plugin', 'studio', 'out')
          const pick = () => (existsSync(out) ? readdirSync(out).filter((x) => /^SLB-Shield-AndroidStudio.*\.zip$/.test(x)).map((x) => join(out, x)).sort().pop() : null)
          let f = pick()
          if (!f && existsSync('/Applications/Android Studio.app/Contents/jbr')) {
            const { spawnSync } = await import('child_process')
            spawnSync('sh', [join(HERE, '..', 'android-plugin', 'studio', 'build.sh')], { encoding: 'utf8', timeout: 300000 })
            f = pick()
          }
          if (!f) return send(res, 404, { error: '这台服务器上没有 Android Studio 插件安装包：请从发布页下载，或在装有 Android Studio 的电脑上执行 sh android-plugin/studio/build.sh 后放到 android-plugin/studio/out/；也可以改用「下载安卓插件」（Gradle 构建插件，效果相同）' })
          res.writeHead(200, { 'content-type': 'application/zip', 'content-length': statSync(f).size, 'content-disposition': `attachment; filename*=UTF-8''${encodeURIComponent(basename(f))}` })
          return createReadStream(f).pipe(res)
        }
        if (seg[0] === 'jobs') {
          if (req.method === 'POST' && seg[1] === 'auto') {
            const r = await autoJob(req, u, ci ? { meta: { by: ci } } : {})
            if (ci) event({ type: 'ci', action: 'job', name: ci, id: r.id })
            return send(res, 200, r)
          }
          if (req.method === 'POST' && seg[1] === 'harden') {
            const { id, dir, j } = runJob('harden', null, { name: u.searchParams.get('name') || 'upload.zip' })
            const work = join(dir, 'work')
            mkdirSync(work)
            if (String(req.headers['content-type']).includes('json')) {
              // 私有化部署在打包机上：直接指定本机工程目录（就地加固）
              const v = JSON.parse((await readBody(req)).toString('utf8'))
              if (!v.path || !existsSync(join(v.path, 'out'))) return send(res, 400, { error: '目录里没有 out/' })
              j.path = v.path
              spawnShield(j, dir, ['prepare', '--root', v.path], v.path)
              return send(res, 200, { id })
            }
            await saveUpload(req, join(dir, 'input.zip'))
            const { unzipSync } = await importFflate()
            const files = unzipSync(readFileSync(join(dir, 'input.zip')))
            for (const [n, b] of Object.entries(files)) {
              if (n.endsWith('/') || n.includes('..')) continue
              const p = join(work, n)
              mkdirSync(dirname(p), { recursive: true })
              writeFileSync(p, b)
            }
            const root = existsSync(join(work, 'out')) ? work : join(work, readdirSync(work).find((d) => existsSync(join(work, d, 'out'))) || '')
            spawnShield(j, dir, ['prepare', '--root', root], root, () => zipDir(join(root, 'out'), join(dir, 'result.zip')))
            return send(res, 200, { id })
          }
          if (req.method === 'POST' && seg[1] === 'scan') {
            const name = basename(u.searchParams.get('name') || 'package.bin').replace(/[^\w.\-一-龥]/g, '_')
            const { id, dir, j } = runJob('scan', null, { name })
            await saveUpload(req, join(dir, name))
            spawnShield(j, dir, ['scan', join(dir, name)], dir, null)
            return send(res, 200, { id })
          }
          if (!seg[1]) return send(res, 200, [...jobs.values()].filter((x) => !ci || x.by === ci).sort((a, b) => b.createdAt.localeCompare(a.createdAt)).slice(0, 100))
          const j = jobs.get(seg[1])
          if (!j) return send(res, 404, { error: 'job' })
          const dir = join(F('jobs'), j.id)
          if (seg[2] === 'log') return send(res, 200, existsSync(join(dir, 'log.txt')) ? readFileSync(join(dir, 'log.txt')) : '', 'text/plain; charset=utf-8')
          if (seg[2] === 'report') {
            // 本任务的加固报告（JSON；?format=html 为网页版）；一个任务产出多个报告时（混合应用）取最后一个
            const rd = join(dir, 'report')
            const ext = u.searchParams.get('format') === 'html' ? '.html' : '.json'
            const f = existsSync(rd) ? readdirSync(rd).filter((x) => x.endsWith(ext)).sort().pop() : null
            if (!f) return send(res, 404, { error: 'no report' })
            return send(res, 200, readFileSync(join(rd, f)), ext === '.html' ? 'text/html; charset=utf-8' : 'application/json; charset=utf-8')
          }
          if (seg[2] === 'result') {
            const f = j.result ? join(dir, 'output', j.result) : join(dir, 'result.zip')
            if (!existsSync(f)) return send(res, 404, { error: 'no result' })
            const fname = j.result || `hardened-${j.id}.zip`
            res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': statSync(f).size, 'content-disposition': `attachment; filename*=UTF-8''${encodeURIComponent(fname)}` })
            return createReadStream(f).pipe(res)
          }
          if (seg[2] === 'reveal' && local) {
            // 本地客户端：在 Finder / 资源管理器里显示产出文件
            const f = j.result ? join(dir, 'output', j.result) : dir
            if (process.platform === 'darwin') spawn('open', ['-R', f])
            else if (process.platform === 'win32') spawn('explorer', [`/select,${f}`])
            else spawn('xdg-open', [dirname(f)])
            return send(res, 200, { ok: true, path: f })
          }
          if (req.method === 'DELETE') {
            rmSync(dir, { recursive: true, force: true })
            jobs.delete(j.id)
            return send(res, 200, { ok: true })
          }
          return send(res, 200, j)
        }
        return send(res, 404, { error: 'not found' })
      }
      send(res, 404, { error: 'not found' })
    } catch (e) {
      send(res, 500, { error: String(e.message || e).slice(0, 200) })
    }
  })
  await new Promise((r) => server.listen(port, host || (local ? '127.0.0.1' : process.env.SHIELD_HOST || '0.0.0.0'), r))
  port = server.address().port
  // 多进程模式（server/cluster.mjs）：工作进程汇总上来的写入、下发给工作进程的状态
  // 单条出错只记录、不影响其余（主进程是唯一写入者，不能因为一条坏数据退出）
  let ingestErrors = 0
  server.ingest = (batch) => {
    for (const r of batch.risk || []) {
      try {
        ingestRisk(r.body, r.evs, r.ip || '')
      } catch (e) {
        if (ingestErrors++ < 20) console.error('ingest risk', e.message)
      }
    }
    for (const p of batch.seen || []) {
      try {
        touchDevice(p.body, p.ip || '')
        rc.onSeen(p.body, p.ip || '', 'policy')
      } catch (e) {
        if (ingestErrors++ < 20) console.error('ingest seen', e.message)
      }
    }
  }
  server.snapshot = () => ({ overrides: overrides(), revoked: revoked().devices, signatures: rc.signatures(), fuses: rc.state.fuses, ratePerMin: +process.env.SHIELD_RATE_PER_MIN || cfg.ratePerMin || 120 })
  server.store = store
  // 数据保留：启动时清一次，之后每小时一次
  sweep()
  const sweepTimer = setInterval(sweep, 3600_000)
  sweepTimer.unref()
  server.on('close', () => clearInterval(sweepTimer))
  server.on('close', () => piracy.stopTimer())
  server.sweep = sweep
  server.on('close', () => store.close())
  if (quiet) return server
  console.log(`SLB-Shield ${local ? '本机加固工具' : '服务端'}已启动  http://127.0.0.1:${port}/   数据目录 ${DATA}`)
  console.log(`  构建记录目录：${BUILDS_DIR}`)
  console.log(`  管理员令牌：${process.env.SHIELD_ADMIN_TOKEN ? '（来自环境变量 SHIELD_ADMIN_TOKEN）' : newAdminToken ? `${newAdminToken}（只显示这一次，数据目录里只存摘要；忘记了用 node shield.mjs admin-token --reset 重置）` : '（数据目录里只存摘要；忘记了用 node shield.mjs admin-token --reset 重置）'}`)
  if (masterSource) console.log(`  数据加密：主密钥来自${masterSource === 'env' ? '环境变量 SHIELD_MASTER_KEY' : masterSource === 'file' ? `文件 ${process.env.SHIELD_MASTER_KEY_FILE}` : `数据目录 ${F('master.key')}（建议改用 SHIELD_MASTER_KEY_FILE 指向数据目录以外的文件 / Docker secret，并把这个文件移走）`}`)
  console.log(`  数据保留：加固任务 ${RETAIN_DAYS ? `${RETAIN_DAYS} 天` : '不自动清理'}，上传的签名材料 ${UPLOAD_TTL_H} 小时（SHIELD_JOB_RETENTION_DAYS / SHIELD_UPLOAD_TTL_HOURS）`)
  console.log(`  服务端公钥（填进 policy.server.serverPublicKey）：\n${serverPub}`)
  console.log(`  移动端服务端公钥（填进 policy.server.serverEcPublicKey）：${serverEcPub}`)
  if (!licensePub) console.log('  ! 未配置授权公钥（SHIELD_LICENSE_PUBKEY 或 数据目录/license-public.pem），在线证明将不能校验授权码')
  return server
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) start({ port: +(process.env.PORT || 8790) })
