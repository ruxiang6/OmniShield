// 服务端多进程模式（BK-082 容量）：node shield.mjs serve --workers N
//   主进程：完整服务端（控制台、管理、在线证明、加固任务）跑在 127.0.0.1 内部端口；唯一写入者——汇总工作进程上报的写入批量入库并做风控
//           （熔断计数、评分、预警只在这里算，多进程下结果一致）；策略 / 特征库 / 吊销 / 熔断状态变化时推给各工作进程
//   工作进程（共享对外端口）：/api/v1/risk、/api/v1/policy 自己处理（校验、限流、按最新状态生成策略、签名），写入每 100 ms 汇总一次交给主进程；
//           其他请求转给主进程（带 x-forwarded-for）
import cluster from 'cluster'
import http from 'http'
import { createPrivateKey, randomBytes, sign } from 'crypto'
import { readFileSync } from 'fs'
// 工作进程继承主进程的主密钥环境变量（SHIELD_MASTER_KEY / SHIELD_MASTER_KEY_FILE），密文照常读
import { readMaybeSealed } from '../core/secure-store.mjs'
import { join } from 'path'
import { fileURLToPath } from 'url'
import { canonical, edSign } from '../core/util.mjs'
import { translateDetections } from './riskctl.mjs'
import { createServerFor, clientCert } from './tls.mjs'

export async function startCluster({ port = 8790, data, token, workers = 4 } = {}) {
  const { start } = await import('./server.mjs')
  const DATA = data || process.env.SHIELD_DATA || join(fileURLToPath(new URL('..', import.meta.url)), 'server-data')
  const inner = await start({ port: 0, data: DATA, token, host: '127.0.0.1', plain: true })
  const up = inner.address().port
  cluster.setupPrimary({ exec: fileURLToPath(import.meta.url), silent: false })
  let snap = JSON.stringify(inner.snapshot())
  const forkOne = () => {
    const w = cluster.fork({ SHIELD_WORKER: '1', SHIELD_UPSTREAM: String(up), SHIELD_DATA: DATA, SHIELD_PUBLIC_PORT: String(port) })
    w.on('message', (m) => {
      if (m && m.t === 'batch') inner.ingest(m)
      else if (m && m.t === 'ready') w.send({ t: 'snap', s: snap })
    })
    return w
  }
  for (let i = 0; i < workers; i++) forkOne()
  cluster.on('exit', (w, code) => {
    if (!stopping) forkOne() // 工作进程异常退出自动拉起
  })
  let stopping = false
  const timer = setInterval(() => {
    const s = JSON.stringify(inner.snapshot())
    if (s === snap) return
    snap = s
    for (const w of Object.values(cluster.workers)) w.send({ t: 'snap', s })
  }, 500)
  await new Promise((r) => {
    let n = 0
    cluster.on('listening', () => ++n === workers && r())
  })
  console.log(`  多进程模式：${workers} 个工作进程共享端口 ${port}，主进程内部端口 ${up}（只监听 127.0.0.1）`)
  return {
    port,
    inner,
    async close() {
      stopping = true
      clearInterval(timer)
      for (const w of Object.values(cluster.workers)) w.kill()
      await new Promise((r) => setTimeout(r, 300))
      inner.close()
    }
  }
}

// ── 工作进程 ──
function runWorker() {
  const DATA = process.env.SHIELD_DATA
  const UP = +process.env.SHIELD_UPSTREAM
  const serverKey = createPrivateKey(readMaybeSealed(join(DATA, 'server-key.pem')))
  const serverEc = createPrivateKey(readMaybeSealed(join(DATA, 'server-ec.pem')))
  let S = { overrides: { global: {}, builds: {} }, revoked: [], signatures: {}, fuses: [], ratePerMin: 120 }
  let revokedSet = new Set()
  process.on('message', (m) => {
    if (m && m.t === 'snap') {
      S = JSON.parse(m.s)
      revokedSet = new Set(S.revoked || [])
    }
  })
  process.on('disconnect', () => process.exit(0)) // 主进程退出时工作进程跟着退出
  process.send({ t: 'ready' })
  const q = { risk: [], seen: [] }
  setInterval(() => {
    if (!q.risk.length && !q.seen.length) return
    process.send({ t: 'batch', risk: q.risk.splice(0), seen: q.seen.splice(0) })
  }, 100)
  const rate = new Map()
  const limited = (ip) => {
    const m = Math.floor(Date.now() / 60000)
    const k = `${ip}|${m}`
    const n = (rate.get(k) || 0) + 1
    rate.set(k, n)
    if (rate.size > 20000) for (const key of rate.keys()) if (!key.endsWith(`|${m}`)) rate.delete(key)
    return n > (S.ratePerMin || 120)
  }
  const send = (res, code, body) => {
    const b = Buffer.from(JSON.stringify(body))
    res.writeHead(code, { 'content-type': 'application/json', 'content-length': b.length, 'x-content-type-options': 'nosniff', 'cache-control': 'no-store' })
    res.end(b)
  }
  const signed = (res, body, data) => {
    const d = { ...data, nonce: body.nonce, ts: Date.now() }
    const raw = canonical(d)
    send(res, 200, { data: d, sig: edSign(serverKey, raw), raw, sigEc: sign('sha256', Buffer.from(raw), serverEc).toString('base64') })
  }
  const plat = (p) => (p === 'android' || p === 'harmony' || p === 'ios' ? p : p === 'macos' ? 'ios' : 'desktop')
  const pick = (b) => ({ device: String(b.device || '').slice(0, 64), buildId: b.buildId, platform: b.platform, arch: b.arch, appVersion: b.appVersion, channel: b.channel, measure: b.measure, fp: b.fp, account: b.account })
  const agent = new http.Agent({ keepAlive: true, maxSockets: 64 })
  const proxy = (req, res) => {
    const r = http.request({ host: '127.0.0.1', port: UP, method: req.method, path: req.url, headers: { ...req.headers, 'x-forwarded-for': req.socket.remoteAddress }, agent }, (pr) => {
      res.writeHead(pr.statusCode, pr.headers)
      pr.pipe(res)
    })
    r.on('error', () => send(res, 502, { error: 'upstream' }))
    req.pipe(r)
  }
  let wcfg = null
  try {
    wcfg = JSON.parse(readMaybeSealed(join(process.env.SHIELD_DATA, 'config.json')).toString('utf8'))
  } catch {}
  const srv = createServerFor(wcfg, process.env.SHIELD_DATA, (req, res) => {
    const path = req.url.split('?')[0]
    // 双向认证：客户端接口在前置工作进程校验客户端证书（内部上游端口是纯 HTTP）
    if (path.startsWith('/api/v1/') && !clientCert(req, wcfg).ok) {
      req.resume()
      return send(res, 403, { error: 'client-cert' })
    }
    if (req.method !== 'POST' || (path !== '/api/v1/risk' && path !== '/api/v1/policy')) return proxy(req, res)
    const ip = req.socket.remoteAddress
    if (limited(ip)) {
      req.resume()
      return send(res, 429, { error: 'rate' })
    }
    const chunks = []
    let n = 0
    req.on('data', (c) => {
      n += c.length
      if (n > 256 << 10) req.destroy()
      else chunks.push(c)
    })
    req.on('end', () => {
      let body
      try {
        body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')
      } catch {
        return send(res, 400, { error: 'json' })
      }
      if (typeof body.nonce !== 'string' || Math.abs(Date.now() - Number(body.ts || 0)) > 10 * 60_000) return send(res, 400, { error: 'stale' })
      if (path === '/api/v1/risk') {
        const evs = Array.isArray(body.events) ? body.events.slice(0, 100).map((e) => ({ code: e.code, name: e.name, detail: e.detail, action: e.action })) : []
        q.risk.push({ body: pick(body), evs, ip: ip || '' })
        return signed(res, body, { ok: true })
      }
      q.seen.push({ body: pick(body), ip: ip || '' })
      const o = S.overrides || {}
      const now = Date.now()
      const fused = {}
      for (const f of S.fuses || []) if (f.build === body.buildId && f.until > now) fused[f.name] = { action: f.to, fused: true }
      const detections = translateDetections({ ...(o.global?.detections || {}), ...(o.builds?.[body.buildId]?.detections || {}), ...fused }, body.platform)
      const sg = S.signatures || {}
      signed(res, body, { policy: { detections, revoked: revokedSet.has(body.device), sigs: { v: sg.version || 0, ...(sg[plat(body.platform)] || {}) } } })
    })
  })
  srv.keepAliveTimeout = 65000
  srv.listen(+process.env.SHIELD_PUBLIC_PORT, process.env.SHIELD_HOST || '0.0.0.0')
}

if (cluster.isWorker && process.env.SHIELD_WORKER === '1') runWorker()
