// 服务端容量压测（BK-082）：真实签名接口（/api/v1/risk 90% + /api/v1/policy 10%），10 万台模拟设备、keep-alive
//   按工作进程数逐档压测：吞吐（TPS）、延迟 p50 / p99、错误数；压完核对库里的风险事件数 = 成功上报数（不丢数据）
// 用法：node test/loadtest.mjs [--workers 1,4,8] [--seconds 15] [--gens 3] [--conns 64]
//   压测机与服务端在同一台机器上（压测进程也占 CPU），结果偏保守
import { fork, spawn } from 'child_process'
import http from 'http'
import { mkdtempSync, rmSync, openSync, readFileSync } from 'fs'
import { tmpdir, cpus } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const arg = (k, d) => {
  const i = process.argv.indexOf(`--${k}`)
  return i < 0 ? d : process.argv[i + 1]
}

// ── 压测子进程 ──
if (process.argv[2] === '--gen') {
  const [port, conns, seconds] = process.argv.slice(3).map(Number)
  const agent = new http.Agent({ keepAlive: true, maxSockets: conns })
  const lat = []
  let ok = 0
  let err = 0
  let risk = 0
  const end = Date.now() + seconds * 1000
  const one = () =>
    new Promise((resolve) => {
      const isRisk = Math.random() < 0.9
      const dev = 'd' + Math.floor(Math.random() * 100000)
      const body = JSON.stringify(isRisk ? { nonce: Math.random().toString(36).slice(2), ts: Date.now(), device: dev, buildId: 'LOAD', platform: 'android', appVersion: '1.0', events: [{ code: 'D13', name: 'root', detail: 'file', action: 'report' }] } : { nonce: Math.random().toString(36).slice(2), ts: Date.now(), device: dev, buildId: 'LOAD', platform: 'android' })
      const t0 = process.hrtime.bigint()
      const req = http.request({ host: '127.0.0.1', port, method: 'POST', path: isRisk ? '/api/v1/risk' : '/api/v1/policy', agent, headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) } }, (res) => {
        let n = 0
        res.on('data', (c) => (n += c.length))
        res.on('end', () => {
          if (res.statusCode === 200 && n > 50) {
            ok++
            if (isRisk) risk++
            lat.push(Number(process.hrtime.bigint() - t0) / 1e6)
          } else err++
          resolve()
        })
      })
      req.setTimeout(10000, () => req.destroy(new Error('timeout')))
      req.on('error', () => {
        err++
        resolve()
      })
      req.end(body)
    })
  const loop = async () => {
    while (Date.now() < end) await one()
  }
  const g0 = Date.now()
  await Promise.all(Array.from({ length: conns }, loop))
  const elapsed = (Date.now() - g0) / 1000
  lat.sort((a, b) => a - b)
  process.send({ elapsed, ok, err, risk, p50: lat[Math.floor(lat.length * 0.5)] || 0, p99: lat[Math.floor(lat.length * 0.99)] || 0 })
  process.exit(0)
}

// ── 主控 ──
const workerList = String(arg('workers', '1,4,8')).split(',').map(Number)
const seconds = +arg('seconds', 15)
const gens = +arg('gens', 3)
const conns = +arg('conns', 64)
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const rows = []
for (const workers of workerList) {
  const data = mkdtempSync(join(tmpdir(), 'shield-load-'))
  const port = 18000 + Math.floor(Math.random() * 2000)
  const args = [join(SHIELD, 'shield.mjs'), 'serve', '--port', String(port), '--data', data, '--token', 'tk', ...(workers > 1 ? ['--workers', String(workers)] : [])]
  const logf = join(data, 'server.log')
  const lfd = openSync(logf, 'a')
  const srv = spawn(process.execPath, args, { env: { ...process.env, SHIELD_RATE_PER_MIN: '1000000000' }, stdio: ['ignore', lfd, lfd] })
  for (let i = 0; i < 100; i++) {
    const ok = await fetch(`http://127.0.0.1:${port}/healthz`).then((r) => r.ok).catch(() => false)
    if (ok) break
    await sleep(200)
  }
  await sleep(500)
  const t0 = Date.now()
  const res = await Promise.all(
    Array.from({ length: gens }, () => new Promise((resolve) => {
      const g = fork(fileURLToPath(import.meta.url), ['--gen', String(port), String(conns), String(seconds)])
      g.on('message', resolve)
    }))
  )
  const secs = (Date.now() - t0) / 1000
  const ok = res.reduce((a, r) => a + r.ok, 0)
  const err = res.reduce((a, r) => a + r.err, 0)
  const risk = res.reduce((a, r) => a + r.risk, 0)
  // 等主进程把积压的批次写完（主进程是唯一写入者：前端接入快于入库时会积压）
  let stored = 0
  const tEnd = Date.now()
  for (let i = 0; i < 600; i++) {
    await sleep(500)
    const ov = await fetch(`http://127.0.0.1:${port}/api/admin/overview`, { headers: { authorization: 'Bearer tk' }, signal: AbortSignal.timeout(30000) }).then((r) => r.json()).catch(() => null)
    if (!ov) continue
    stored = ov.riskEvents || 0
    if (stored >= risk) break
  }
  const drain = (Date.now() - tEnd) / 1000
  if (!(stored >= risk && stored <= risk + err)) console.log('  [服务端输出]\n' + readFileSync(logf, 'utf8').split('\n').filter((l) => !/^[A-Za-z0-9+/=]{40,}$|公钥|BEGIN|END/.test(l)).slice(-15).join('\n'))
  srv.kill()
  await sleep(500)
  rmSync(data, { recursive: true, force: true })
  void secs
  const tps = Math.round(res.reduce((a, r) => a + r.ok / r.elapsed, 0))
  const e2e = Math.round(stored / (Math.max(...res.map((r) => r.elapsed)) + drain) / 0.9)
  const row = { workers, tps, e2e, drain: drain.toFixed(1), elapsed: Math.max(...res.map((r) => r.elapsed)).toFixed(1), p50: Math.max(...res.map((r) => r.p50)).toFixed(1), p99: Math.max(...res.map((r) => r.p99)).toFixed(1), ok, err, risk, stored, lossless: stored >= risk && stored <= risk + err }
  rows.push(row)
  console.log(`工作进程 ${workers}：接入 ${tps} TPS（压测 ${row.elapsed} s），端到端持续 ${e2e} TPS（入库积压消化 ${row.drain} s），p50 ${row.p50} ms，p99 ${row.p99} ms，成功 ${ok}，失败 ${err}，风险事件 上报 ${risk} / 入库 ${stored}${row.lossless ? (stored > risk ? `（不丢：多出的 ${stored - risk} 条是客户端超时但服务端已入库）` : '（一致）') : '（不一致！）'}`)
}
const best = rows.reduce((a, r) => (r.e2e > a.e2e ? r : a), rows[0])
console.log(`\n本机（${cpus().length} 核 ${cpus()[0].model}，压测进程同机）：端到端持续最高 ${best.e2e} TPS（${best.workers} 个工作进程，接入峰值 ${Math.max(...rows.map((r) => r.tps))} TPS）；按端到端速率一天约 ${(best.e2e * 86400 / 1e8).toFixed(1)} 亿笔`)
process.exit(rows.every((r) => r.lossless && r.err === 0) ? 0 : 1)
