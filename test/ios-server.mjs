// iOS 接入风控服务端回归（BK-080 / 081，iOS 17+ 模拟器）：加固 App 连本机服务端
//   1. 风险上报：读到模拟位置（处置 report）→ 服务端收到 platform = ios 的 mockLocation 事件
//   2. 策略下发：服务端把 mockLocation 改成 exit → App 拉到策略后，下一次读坐标即退出（验签通过才采信）
//   3. 特征库：云端下发注入库名 → 缓存后下次启动命中并上报
// 用法：node test/ios-server.mjs [iOS 17+ 模拟器 UDID，默认启动一台 iOS 17.5，测完关闭]
import { spawn } from 'child_process'
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const FX = join(HERE, 'fixtures', 'ios-location')
const BID = 'com.slbshield.loctest'
const W = mkdtempSync(join(tmpdir(), 'shield-iossrv-'))
process.env.SHIELD_BUILDS_DIR = join(W, 'builds')
const { start } = await import('../server/server.mjs')
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const run = (cmd, args, opts = {}) =>
  new Promise((resolve) => {
    const p = spawn(cmd, args, opts)
    let out = ''
    p.stdout?.on('data', (c) => (out += c))
    p.stderr?.on('data', (c) => (out += c))
    const t = opts.timeout ? setTimeout(() => p.kill(), opts.timeout) : null
    p.on('exit', (status) => {
      if (t) clearTimeout(t)
      resolve({ status, out: out.replace(/\r/g, '') })
    })
  })
const TOKEN = 'tk'
const srv = await start({ port: 0, data: join(W, 'data'), token: TOKEN })
const PORT = srv.address().port
const admin = (path, method = 'GET', body) => fetch(`http://127.0.0.1:${PORT}${path}`, { method, headers: { authorization: `Bearer ${TOKEN}`, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined }).then((r) => r.json())
const events = () => (existsSync(join(W, 'data', 'events.jsonl')) ? readFileSync(join(W, 'data', 'events.jsonl'), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)) : [])
const waitEvent = async (f, ms = 30000) => {
  for (let t = 0; t < ms; t += 1000) {
    const e = events().find(f)
    if (e) return e
    await sleep(1000)
  }
  return null
}

// 模拟器
let sim = process.argv[2]
let booted = false
if (!sim) {
  const list = (await run('xcrun', ['simctl', 'list', 'devices', 'available'])).out
  for (const v of ['17.5', '18.0', '17.4']) {
    const sec = list.split(`-- iOS ${v} --`)[1]
    const id = sec && (/iPhone[^\n]*\(([0-9A-F-]{36})\)/.exec(sec.split('-- ')[0]) || [])[1]
    if (id) {
      sim = id
      break
    }
  }
  const st = (await run('xcrun', ['simctl', 'list', 'devices'])).out.split('\n').find((l) => l.includes(sim)) || ''
  if (!/Booted/.test(st)) {
    await run('xcrun', ['simctl', 'boot', sim])
    booted = true
  }
  await run('xcrun', ['simctl', 'bootstatus', sim, '-b'])
}
const sdk = (await run('xcrun', ['--sdk', 'iphonesimulator', '--show-sdk-path'])).out.trim()
const arch = process.arch === 'arm64' ? 'arm64' : 'x86_64'
const app = join(W, 'LocTest.app')
mkdirSync(app)
await run('xcrun', ['swiftc', '-sdk', sdk, '-target', `${arch}-apple-ios17.0-simulator`, '-O', join(FX, 'main.swift'), '-o', join(app, 'LocTest')])
copyFileSync(join(FX, 'Info.plist'), join(app, 'Info.plist'))
await run('codesign', ['-s', '-', '-f', app])
const ov = await admin('/api/admin/overview')
const pol = join(W, 'pol.json')
writeFileSync(pol, JSON.stringify({ server: { url: `http://127.0.0.1:${PORT}`, serverPublicKey: ov.serverPublicKey, serverEcPublicKey: ov.serverEcPublicKey }, ios: { detections: { mockLocation: { action: 'report' }, injection: { action: 'report' } } } }))
const out = join(W, 'out', 'LocTest.app')
const h = await run(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', app, '--target', 'ios', '--out', out, '--policy', pol])
check('加固（配置风控服务端）', h.status === 0, h.out.split('\n').filter((l) => l.includes('✖')).join(' '))
await run('xcrun', ['simctl', 'uninstall', sim, BID])
await run('xcrun', ['simctl', 'install', sim, out])
await run('xcrun', ['simctl', 'privacy', sim, 'grant', 'location-always', BID])
await run('xcrun', ['simctl', 'location', sim, 'set', '39.9042,116.4074'])
const launch = (mode, env = {}) => run('xcrun', ['simctl', 'launch', '--console-pty', sim, BID, mode], { env: { ...process.env, ...env }, timeout: 60000 })
await launch('delegate') // 预热

// 1. 风险上报
const r1 = await launch('delegate')
const ev = await waitEvent((e) => e.type === 'risk' && e.platform === 'ios' && e.name === 'mockLocation')
check('风险上报：iOS 读到模拟位置后上报服务端（platform = ios，验签通过的会话）', !!ev && /DELEGATE/.test(r1.out), ev ? `${ev.code} ${ev.name} ${ev.detail} 设备 ${ev.device}` : '没收到')

// 2. 策略下发
await admin('/api/admin/policy', 'PUT', { global: { detections: { mockLocation: { action: 'exit' } } }, builds: {} })
const p2 = run('xcrun', ['simctl', 'launch', '--console-pty', sim, BID, 'track'], { timeout: 60000 })
await sleep(5000)
await run('xcrun', ['simctl', 'location', sim, 'set', '39.9050,116.4080'])
const r2 = await p2
check('策略下发：服务端改为 exit 后，App 下一次读坐标即退出', !r2.out.includes('DONE'), r2.out.trim().replace(/\n/g, ' ').slice(0, 120))
await admin('/api/admin/policy', 'PUT', { global: {}, builds: {} })

// 3. 特征库
await admin('/api/admin/signatures', 'PUT', { ios: { inject: ['evilhook'] } })
writeFileSync(join(W, 'e.c'), 'int evil_marker;\n')
const evil = join(W, 'evilhook.dylib')
await run('xcrun', ['clang', '-dynamiclib', '-isysroot', sdk, '-target', `${arch}-apple-ios17.0-simulator`, join(W, 'e.c'), '-o', evil])
await run('codesign', ['-s', '-', '-f', evil])
await launch('delegate') // 拉到特征库并缓存
const r3 = launch('delegate', { SIMCTL_CHILD_DYLD_INSERT_LIBRARIES: evil })
const ev3 = await waitEvent((e) => e.type === 'risk' && e.platform === 'ios' && e.name === 'injection' && /evilhook/.test(e.detail || ''))
await r3
check('特征库：云端下发的注入库名缓存后，下次启动命中并上报', !!ev3, ev3 ? `${ev3.code} ${ev3.detail}` : '没收到')

await run('xcrun', ['simctl', 'uninstall', sim, BID])
if (booted) await run('xcrun', ['simctl', 'shutdown', sim])
srv.close()
rmSync(W, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
