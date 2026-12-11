// iOS 风控通道双向认证（自查表 E-08）：服务端 HTTPS + 客户端 CA；iOS 加固时把客户端证书（PKCS12）与服务端 CA 打散写进防护代码
//   模拟器上：不带客户端证书的加固版上报被服务端拒绝（服务端收不到）；带证书的加固版经双向认证上报成功（以 mockLocation 风险事件为证）
// 用法：node test/ios-mtls.mjs [iOS 17+ 模拟器 UDID，默认启动一台 iOS 17.5，测完关闭]
import { spawn, execFileSync } from 'child_process'
import https from 'https'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

if (process.platform !== 'darwin') {
  console.log('- 跳过（iOS 模拟器测试需要 macOS + Xcode）')
  process.exit(0)
}
const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const FX = join(HERE, 'fixtures', 'ios-location')
const BID = 'com.slbshield.loctest'
const W = mkdtempSync(join(tmpdir(), 'shield-iosmtls-'))
process.env.SHIELD_BUILDS_DIR = join(W, 'builds')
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
const { initMtls, issueClient } = await import('../core/mtls.mjs')
const C = join(W, 'certs')
const m = initMtls(C, ['localhost', '127.0.0.1'])
const cl = issueClient(C, BID)
const DATA = join(W, 'data')
execFileSync('mkdir', ['-p', DATA])
writeFileSync(join(DATA, 'config.json'), JSON.stringify({ adminToken: 'tk', tls: { cert: m.serverCert, key: m.serverKey, clientCa: m.clientCa } }))
const { start } = await import('../server/server.mjs')
const srv = await start({ port: 0, data: DATA, token: 'tk', quiet: true })
const PORT = srv.address().port
const ca = readFileSync(m.serverCa)
const admin = (path) =>
  new Promise((r) => {
    const q = https.request({ host: '127.0.0.1', port: PORT, path, ca, servername: 'localhost', headers: { authorization: 'Bearer tk' } }, (res) => {
      let b = ''
      res.on('data', (c) => (b += c))
      res.on('end', () => r(JSON.parse(b || 'null')))
    })
    q.on('error', () => r(null))
    q.end()
  })
const waitEvent = async (f, ms) => {
  for (let t = 0; t < ms; t += 1000) {
    const e = ((await admin('/api/admin/events?limit=5000')) || []).find(f)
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
const build = async (name, withCert) => {
  const pol = join(W, `${name}.json`)
  writeFileSync(pol, JSON.stringify({ server: { url: `https://localhost:${PORT}`, serverPublicKey: ov.serverPublicKey, serverEcPublicKey: ov.serverEcPublicKey, ca: m.serverCa, ...(withCert ? { clientCert: { p12: cl.p12, pass: cl.pass } } : {}) }, ios: { detections: { mockLocation: { action: 'report' } } } }))
  const out = join(W, name, 'LocTest.app')
  const h = await run(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', app, '--target', 'ios', '--out', out, '--policy', pol])
  return h.status === 0 ? out : null
}
const exercise = async (out) => {
  await run('xcrun', ['simctl', 'uninstall', sim, BID])
  await run('xcrun', ['simctl', 'install', sim, out])
  await run('xcrun', ['simctl', 'privacy', sim, 'grant', 'location-always', BID])
  await run('xcrun', ['simctl', 'location', sim, 'set', '39.9042,116.4074'])
  for (let i = 0; i < 2; i++) await run('xcrun', ['simctl', 'launch', '--console-pty', sim, BID, 'delegate'], { timeout: 60000 })
  return waitEvent((e) => e.type === 'risk' && e.platform === 'ios' && e.name === 'mockLocation', 25000)
}
const noCert = await build('nocert', false)
const g0 = noCert ? await exercise(noCert) : null
check('iOS：不带客户端证书的加固版上报被服务端拒绝（服务端收不到）', !!noCert && !g0, noCert ? (g0 ? '竟然收到了' : '未收到') : '加固失败')
const withCert = await build('withcert', true)
const g1 = withCert ? await exercise(withCert) : null
check('iOS：带客户端证书的加固版经双向认证上报到服务端', !!withCert && !!g1, g1 ? `${g1.code} ${g1.name} ${g1.detail || ''}` : withCert ? '未收到' : '加固失败')
await run('xcrun', ['simctl', 'uninstall', sim, BID])
if (booted) await run('xcrun', ['simctl', 'shutdown', sim])
srv.close()
await sleep(500)
rmSync(W, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
