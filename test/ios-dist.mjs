// iOS 分发方式识别（游戏招标 GM-101）：声明 ios.distribution = appstore 时，包里出现 embedded.mobileprovision 即为企业签 / 开发签 / Ad Hoc 重新分发
//   模拟器：无描述文件不误报；企业签、开发签描述文件分别命中 resign dist:enterprise / dist:development（经风控通道上报到本机服务端）
// 用法：node test/ios-dist.mjs [iOS 17+ 模拟器 UDID，默认启动一台 iOS 17.5，测完关闭]
import { spawn, execFileSync } from 'child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'
import { pickIphone } from './lib/sim.mjs'

if (process.platform !== 'darwin') {
  console.log('- 跳过（iOS 模拟器测试需要 macOS + Xcode）')
  process.exit(0)
}
const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const FX = join(HERE, 'fixtures', 'ios-location')
const BID = 'com.slbshield.loctest'
const W = mkdtempSync(join(tmpdir(), 'shield-iosdist-'))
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
const { start } = await import('../server/server.mjs')
const srv = await start({ port: 0, data: join(W, 'data'), token: 'tk', quiet: true })
const PORT = srv.address().port
const admin = (path) => fetch(`http://127.0.0.1:${PORT}${path}`, { headers: { authorization: 'Bearer tk' } }).then((r) => r.json())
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
  sim = pickIphone(list)
  if (!sim) {
    console.log('✖ 没有 iOS 17 及以上的 iPhone 模拟器（Xcode → Settings → Components 下载 iOS 运行时）')
    process.exit(1)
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
writeFileSync(pol, JSON.stringify({ server: { url: `http://127.0.0.1:${PORT}`, serverPublicKey: ov.serverPublicKey, serverEcPublicKey: ov.serverEcPublicKey }, ios: { distribution: 'appstore', detections: { resign: { action: 'report' } } } }))
const out = join(W, 'out', 'LocTest.app')
const h = await run(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', app, '--target', 'ios', '--out', out, '--policy', pol])
check('加固（声明 App Store 分发）', h.status === 0, h.out.split('\n').filter((l) => l.includes('✖')).join(' '))
// 描述文件：真实的 embedded.mobileprovision 是 CMS 签名包着的 plist，这里只需要其中的 plist 文本
const prov = (extra) => `0\x82\x00\x00<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>Name</key><string>Test</string><key>TeamIdentifier</key><array><string>ABCDE12345</string></array>${extra}<key>Entitlements</key><dict><key>application-identifier</key><string>ABCDE12345.${BID}</string></dict></dict></plist>\n`
const variant = async (name, profile) => {
  const d = join(W, name, 'LocTest.app')
  mkdirSync(join(W, name), { recursive: true })
  await run('cp', ['-R', out, join(W, name)])
  if (profile) writeFileSync(join(d, 'embedded.mobileprovision'), profile, 'latin1')
  await run('codesign', ['-s', '-', '-f', '--preserve-metadata=entitlements', d])
  await run('xcrun', ['simctl', 'uninstall', sim, BID])
  await run('xcrun', ['simctl', 'install', sim, d])
  const L = await run('xcrun', ['simctl', 'launch', '--console-pty', sim, BID, 'delegate'], { timeout: 40000 })
  if (/Invalid device|Unable to/.test(L.out)) throw new Error(`模拟器启动失败：${L.out.slice(0, 200)}`)
}
const distEv = (kind) => (e) => e.type === 'risk' && e.platform === 'ios' && e.name === 'resign' && e.detail === `dist:${kind}`
await variant('none', null)
const e0 = await waitEvent((e) => e.type === 'risk' && e.name === 'resign' && /^dist:/.test(e.detail || ''), 12000)
check('不带描述文件（App Store 形态）：不误报', !e0, e0 ? e0.detail : '')
await variant('ent', prov('<key>ProvisionsAllDevices</key><true/>'))
const e1 = await waitEvent(distEv('enterprise'), 25000)
check('企业签描述文件（ProvisionsAllDevices）：命中 resign dist:enterprise', !!e1, e1 ? `${e1.code} ${e1.detail}` : '没收到')
await variant('dev', prov('<key>ProvisionedDevices</key><array><string>00008101-000000000000001E</string></array><key>Entitlements2</key><dict><key>get-task-allow</key>\n<true/></dict>'))
const e2 = await waitEvent(distEv('development'), 25000)
check('开发签描述文件（get-task-allow）：命中 resign dist:development', !!e2, e2 ? `${e2.code} ${e2.detail}` : '没收到')
await run('xcrun', ['simctl', 'uninstall', sim, BID])
if (booted) await run('xcrun', ['simctl', 'shutdown', sim])
srv.close()
rmSync(W, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
