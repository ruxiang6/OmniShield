// 鸿蒙通信加密组件（SlbChannel）端到端：设备上用系统密码接口加密请求 → 本机服务端（core/kits/channel/server/channel.mjs）解密、加密响应 → 设备解开响应
//   并核对：重放的报文被拒（409）、篡改的报文被拒（400）、挪到别的接口被拒（400）；原版与源码加固版各跑一遍（组件被加固后仍正常）
// 用法：node test/harmony-channel.mjs <鸿蒙工程目录>（需连接鸿蒙模拟器 / 设备）
import { spawnSync } from 'child_process'
import { copyFileSync, cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
import http from 'http'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const proj = process.argv[2]
const DEVECO = '/Applications/DevEco-Studio.app/Contents'
const HDC = join(DEVECO, 'sdk/default/openharmony/toolchains/hdc')
const target = (spawnSync(HDC, ['list', 'targets'], { encoding: 'utf8' }).stdout || '').split('\n').find((l) => l.trim() && !l.includes('Empty'))
if (!proj || !target) {
  console.error('用法：harmony-channel.mjs <鸿蒙工程目录>，并连接鸿蒙设备 / 模拟器')
  process.exit(2)
}
const h = (...a) => spawnSync(HDC, ['-t', target.trim(), ...a], { encoding: 'utf8', maxBuffer: 64 << 20 }).stdout || ''
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const env = { ...process.env, DEVECO_SDK_HOME: join(DEVECO, 'sdk') }
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const find = (d, f, out = []) => {
  if (!existsSync(d)) return out
  for (const e of readdirSync(d)) {
    const p = join(d, e)
    if (statSync(p).isDirectory()) {
      if (!/oh_modules|\.hvigor/.test(e)) find(p, f, out)
    } else if (f(p)) out.push(p)
  }
  return out
}
const { createChannel, generateChannelKeys } = await import(join(SHIELD, 'core', 'kits', 'channel', 'server', 'channel.mjs'))
const keys = generateChannelKeys()
const ch = createChannel({ privateKeyPem: keys.privateKeyPem })
const got = []
const srv = http.createServer((req, res) => {
  let b = ''
  req.on('data', (c) => (b += c))
  req.on('end', () => {
    try {
      const o = ch.open(req.url, b)
      got.push(o.plaintext)
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(o.reply(JSON.stringify({ ok: true, amount: JSON.parse(o.plaintext).amount, memo: JSON.parse(o.plaintext).memo })))
    } catch (e) {
      res.writeHead(e.status || 500)
      res.end(e.message)
    }
  })
})
await new Promise((r) => srv.listen(0, '127.0.0.1', r))
const port = srv.address().port
h('rport', `tcp:${port}`, `tcp:${port}`)

const W = join(tmpdir(), 'shield-channel')
rmSync(W, { recursive: true, force: true })
cpSync(proj, W, { recursive: true, filter: (s) => !/(^|\/)(build|\.hvigor|oh_modules|slbshield)(\/|$)/.test(s.slice(proj.length)) })
const ets = join(W, 'entry/src/main/ets')
mkdirSync(join(ets, 'slbkit'), { recursive: true })
copyFileSync(join(SHIELD, 'core/kits/channel/harmony/SlbChannel.ets'), join(ets, 'slbkit/SlbChannel.ets'))
writeFileSync(join(ets, 'pages/ChannelTest.ets'), readFileSync(join(HERE, 'fixtures/harmony-channel/ChannelTest.ets'), 'utf8').replace('__SERVER_PUB__', keys.publicKeyBase64).replace('__PORT__', String(port)))
const mp = join(W, 'entry/src/main/resources/base/profile/main_pages.json')
const pages = JSON.parse(readFileSync(mp, 'utf8'))
if (!pages.src.includes('pages/ChannelTest')) pages.src.push('pages/ChannelTest')
writeFileSync(mp, JSON.stringify(pages, null, 2))
const ea = find(ets, (p) => /EntryAbility\.ets$/.test(p))[0]
writeFileSync(ea, readFileSync(ea, 'utf8').replace(/windowStage\.loadContent\('[^']+'/, "windowStage.loadContent('pages/ChannelTest'"))
spawnSync(join(DEVECO, 'tools/ohpm/bin/ohpm'), ['install', '--all'], { cwd: W, env, encoding: 'utf8' })
const bundle = /"bundleName"\s*:\s*"([^"]+)"/.exec(readFileSync(join(W, 'AppScope', 'app.json5'), 'utf8'))[1]

const run = async (dir) => {
  const hap = find(dir, (p) => /\/outputs\//.test(p) && p.endsWith('.hap'))[0]
  h('uninstall', bundle)
  h('install', hap)
  got.length = 0
  h('shell', `aa start -a EntryAbility -b ${bundle}`)
  let s = ''
  for (let i = 0; i < 20 && !/CHANNEL [^r]/.test(s); i++) {
    await sleep(1500)
    h('shell', 'uitest dumpLayout -p /data/local/tmp/ch.json')
    s = ''
    try {
      const walk = (n) => {
        const t = n.attributes && n.attributes.text
        if (typeof t === 'string' && t.startsWith('CHANNEL ')) s = t
        for (const c of n.children || []) walk(c)
      }
      walk(JSON.parse(h('shell', 'cat /data/local/tmp/ch.json')))
    } catch {}
  }
  h('uninstall', bundle)
  return { s, got: got.slice() }
}
const body = JSON.stringify({ amount: '100.00', to: '6222 0000 1234', memo: '转账测试' })
const verify = (tag, r) => {
  check(`${tag}：加密请求被服务端解开，明文与设备上的原文逐字一致`, r.got[0] === body, r.got[0] || r.s)
  check(`${tag}：设备解开加密响应（含中文）`, /pay=200/.test(r.s) && /reply=\{"ok":true,"amount":"100\.00","memo":"转账测试"\}/.test(r.s), r.s.slice(0, 160))
  check(`${tag}：重放的报文被拒（409）、篡改的报文被拒（400）、挪到别的接口被拒（400）`, /replay=409/.test(r.s) && /tamper=400/.test(r.s) && /moved=400/.test(r.s), (r.s.match(/replay=\d+|tamper=\d+|moved=\d+/g) || []).join(' '))
}
const D = join(DEVECO, 'tools')
const b = spawnSync(join(D, 'node/bin/node'), [join(D, 'hvigor/bin/hvigorw.js'), '--mode', 'module', '-p', 'product=default', '-p', 'buildMode=release', 'assembleHap', '--no-daemon'], { cwd: W, env, encoding: 'utf8', maxBuffer: 256 << 20 })
check('原版编译', b.status === 0, b.status ? (b.stdout + b.stderr).split('\n').filter((l) => /ERROR|Error Message/.test(l)).slice(0, 3).join(' | ') : '')
if (b.status === 0) verify('原版', await run(W))
const O = W + '-shield'
rmSync(O, { recursive: true, force: true })
const r = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', W, '--out', O], { encoding: 'utf8', maxBuffer: 64 << 20 })
check('源码加固（组件一并加固）', r.status === 0, r.status ? (r.stdout + r.stderr).slice(-300) : '')
if (r.status === 0) verify('加固版', await run(O))
h('fport', 'rm', `tcp:${port}`, `tcp:${port}`)
srv.close()
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
