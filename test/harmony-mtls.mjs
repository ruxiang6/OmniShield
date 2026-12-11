// 鸿蒙风控通道双向认证（自查表 E-08）：服务端 HTTPS + 客户端 CA；鸿蒙源码加固时把客户端证书 / 私钥与服务端 CA 写进防护代码（随源码字符串加密）
//   模拟器上：不带客户端证书的加固版上报被服务端拒绝（服务端收不到）；带证书的加固版经双向认证上报成功（以 emulator 风险事件为证）
//   hdc rport 把模拟器的 localhost 端口反向映射到本机服务端
// 用法：node test/harmony-mtls.mjs <鸿蒙工程目录>（需连接鸿蒙模拟器）
import { spawnSync, execFileSync } from 'child_process'
import https from 'https'
import { cpSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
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
  console.error('用法：harmony-mtls.mjs <鸿蒙工程目录>，并连接鸿蒙模拟器')
  process.exit(2)
}
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const h = (...a) => spawnSync(HDC, ['-t', target.trim(), ...a], { encoding: 'utf8' }).stdout || ''
const W = mkdtempSync(join(tmpdir(), 'shield-hmtls-'))
process.env.SHIELD_BUILDS_DIR = join(W, 'builds')
const { initMtls, issueClient } = await import('../core/mtls.mjs')
const C = join(W, 'certs')
const m = initMtls(C, ['localhost', '127.0.0.1'])
const bundle = /"bundleName"\s*:\s*"([^"]+)"/.exec(readFileSync(join(proj, 'AppScope', 'app.json5'), 'utf8'))[1]
const cl = issueClient(C, bundle)
const DATA = join(W, 'data')
execFileSync('mkdir', ['-p', DATA])
writeFileSync(join(DATA, 'config.json'), JSON.stringify({ adminToken: 'adm', tls: { cert: m.serverCert, key: m.serverKey, clientCa: m.clientCa } }))
const { start } = await import('../server/server.mjs')
const srv = await start({ port: 0, data: DATA, token: 'adm', quiet: true })
const port = srv.address().port
const ca = readFileSync(m.serverCa)
const admin = (path) =>
  new Promise((r) => {
    const q = https.request({ host: '127.0.0.1', port, path, ca, servername: 'localhost', headers: { authorization: 'Bearer adm' } }, (res) => {
      let b = ''
      res.on('data', (c) => (b += c))
      res.on('end', () => r(JSON.parse(b || 'null')))
    })
    q.on('error', () => r(null))
    q.end()
  })
const ov = await admin('/api/admin/overview')
h('rport', `tcp:${port}`, `tcp:${port}`)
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
const build = (name, withCert) => {
  const src = join(W, `src-${name}`)
  cpSync(proj, src, { recursive: true, filter: (s) => !/(^|\/)(build|\.hvigor|oh_modules)(\/|$)/.test(s.slice(proj.length)) })
  const pol = join(W, `${name}.json`)
  writeFileSync(pol, JSON.stringify({ server: { url: `https://localhost:${port}`, serverPublicKey: ov.serverPublicKey, serverEcPublicKey: ov.serverEcPublicKey, ca: m.serverCa, ...(withCert ? { clientCert: { cert: cl.cert, key: cl.key } } : {}) }, runtime: { intervalSeconds: 5 } }))
  const out = join(W, `out-${name}`)
  const r = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', src, '--out', out, '--policy', pol], { encoding: 'utf8', maxBuffer: 64 << 20 })
  const pkgs = find(out, (p) => /\/outputs\//.test(p) && /\.(hsp|hap)$/.test(p)).sort((a, b) => (a.endsWith('.hsp') ? -1 : 1) - (b.endsWith('.hsp') ? -1 : 1))
  return r.status === 0 && pkgs.some((p) => p.endsWith('.hap')) ? pkgs : null
}
const run = async (pkgs) => {
  h('uninstall', bundle)
  for (const p of pkgs) h('install', p)
  h('shell', `aa start -a EntryAbility -b ${bundle}`)
  let got = null
  for (let i = 0; i < 30 && !got; i++) {
    await sleep(1500)
    got = ((await admin('/api/admin/events?limit=500')) || []).find((e) => e.type === 'risk' && e.name === 'emulator')
  }
  h('shell', `aa force-stop ${bundle}`)
  return got
}
const noCert = build('nocert', false)
const g0 = noCert ? await run(noCert) : null
check('鸿蒙：不带客户端证书的加固版上报被服务端拒绝（服务端收不到）', !!noCert && !g0, noCert ? (g0 ? '竟然收到了' : '未收到') : '加固失败')
const withCert = build('withcert', true)
const g1 = withCert ? await run(withCert) : null
const genSrc = withCert ? find(join(W, 'out-withcert'), (p) => /SlbGuard\.ets$/.test(p)).map((p) => readFileSync(p, 'utf8')).join('') : ''
check('鸿蒙：带客户端证书的加固版经双向认证上报到服务端', !!withCert && !!g1, g1 ? `${g1.code} ${g1.name} ${g1.detail || ''}` : withCert ? '未收到' : '加固失败')
check('客户端私钥不以明文出现在加固后的源码里（随源码字符串加密）', !!withCert && !genSrc.includes('BEGIN EC PRIVATE KEY') && !genSrc.includes('BEGIN PRIVATE KEY'))
h('uninstall', bundle)
h('fport', 'rm', `tcp:${port}`, `tcp:${port}`)
srv.close()
await sleep(500)
rmSync(W, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
