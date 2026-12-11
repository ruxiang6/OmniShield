// 风控通道双向认证（自查表 E-08）：服务端 HTTPS + 客户端 CA（config.json tls），安卓加固时内置客户端证书与服务端 CA
//   一、服务端（Node 客户端直连）：不带证书 / 伪造自签证书访问客户端接口被拒（403），合法客户端证书通过，控制台不受影响
//   二、安卓端到端：带客户端证书的加固包能上报到服务端（模拟器检测默认「上报」，以 emulator 风险事件为证）；
//       不带客户端证书的同一应用（只信任服务端 CA）上报被服务端拒绝，服务端收不到
// 用法：ANDROID_SERIAL=emulator-5610 node test/android-mtls.mjs（不设 ANDROID_SERIAL 只跑第一部分）
import { execFileSync, spawnSync } from 'child_process'
import https from 'https'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const W = mkdtempSync(join(tmpdir(), 'shield-mtls-'))
process.env.SHIELD_BUILDS_DIR = join(W, 'builds')
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const { initMtls, issueClient } = await import('../core/mtls.mjs')
const C = join(W, 'certs')
const m = initMtls(C, ['localhost', '127.0.0.1'])
const cl = issueClient(C, 'com.example.shielddemo')
execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', join(C, 'evil.key'), '-subj', '/CN=evil', '-out', join(C, 'evil.crt'), '-days', '1'], { stdio: 'ignore' })
const DATA = join(W, 'data')
execFileSync('mkdir', ['-p', DATA])
writeFileSync(join(DATA, 'config.json'), JSON.stringify({ adminToken: 'adm', tls: { cert: m.serverCert, key: m.serverKey, clientCa: m.clientCa } }))
const { start } = await import('../server/server.mjs')
const srv = await start({ port: 0, data: DATA, token: 'adm', quiet: true })
const port = srv.address().port
const ca = readFileSync(m.serverCa)
const req = (path, { method = 'POST', body, cert, key, auth } = {}) =>
  new Promise((r) => {
    const q = https.request({ host: '127.0.0.1', port, path, method, ca, servername: 'localhost', cert, key, headers: { 'content-type': 'application/json', ...(auth ? { authorization: 'Bearer adm' } : {}) } }, (res) => {
      let b = ''
      res.on('data', (c) => (b += c))
      res.on('end', () => r({ status: res.statusCode, body: b }))
    })
    q.on('error', (e) => r({ status: 0, body: e.code }))
    q.end(body ? JSON.stringify(body) : undefined)
  })
const pb = () => ({ nonce: 'n' + Math.random(), ts: Date.now(), device: 'node-dev', buildId: 'x', platform: 'android' })
const r0 = await req('/api/v1/policy', { body: pb() })
const r1 = await req('/api/v1/policy', { body: pb(), cert: readFileSync(cl.cert), key: readFileSync(cl.key) })
const r2 = await req('/api/v1/policy', { body: pb(), cert: readFileSync(join(C, 'evil.crt')), key: readFileSync(join(C, 'evil.key')) })
const r3 = await req('/healthz', { method: 'GET' })
check('服务端：不带客户端证书访问客户端接口被拒（403）', r0.status === 403 && /client-cert/.test(r0.body), r0.body.slice(0, 80))
check('服务端：合法客户端证书通过，拿到签名策略', r1.status === 200 && /"policy"/.test(r1.body))
check('服务端：伪造的自签客户端证书被拒（403）', r2.status === 403, r2.body.slice(0, 80))
check('服务端：控制台 / 健康检查不要求客户端证书', r3.status === 200)

const serial = process.env.ANDROID_SERIAL
if (serial) {
  const adb = (...a) => spawnSync('adb', ['-s', serial, ...a], { encoding: 'utf8' }).stdout || ''
  const ov = JSON.parse((await req('/api/admin/overview', { method: 'GET', auth: true })).body)
  const events = async () => JSON.parse((await req('/api/admin/events?limit=500', { method: 'GET', auth: true })).body || '[]')
  adb('reverse', `tcp:${port}`, `tcp:${port}`)
  execFileSync('bash', [join(HERE, 'fixtures', 'android-demo', 'build.sh')], { stdio: 'ignore' })
  const build = (name, withCert) => {
    const pol = join(W, `${name}.json`)
    writeFileSync(pol, JSON.stringify({ server: { url: `https://localhost:${port}`, serverPublicKey: ov.serverPublicKey, serverEcPublicKey: ov.serverEcPublicKey, ca: m.serverCa, ...(withCert ? { clientCert: { p12: cl.p12, pass: cl.pass } } : {}) }, runtime: { intervalSeconds: 5 } }))
    const out = join(W, `${name}.apk`)
    const h = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', join(HERE, 'fixtures', 'android-demo', 'build', 'demo.apk'), '--out', out, '--policy', pol, '--debug'], { encoding: 'utf8' })
    return h.status === 0 ? out : null
  }
  const run = async (apk) => {
    adb('uninstall', 'com.example.shielddemo')
    adb('logcat', '-c')
    adb('install', '-r', apk)
    adb('shell', 'am', 'start', '-n', 'com.example.shielddemo/.MainActivity')
    let got = null
    // 风险事件每 4 个检测周期批量上报（周期设为 5 秒 → 20 秒内），等足 45 秒，避免「没等到」被当成「被拒绝」
    for (let i = 0; i < 30 && !got; i++) {
      await sleep(1500)
      got = (await events()).find((e) => e.type === 'risk' && e.name === 'emulator') // 不带证书的先跑：那一轮服务端不应有任何此类事件
    }
    adb('shell', 'am', 'force-stop', 'com.example.shielddemo')
    return got
  }
  // 先跑不带证书的（服务端应收不到），再跑带证书的
  const noCert = build('nocert', false)
  const g0 = noCert ? await run(noCert) : null
  check('安卓：不带客户端证书的加固包上报被服务端拒绝（服务端收不到）', !!noCert && !g0, noCert ? (g0 ? '竟然收到了' : '未收到') : '加固失败')
  const withCert = build('withcert', true)
  const g1 = withCert ? await run(withCert) : null
  if (!g1) console.log('  [诊断] logcat：' + adb('logcat', '-d').split('\n').filter((l) => /SLBShield|ssl|tls|cert/i.test(l)).slice(-10).join('\n'))
  check('安卓：带客户端证书的加固包经双向认证上报到服务端', !!withCert && !!g1, g1 ? `${g1.code} ${g1.name} ${g1.detail || ''}` : withCert ? '未收到' : '加固失败')
  adb('uninstall', 'com.example.shielddemo')
  adb('reverse', '--remove', `tcp:${port}`)
} else console.log('- 跳过安卓端到端（未设置 ANDROID_SERIAL）')

srv.close()
await sleep(500)
rmSync(W, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
