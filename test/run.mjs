// SLB-Shield 自动化测试（纯 Node，不需要 Electron）：
//   用临时密钥、临时目录模拟一个「已加固 + 已封装」的应用，逐项验证：
//   正版能跑 / 改 Fuse 跑不起来 / 改加载器跑不起来 / 改资源文件被拦截 / 调试参数被拦截 /
//   服务端：风险上报、在线证明下发托管密钥、被改客户端拒绝下发、策略下发吊销设备
// 用法：node test/run.mjs
import { spawnSync, spawn } from 'child_process'
import { generateKeyPairSync, createHash } from 'crypto'
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, appendFileSync } from 'fs'
import { tmpdir } from 'os'
import { join, dirname } from 'path'
import { fileURLToPath } from 'url'
import { createRequire } from 'module'

const HERE = dirname(fileURLToPath(import.meta.url))
const T = mkdtempSync(join(tmpdir(), 'shield-test-'))
process.env.SHIELD_BUILDS_DIR = join(T, 'builds')
process.env.SHIELD_REPORTS_DIR = join(T, 'reports')
const { privateKey, publicKey } = generateKeyPairSync('ed25519')
process.env.SLBAGENT_SIGN_KEY = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
const licPub = publicKey.export({ type: 'spki', format: 'pem' }).toString()

const { loadPolicy, deepMerge, PROJECT_ROOT, edSign } = await import('../core/util.mjs')
const { prepare } = await import('../platforms/desktop/prepare.mjs')
const { seal } = await import('../platforms/desktop/seal.mjs')
const { loadBuild, saveBuild } = await import('../core/build-record.mjs')
const asar = createRequire(join(PROJECT_ROOT, 'package.json'))('@electron/asar')

let pass = 0
let fail = 0
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++
  console.log(`${cond ? '✔' : '✖'} ${name}${extra ? `  — ${extra}` : ''}`)
}

// ── 1. 准备一个最小「应用」 ─────────────────────────
const MARK = '/* demoapp-hardened */'
const app = join(T, 'app')
mkdirSync(join(app, 'out', 'main'), { recursive: true })
mkdirSync(join(app, 'out', 'preload'), { recursive: true })
writeFileSync(join(app, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0', main: 'out/main/index.js' }))
writeFileSync(
  join(app, 'out', 'main', 'index.js'),
  `${MARK}"use strict";
const helper = require('./helper-plain.js');
console.log('PAYLOAD_OK', helper(), typeof globalThis.__slbShield);
const S = globalThis.__slbShield;
if (process.env.T_REPORT) S.report('A01', 'demo-event');
if (process.env.T_ATTEST) S.attest({ names: ['k1'], license: process.env.T_LICENSE, machine: 'M-1' }).then((r) => console.log('ATTEST', JSON.stringify({ ok: r.ok, reason: r.reason, k1: r.secrets && r.secrets.k1 && r.secrets.k1.toString() })));
setTimeout(() => {}, +(process.env.T_STAY || 0));
`
)
writeFileSync(join(app, 'out', 'main', 'helper-plain.js'), `${MARK}module.exports = () => 'helper';`)
writeFileSync(join(app, 'out', 'preload', 'index.js'), `${MARK}void 0;`)

const SERVER_PORT = 18000 + Math.floor(Math.random() * 1000)
const serverData = join(T, 'server')
mkdirSync(serverData)
writeFileSync(join(serverData, 'license-public.pem'), licPub)
// 先启动服务端拿到服务端公钥
const srv = spawn(process.execPath, [join(HERE, '..', 'shield.mjs'), 'serve', '--port', String(SERVER_PORT), '--data', serverData], { env: { ...process.env, SHIELD_ADMIN_TOKEN: 'test-admin' } })
let srvOut = ''
await new Promise((resolve) => srv.stdout.on('data', (c) => ((srvOut += c), /END PUBLIC KEY/.test(srvOut) && resolve())))
const serverPub = /(-----BEGIN PUBLIC KEY-----[\s\S]+?-----END PUBLIC KEY-----)/.exec(srvOut)[1] + '\n'

const policy = deepMerge(loadPolicy(), {
  obfuscate: { enabled: false },
  weave: { enabled: false },
  shell: { encrypt: ['out/main/*.js'], exclude: ['out/main/helper-plain.js'], native: 'off' },
  runtime: { intervalSeconds: 1, detections: { analysisTools: { names: [] }, remoteControl: { names: [] } } },
  seal: { recheckMinutes: 0 },
  server: { url: `http://127.0.0.1:${SERVER_PORT}`, serverPublicKey: serverPub },
  scan: { forbiddenWords: ['zzz-not-present'] }
})

// ── 2. 加固 + 打 asar + 封装（模拟 Linux 布局） ─────────────────
const rec = await prepare(app, policy)
check('加固 prepare 完成，主进程已加壳', rec.shell.files.length === 1 && readFileSync(join(app, 'out/main/index.js'), 'utf8').includes('_shield/'))
const dist = join(T, 'dist')
mkdirSync(join(dist, 'resources'), { recursive: true })
await asar.createPackage(app, join(dist, 'resources', 'app.asar'))
writeFileSync(join(dist, 'resources', 'data.bin'), 'resource-file')
// 假 Electron 二进制：Fuse 线 = 哨兵 + 版本 + 长度 + 开关
const fake = Buffer.concat([Buffer.alloc(4096, 7), Buffer.from('dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX'), Buffer.from([1, 8]), Buffer.from('01001101'), Buffer.alloc(1024, 9)])
writeFileSync(join(dist, 'demo'), fake)
await seal({ appOutDir: dist, electronPlatformName: 'linux', arch: 1, packager: { appInfo: { productFilename: 'demo', version: '1.0.0' }, executableName: 'demo' } }, policy)
check('封装 seal 生成签名清单', JSON.parse(readFileSync(join(dist, 'resources', 'shield.manifest'), 'utf8')).body.files['app.asar'] !== undefined)
// 推送构建记录到服务端，带一个托管密钥
const b = loadBuild(rec.buildId)
b.secrets = { k1: Buffer.from('server-held-secret').toString('base64') }
saveBuild(b)
await fetch(`http://127.0.0.1:${SERVER_PORT}/api/admin/builds`, { method: 'POST', headers: { authorization: 'Bearer test-admin' }, body: JSON.stringify(b) })

// 运行：纯 Node 模拟，resourcesPath 指向 dist/resources，代码从解包目录运行
const runner = join(T, 'runner.cjs')
writeFileSync(runner, `process.resourcesPath = ${JSON.stringify(join(dist, 'resources'))}; require(${JSON.stringify(join(app, 'out/main/index.js'))});`)
const run = (env = {}, args = []) => spawnSync(process.execPath, [...args, runner], { env: { ...process.env, ...env }, encoding: 'utf8', timeout: 20000 })

let r = run()
check('正版：能解密运行', r.status === 0 && r.stdout.includes('PAYLOAD_OK helper object'), `exit=${r.status} ${r.stderr.slice(0, 200)}`)

// 改 Fuse（打开 RunAsNode）
const fuseOff = fake.indexOf('01001101')
const tampered = Buffer.from(fake)
tampered.write('1', fuseOff)
writeFileSync(join(dist, 'demo'), tampered)
r = run()
check('改 Fuse 开关：解不出代码、退出', r.status === 77 && !r.stdout.includes('PAYLOAD_OK'), `exit=${r.status}`)
writeFileSync(join(dist, 'demo'), fake)

// 改加载器（哪怕只加一个空格）
const loaderFile = join(app, rec.shell.loader)
const loaderSrc = readFileSync(loaderFile)
appendFileSync(loaderFile, ' ')
r = run()
check('改加载器：解不出代码、退出', r.status === 77 && !r.stdout.includes('PAYLOAD_OK'), `exit=${r.status}`)
writeFileSync(loaderFile, loaderSrc)

// 改清单签名
const manFile = join(dist, 'resources', 'shield.manifest')
const man = readFileSync(manFile, 'utf8')
writeFileSync(manFile, man.replace('"arch":"x64"', '"arch":"arm64"'))
r = run()
check('改签名清单：拦截并退出', r.status === 77, `exit=${r.status}`)
writeFileSync(manFile, man)

// 改资源文件 → 启动后深度复检拦截
writeFileSync(join(dist, 'resources', 'data.bin'), 'resource-file-PATCHED')
r = run({ T_STAY: '6000' })
check('改资源文件：启动后复检拦截并退出', r.status === 77 && r.stdout.includes('PAYLOAD_OK'), `exit=${r.status}`)
writeFileSync(join(dist, 'resources', 'data.bin'), 'resource-file')

// 调试参数
r = run({}, ['--inspect=0'])
check('带 --inspect 启动：直接退出', r.status === 77 && !r.stdout.includes('PAYLOAD_OK'), `exit=${r.status}`)
r = run({ NODE_OPTIONS: '--require /dev/null' })
check('带 NODE_OPTIONS 启动：直接退出', r.status === 77, `exit=${r.status}`)

// ── 3. 服务端 ─────────────────────────────────
r = run({ T_REPORT: '1', T_STAY: '6000' })
const ev = await (await fetch(`http://127.0.0.1:${SERVER_PORT}/api/admin/events`, { headers: { authorization: 'Bearer test-admin' } })).json()
check('风险事件上报到服务端', ev.some((e) => e.code === 'A01'), `${ev.length} 条`)

const lic = (() => {
  const body = Buffer.from(JSON.stringify({ v: 1, id: 'K-1', m: 'M-1', iat: Date.now(), exp: Date.now() + 86400_000 })).toString('base64url')
  return `RUA1.${body}.${edSign(privateKey, `RUA1.${body}`)}`
})()
r = run({ T_ATTEST: '1', T_LICENSE: lic, T_STAY: '3000' })
const at = JSON.parse((/ATTEST (.*)/.exec(r.stdout) || [, '{}'])[1])
check('在线证明：正版 + 有效授权 → 下发托管密钥', at.ok === true && at.k1 === 'server-held-secret', JSON.stringify(at))

const badLic = lic.slice(0, -4) + 'AAAA'
r = run({ T_ATTEST: '1', T_LICENSE: badLic, T_STAY: '3000' })
const at2 = JSON.parse((/ATTEST (.*)/.exec(r.stdout) || [, '{}'])[1])
check('在线证明：伪造授权码 → 拒绝', at2.ok === false && /license/.test(at2.reason), JSON.stringify(at2))

// 被改客户端：服务端记录的加载器哈希和客户端不一致（模拟重打包后的客户端）
const b2 = loadBuild(rec.buildId)
b2.shell.loaderHash = createHash('sha256').update('other').digest('hex')
await fetch(`http://127.0.0.1:${SERVER_PORT}/api/admin/builds`, { method: 'POST', headers: { authorization: 'Bearer test-admin' }, body: JSON.stringify(b2) })
r = run({ T_ATTEST: '1', T_LICENSE: lic, T_STAY: '3000' })
const at3 = JSON.parse((/ATTEST (.*)/.exec(r.stdout) || [, '{}'])[1])
check('在线证明：度量值不符（被改客户端）→ 拒绝下发', at3.ok === false && /tampered/.test(at3.reason), JSON.stringify(at3))
await fetch(`http://127.0.0.1:${SERVER_PORT}/api/admin/builds`, { method: 'POST', headers: { authorization: 'Bearer test-admin' }, body: JSON.stringify(b) })

// 吊销设备 → 策略下发后客户端退出
const devs = await (await fetch(`http://127.0.0.1:${SERVER_PORT}/api/admin/devices`, { headers: { authorization: 'Bearer test-admin' } })).json()
const devId = Object.keys(devs)[0]
await fetch(`http://127.0.0.1:${SERVER_PORT}/api/admin/revoke`, { method: 'POST', headers: { authorization: 'Bearer test-admin' }, body: JSON.stringify({ kind: 'device', id: devId }) })
r = run({ T_STAY: '8000' })
check('服务端吊销设备 → 客户端拉取策略后退出', r.status === 77, `exit=${r.status}`)

const unauth = await fetch(`http://127.0.0.1:${SERVER_PORT}/api/admin/overview`)
check('管理接口无令牌 → 401', unauth.status === 401)

srv.kill()
rmSync(T, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
