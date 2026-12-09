// 风控引擎回归（BK-079 / 080）：
//   一、服务端（不需要设备）：特征库随签名策略下发（按平台）、熔断（大面积打断业务的命中自动降级、到期恢复、人工复位）、
//       自动吊销、交叉分析评分（IP 波动 / 启动频率与规律 / 指纹变化 / 同一指纹多设备号 / 账号换设备 / 高危检测）、
//       风险情报接口鉴权、多级预警推送（通用 JSON 带 HMAC、企业微信格式、级别过滤、10 分钟去重）
//   二、安卓端到端（设置了 ANDROID_SERIAL 时）：加固 App 连本机服务端 → 云端下发「内存修改器」特征 → App 命中并上报
// 用法：node test/riskctl.mjs   或   ANDROID_SERIAL=emulator-5610 node test/riskctl.mjs
import http from 'http'
import { createHmac, createPublicKey, verify } from 'crypto'
import { spawn, spawnSync } from 'child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
// 异步子进程：同一进程里跑着服务端，同步等待会把它堵住
const run = (cmd, args, opts = {}) => new Promise((resolve) => {
  const p = spawn(cmd, args, opts)
  let out = ''
  p.stdout?.on('data', (c) => (out += c))
  p.stderr?.on('data', (c) => (out += c))
  p.on('exit', (status) => resolve({ status, stdout: out }))
})
const DATA = mkdtempSync(join(tmpdir(), 'shield-riskctl-'))
process.env.SHIELD_BUILDS_DIR = join(DATA, 'builds')
const { start } = await import('../server/server.mjs')
const TOKEN = 'test-admin-token'

// 预警接收端
const hooks = []
const hookSrv = http.createServer((req, res) => {
  let b = ''
  req.on('data', (c) => (b += c))
  req.on('end', () => {
    hooks.push({ path: req.url, headers: req.headers, body: b })
    res.end('ok')
  })
})
await new Promise((r) => hookSrv.listen(0, '127.0.0.1', r))
const HOOK = `http://127.0.0.1:${hookSrv.address().port}`

const srv = await start({ port: 0, data: DATA, token: TOKEN })
const BASE = `http://127.0.0.1:${srv.address().port}`
const admin = (path, method = 'GET', body) => fetch(BASE + path, { method, headers: { authorization: `Bearer ${TOKEN}`, 'x-admin-token': TOKEN, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined }).then((r) => r.json())
const ov = await admin('/api/admin/overview')
const ecPub = createPublicKey({ key: Buffer.from(ov.serverEcPublicKey || '', 'base64'), format: 'der', type: 'spki' })
const client = async (api, body) => {
  const r = await fetch(BASE + api, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ nonce: Math.random().toString(36).slice(2), ts: Date.now(), ...body }) })
  return r.json()
}
const events = () => (existsSync(join(DATA, 'events.jsonl')) ? readFileSync(join(DATA, 'events.jsonl'), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)) : [])

// 配置：熔断阈值调小、开启自动吊销、两个预警通道
await admin('/api/admin/riskctl', 'PUT', {
  fuse: { enabled: true, windowMin: 60, minDevices: 5, ratio: 0.5, downgradeTo: 'report', holdMin: 1 },
  escalate: { enabled: true, windowMin: 10, hits: 8 },
  intelKey: 'biz-key-123',
  alerts: [
    { url: `${HOOK}/json`, minLevel: 'medium', secret: 'hook-secret' },
    { url: `${HOOK}/wecom`, format: 'wecom', minLevel: 'high' }
  ]
})

// 1. 特征库下发
await admin('/api/admin/signatures', 'PUT', { android: { memtool: ['com.cheat.newtool'], inject: ['newhookfw'] }, harmony: { rootfiles: ['/data/local/tmp/hm-su'] }, desktop: { procs: ['newrecorder.exe'] } })
const pa = await client('/api/v1/policy', { device: 'dev-a', buildId: 'B1', platform: 'android' })
const ph = await client('/api/v1/policy', { device: 'dev-h', buildId: 'B1', platform: 'harmony' })
const sigOk = verify('sha256', Buffer.from(pa.raw || ''), ecPub, Buffer.from(pa.sigEc || '', 'base64'))
check('特征库：随签名策略下发，按平台取对应特征（版本号递增）', sigOk && pa.data.policy.sigs.memtool?.[0] === 'com.cheat.newtool' && pa.data.policy.sigs.v === 1 && ph.data.policy.sigs.rootfiles?.[0] === '/data/local/tmp/hm-su' && !ph.data.policy.sigs.memtool, JSON.stringify(pa.data.policy.sigs))

// 2. 熔断：10 台活跃设备里 6 台在「root」上被 block → 降级为 report
for (let i = 0; i < 10; i++) await client('/api/v1/policy', { device: `d${i}`, buildId: 'B2', platform: 'android' })
for (let i = 0; i < 6; i++) await client('/api/v1/risk', { device: `d${i}`, buildId: 'B2', platform: 'android', events: [{ code: 'D13', name: 'root', detail: 'file', action: 'block' }] })
const p2 = await client('/api/v1/policy', { device: 'd0', buildId: 'B2', platform: 'android' })
const p3 = await client('/api/v1/policy', { device: 'x', buildId: 'B3', platform: 'android' })
check('熔断：同一构建的 root 在窗口内打断 6/10 台设备 → 该构建自动降级为 report（其他构建不受影响）', p2.data.policy.detections.root?.action === 'report' && p2.data.policy.detections.root?.fused && !p3.data.policy.detections.root, JSON.stringify(p2.data.policy.detections))
await admin('/api/admin/fuse?build=B2&name=root', 'DELETE')
const p4 = await client('/api/v1/policy', { device: 'd0', buildId: 'B2', platform: 'android' })
check('熔断：人工复位后恢复原处置', !p4.data.policy.detections.root)

// 3. 自动吊销：单台设备 10 分钟内 8 次风险事件
for (let i = 0; i < 8; i++) await client('/api/v1/risk', { device: 'bad-1', buildId: 'B4', platform: 'android', events: [{ code: 'D03', name: 'injection', detail: 'maps:frida', action: 'report' }] })
const p5 = await client('/api/v1/policy', { device: 'bad-1', buildId: 'B4', platform: 'android' })
check('自动吊销：单台设备短时间内大量风险事件 → 吊销，策略里 revoked = true', p5.data.policy.revoked === true && events().some((e) => e.type === 'auto-revoke' && e.device === 'bad-1'))

// 4. 交叉分析评分
// （真实场景 IP 由服务端从连接取得；这里在同一台机器上，用 X-Forwarded-For 无效，所以直接看指纹 / 账号 / 启动规律 / 高危项）
for (let i = 0; i < 12; i++) await client('/api/v1/policy', { device: 'farm-1', buildId: 'B5', platform: 'android', fp: 'hw-shared', account: 'acct-9' })
for (const d of ['farm-2', 'farm-3', 'farm-4']) await client('/api/v1/policy', { device: d, buildId: 'B5', platform: 'android', fp: 'hw-shared', account: 'acct-9' })
for (const fp of ['fp-x', 'fp-y', 'fp-z']) await client('/api/v1/policy', { device: 'farm-1', buildId: 'B5', platform: 'android', fp })
await client('/api/v1/risk', { device: 'farm-1', buildId: 'B5', platform: 'android', events: [{ code: 'D20', name: 'cloudPhone', detail: 'cgroup', action: 'report' }, { code: 'D13', name: 'root', detail: 'file', action: 'report' }] })
const deny = await fetch(`${BASE}/api/intel/device/farm-1`)
const intel = await fetch(`${BASE}/api/intel/device/farm-1`, { headers: { 'x-api-key': 'biz-key-123' } }).then((r) => r.json())
const clean = await fetch(`${BASE}/api/intel/device/d9`, { headers: { 'x-api-key': 'biz-key-123' } }).then((r) => r.json())
check('风险情报接口：没有 / 错误的 x-api-key 被拒绝', deny.status === 401)
check('交叉分析：指纹变化、同一指纹多设备号、账号换设备、高危环境叠加为高风险，并给出原因', intel.level === 'high' && intel.reasons.some((r) => /指纹变化/.test(r)) && intel.reasons.some((r) => /同一硬件指纹/.test(r)) && intel.reasons.some((r) => /账号/.test(r)) && intel.reasons.some((r) => /高危/.test(r)), `${intel.score} 分：${intel.reasons.join('；')}`)
check('交叉分析：正常设备低风险', clean.level === 'low' && clean.score < 40, `${clean.score} 分`)
const top = await admin('/api/admin/intel')
check('控制台：高风险设备排行', top[0]?.device === 'bad-1' || top.some((x) => x.device === 'farm-1'), top.slice(0, 3).map((x) => `${x.device}:${x.score}`).join(' '))

// 5. 预警推送
await sleep(800)
const jsonHooks = hooks.filter((h) => h.path === '/json')
const wecom = hooks.filter((h) => h.path === '/wecom')
const sigGood = jsonHooks.length > 0 && jsonHooks.every((h) => h.headers['x-omnishield-signature'] === createHmac('sha256', 'hook-secret').update(h.body).digest('hex'))
check('预警：熔断 / 自动吊销 / 风险升级推送到通用 Webhook（带 HMAC 签名，可验来源）', sigGood && jsonHooks.some((h) => /熔断/.test(h.body)) && jsonHooks.some((h) => /自动吊销/.test(h.body)) && jsonHooks.some((h) => /风险等级/.test(h.body)), `${jsonHooks.length} 条`)
check('预警：企业微信格式只收高危（级别过滤）', wecom.length > 0 && wecom.every((h) => JSON.parse(h.body).msgtype === 'text' && /高危/.test(JSON.parse(h.body).text.content)), `${wecom.length} 条`)
const before = hooks.length
for (let i = 0; i < 6; i++) await client('/api/v1/risk', { device: `d${i}`, buildId: 'B2', platform: 'android', events: [{ code: 'D13', name: 'root', detail: 'file', action: 'block' }] })
await sleep(500)
check('预警：同一事项 10 分钟内不重复推送', hooks.filter((h, i) => i >= before && /熔断/.test(h.body)).length === 0)

// 6. 三端策略一致（BK-081）：统一名称换成各端名字；一致性报告
await admin('/api/admin/policy', 'PUT', { global: { detections: { root: { action: 'warn' }, mirror: { action: 'block' } } }, builds: {} })
const pAnd = await client('/api/v1/policy', { device: 'u1', buildId: 'U1', platform: 'android' })
const pIos = await client('/api/v1/policy', { device: 'u2', buildId: 'U1', platform: 'ios' })
const pHm = await client('/api/v1/policy', { device: 'u3', buildId: 'U1', platform: 'harmony' })
const dA = pAnd.data.policy.detections
const dI = pIos.data.policy.detections
const dH = pHm.data.policy.detections
check('三端一致：同一条策略按各端名字下发（root ↔ jailbreak、screenShare ↔ mirror）', dA.root?.action === 'warn' && dA.screenShare?.action === 'block' && dI.jailbreak?.action === 'warn' && dI.mirror?.action === 'block' && dH.root?.action === 'warn' && dH.screenShare?.action === 'block' && !dI.root && !dA.mirror, JSON.stringify({ android: dA, ios: dI }))
await admin('/api/admin/policy', 'PUT', { global: {}, builds: {} })
const mk = (id, platform, det) => admin('/api/admin/builds', 'POST', { buildId: id, platform, createdAt: new Date().toISOString(), app: { name: 'com.bank.demo' }, detections: det, expect: {}, secrets: {}, platforms: {} })
await mk('CA1', 'android', { root: 'block', emulator: 'block', proxy: 'report' })
await mk('CI1', 'ios-package', { jailbreak: 'block', proxy: 'warn' })
await mk('CH1', 'harmony-source', { root: 'block', emulator: 'report', proxy: 'report' })
const cons = (await admin('/api/admin/consistency')).find((x) => x.app === 'com.bank.demo')
check('一致性报告：按规范名对齐三端处置，标出不一致项（emulator、proxy）', cons && Object.keys(cons.platforms).length === 3 && cons.rows.find((r) => r.name === 'root')?.consistent && cons.inconsistent.includes('proxy') && cons.inconsistent.includes('emulator') && !cons.inconsistent.includes('root'), JSON.stringify(cons?.inconsistent))

// 二、安卓端到端
const serial = process.env.ANDROID_SERIAL
if (serial) {
  const adb = (...a) => spawnSync('adb', ['-s', serial, ...a], { encoding: 'utf8' }).stdout || ''
  const port = srv.address().port
  adb('reverse', `tcp:${port}`, `tcp:${port}`)
  await run('bash', [join(HERE, 'fixtures', 'android-prefs', 'build.sh')], { env: { ...process.env, CLEARTEXT: '1' } })
  const src = join(HERE, 'fixtures', 'android-prefs', 'build', 'prefs-http.apk')
  const out = join(DATA, 'prefs-risk.apk')
  const pol = join(DATA, 'pol.json')
  writeFileSync(pol, JSON.stringify({ server: { url: `http://127.0.0.1:${port}`, serverPublicKey: ov.serverPublicKey, serverEcPublicKey: ov.serverEcPublicKey }, android: { detections: { memoryTool: { action: 'report' } } } }))
  const h = await run(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', src, '--out', out, '--policy', pol])
  // 云端特征：把系统设置的包名当成「新出现的内存修改器」（Android 10 没有包可见性限制）
  await admin('/api/admin/signatures', 'PUT', { android: { memtool: ['com.android.settings'] } })
  adb('uninstall', 'com.example.prefsdemo')
  adb('install', '-r', out)
  adb('shell', 'am', 'start', '-n', 'com.example.prefsdemo/.MainActivity')
  let got = null
  for (let i = 0; i < 30 && !got; i++) {
    await sleep(2000)
    got = events().find((e) => e.type === 'risk' && e.name === 'memoryTool' && e.detail === 'com.android.settings')
  }
  if (!got) {
    console.log('  [诊断] 加固输出：', h.stdout.split('\n').filter((l) => /✖|服务端|上报|策略/.test(l)).join(' | ').slice(0, 300))
    console.log('  [诊断] 服务端设备：', JSON.stringify(Object.keys(JSON.parse(readFileSync(join(DATA, 'devices.json'), 'utf8') || '{}'))).slice(0, 200))
    console.log('  [诊断] logcat：', adb('logcat', '-d').split('\n').filter((l) => /prefsdemo|SLB|Shield|AndroidRuntime|Cleartext|CLEARTEXT/i.test(l)).slice(-12).join('\n'))
  }
  check('安卓端到端：加固 App 拉到云端特征库后命中新特征并上报到服务端', h.status === 0 && !!got, got ? `${got.code} ${got.name} ${got.detail}` : h.status ? '加固失败' : '未收到上报')
  const cache = adb('shell', 'run-as com.example.prefsdemo cat files/.slbsig 2>/dev/null; cat /data/data/com.example.prefsdemo/files/.slbsig 2>/dev/null')
  check('安卓端到端：特征库缓存在本地（下次启动不联网也生效）', /com\.android\.settings/.test(cache), cache.slice(0, 80))
  adb('uninstall', 'com.example.prefsdemo')
  adb('reverse', '--remove', `tcp:${port}`)
} else console.log('- 跳过安卓端到端（未设置 ANDROID_SERIAL）')

srv.close()
hookSrv.close()
rmSync(DATA, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
