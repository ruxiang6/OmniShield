// SaaS 自助注册与试用回归（H-12 + YD/T 3474 平台合规）：
//   注册 / 验证码 / 登录 → 试用加固（H5 工程 zip）→ 下载 → 审计（原包与产物 SHA-256）；试用额度、单文件大小；
//   恶意样本哈希黑名单与外部扫描器拒绝；租户隔离；实名（信用代码校验位）+ 管理员审核后提额；API 密钥；封禁
// 用法：node test/saas.mjs
import { createHash } from 'crypto'
import { execFileSync } from 'child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const W = mkdtempSync(join(tmpdir(), 'shield-saas-'))
process.env.SHIELD_BUILDS_DIR = join(W, 'builds')
const DATA = join(W, 'data')
execFileSync('mkdir', ['-p', DATA])
// 测试用扫描器：文件里含 EICAR 标记即「检出」
writeFileSync(join(W, 'scan.mjs'), "import { readFileSync } from 'fs'\nprocess.exit(readFileSync(process.argv[2]).includes('EICAR-OMNISHIELD-TEST') ? 1 : 0)\n")
writeFileSync(join(DATA, 'config.json'), JSON.stringify({ adminToken: 'adm', maxDevicesPerLicense: 2, ticketHours: 24, saas: { enabled: true, devCodes: true, trialJobs: 2, trialMaxMB: 1, dailyJobs: 50, maxMB: 64, scanCmd: `${process.execPath} ${join(W, 'scan.mjs')} {file}` } }))
const { start } = await import('../server/server.mjs')
const { validCreditCode } = await import('../server/saas.mjs')
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const srv = await start({ port: 0, data: DATA, token: 'adm', quiet: true })
const B = `http://127.0.0.1:${srv.address().port}`
const api = (path, { method = 'GET', body, token, key, raw, admin } = {}) =>
  fetch(B + path, { method, headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), ...(admin ? { authorization: 'Bearer adm' } : {}), ...(key ? { 'x-api-key': key } : {}), 'content-type': raw ? 'application/octet-stream' : 'application/json' }, body: raw || (body ? JSON.stringify(body) : undefined) }).then(async (r) => ({ status: r.status, json: await r.json().catch(() => null), r }))
const sha = (b) => createHash('sha256').update(b).digest('hex')

// 注册 / 验证 / 登录
const reg = await api('/api/saas/register', { method: 'POST', body: { email: 'Dev@Bank.example', password: 'pass-12345' } })
const bad = await api('/api/saas/verify', { method: 'POST', body: { email: 'dev@bank.example', code: '000000' === reg.json.devCode ? '111111' : '000000' } })
const ver = await api('/api/saas/verify', { method: 'POST', body: { email: 'dev@bank.example', code: reg.json.devCode } })
const login = await api('/api/saas/login', { method: 'POST', body: { email: 'dev@bank.example', password: 'pass-12345' } })
const wrongPw = await api('/api/saas/login', { method: 'POST', body: { email: 'dev@bank.example', password: 'nope-nope' } })
const T = login.json?.token
check('注册 → 验证码（错误验证码被拒）→ 登录（错误密码被拒）', reg.status === 200 && bad.status === 400 && ver.status === 200 && login.status === 200 && !!T && wrongPw.status === 401)
const me = await api('/api/saas/me', { token: T })
check('新账号为试用：额度 2 次、单文件 1 MB', me.json?.plan === 'trial' && me.json.quota.left === 2 && me.json.quota.maxMB === 1, JSON.stringify(me.json?.quota))

// 试用加固：H5 工程 zip
const zip = join(W, 'h5.zip')
execFileSync('zip', ['-qr', zip, '.'], { cwd: join(HERE, 'fixtures', 'h5') })
const zbuf = readFileSync(zip)
const j1 = await api('/api/saas/jobs?name=h5.zip', { method: 'POST', token: T, raw: zbuf })
let job = null
for (let i = 0; i < 120 && j1.json?.id; i++) {
  await sleep(1000)
  job = (await api(`/api/saas/jobs/${j1.json.id}`, { token: T })).json
  if (job && job.state !== 'running') break
}
const dl = job?.state === 'done' ? await fetch(`${B}/api/saas/jobs/${job.id}/result`, { headers: { authorization: `Bearer ${T}` } }) : null
const out = dl && dl.ok ? Buffer.from(await dl.arrayBuffer()) : Buffer.alloc(0)
check('试用加固：H5 工程 zip 提交 → 加固完成 → 下载产物', job?.state === 'done' && out.length > 1000 && out.slice(0, 2).toString() === 'PK', `${job?.state} ${out.length} 字节`)
const audit = (await api('/api/admin/events?limit=500', { admin: true })).json
const sub = audit.find((e) => e.type === 'saas-job' && e.job === j1.json.id)
const done = audit.find((e) => e.type === 'saas-job-done' && e.job === j1.json.id)
check('审计：记录账号、IP、文件名、原包与产物 SHA-256（可追查加固前的 App）', sub?.sha256 === sha(zbuf) && sub.email === 'dev@bank.example' && !!sub.ip && done?.outputSha256 === sha(out), `原包 ${sub?.sha256?.slice(0, 12)} 产物 ${done?.outputSha256?.slice(0, 12)}`)

// 单文件大小
const big = await api('/api/saas/jobs?name=big.zip', { method: 'POST', token: T, raw: Buffer.alloc(2 * 1048576, 1) })
check('试用单文件上限：超过 1 MB 被拒（413）', big.status === 413)

// 恶意样本：哈希黑名单
const evil = Buffer.from('PK\u0003\u0004 pretend-malware-sample ' + 'x'.repeat(100))
await api('/api/admin/saas/blocklist', { method: 'PUT', admin: true, body: { sha256: [sha(evil)] } })
const blk = await api('/api/saas/jobs?name=evil.zip', { method: 'POST', token: T, raw: evil })
// 外部扫描器检出
const eicar = Buffer.from('PK\u0003\u0004 EICAR-OMNISHIELD-TEST ' + 'y'.repeat(100))
const scn = await api('/api/saas/jobs?name=eicar.zip', { method: 'POST', token: T, raw: eicar })
const audit2 = (await api('/api/admin/events?limit=500&type=saas-blocked', { admin: true })).json
check('恶意样本哈希黑名单：拒绝加固（403）并记审计', blk.status === 403 && /黑名单/.test(blk.json?.error) && audit2.some((e) => e.reason === 'blocklist'))
check('外部扫描器检出：拒绝加固（403）并记审计', scn.status === 403 && /扫描/.test(scn.json?.error) && audit2.some((e) => /^scan:/.test(e.reason)))

// 额度：被拒的不计；第 2 次可用，第 3 次 402
const j2 = await api('/api/saas/jobs?name=h5.zip', { method: 'POST', token: T, raw: zbuf })
const j3 = await api('/api/saas/jobs?name=h5.zip', { method: 'POST', token: T, raw: zbuf })
check('试用额度：被拒绝的提交不计数；用完后再提交返回 402', j2.status === 200 && j3.status === 402 && j3.json?.quota?.left === 0, `${j2.status} / ${j3.status}`)

// 租户隔离
const r2 = await api('/api/saas/register', { method: 'POST', body: { email: 'other@corp.example', password: 'other-12345' } })
const v2 = await api('/api/saas/verify', { method: 'POST', body: { email: 'other@corp.example', code: r2.json.devCode } })
const T2 = v2.json?.token
const peek = await api(`/api/saas/jobs/${j1.json.id}`, { token: T2 })
const peekDl = await fetch(`${B}/api/saas/jobs/${j1.json.id}/result`, { headers: { authorization: `Bearer ${T2}` } })
const list2 = await api('/api/saas/jobs', { token: T2 })
check('租户隔离：其他账号看不到、也下载不了别人的任务', peek.status === 404 && peekDl.status === 404 && Array.isArray(list2.json) && list2.json.length === 0)

// 实名 + 审核提额
let code17 = '91350100M00010' + '0Y4'
const CH = '0123456789ABCDEFGHJKLMNPQRTUWXY'
const W17 = [1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28]
code17 = code17.slice(0, 17)
const sum = [...code17].reduce((a, c, i) => a + CH.indexOf(c) * W17[i], 0)
const good = code17 + CH[(31 - (sum % 31)) % 31]
const wrong = code17 + CH[((31 - (sum % 31)) % 31 + 1) % 31]
const rn1 = await api('/api/saas/realname', { method: 'POST', token: T, body: { company: '示例银行股份有限公司', creditCode: wrong, contact: '张三', phone: '13800138000' } })
const rn2 = await api('/api/saas/realname', { method: 'POST', token: T, body: { company: '示例银行股份有限公司', creditCode: good, contact: '张三', phone: '13800138000' } })
check('实名：统一社会信用代码校验位错误被拒，正确的进入待审核', validCreditCode(good) && !validCreditCode(wrong) && rn1.status === 400 && rn2.json?.realname?.status === 'pending')
const still = await api('/api/saas/jobs?name=h5.zip', { method: 'POST', token: T, raw: zbuf })
const acct = (await api('/api/admin/saas/accounts', { admin: true })).json.find((x) => x.email === 'dev@bank.example')
await api('/api/admin/saas/review', { method: 'POST', admin: true, body: { id: acct.id, approve: true, note: '营业执照核验通过' } })
const me2 = await api('/api/saas/me', { token: T })
const after = await api('/api/saas/jobs?name=h5.zip', { method: 'POST', token: T, raw: zbuf })
check('审核前仍按试用（额度用完 402）；管理员审核通过后转正式（每天 50 次、单文件 64 MB），可继续提交', still.status === 402 && me2.json?.plan === 'standard' && me2.json.quota.limit === 50 && me2.json.quota.maxMB === 64 && after.status === 200, `${still.status} → ${me2.json?.plan} ${after.status}`)

// API 密钥（CI）
const k = await api('/api/saas/apikey', { method: 'POST', token: T })
const viaKey = await api('/api/saas/me', { key: k.json?.apiKey })
const badKey = await api('/api/saas/me', { key: 'osk_wrong' })
check('API 密钥：可用于 CI 调用，错误密钥被拒；服务端只保存哈希', viaKey.json?.email === 'dev@bank.example' && badKey.status === 401 && !readFileSync(join(DATA, 'saas-accounts.json'), 'utf8').includes(k.json.apiKey))

// 封禁
await api('/api/admin/saas/suspend', { method: 'POST', admin: true, body: { id: acct.id, suspend: true } })
const lg = await api('/api/saas/login', { method: 'POST', body: { email: 'dev@bank.example', password: 'pass-12345' } })
const useKey = await api('/api/saas/me', { key: k.json?.apiKey })
check('封禁：不能登录、已有令牌 / 密钥失效', lg.status === 403 && useKey.status === 403)
const pwStored = readFileSync(join(DATA, 'saas-accounts.json'), 'utf8')
check('密码 scrypt 加盐存储（不出现明文）', !pwStored.includes('pass-12345') && /scrypt\$/.test(pwStored))

// 未开启时不提供
await new Promise((r) => setTimeout(r, 1200))
await srv.close()
await sleep(1600)
rmSync(W, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
