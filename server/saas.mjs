// SaaS 自助注册与试用（H-12）+ 加固平台合规（YD/T 3474：禁止加固恶意 App、提交者实名、能追查加固前的 App）
//   开关：config.json 的 saas.enabled（私有化部署默认关闭）
//   注册：邮箱 + 密码（scrypt 加盐）→ 验证码（经 saas.codeWebhook 交给邮件 / 短信网关；saas.devCodes 只用于测试，验证码随响应返回）
//   试用：未实名账号 trialJobs 次（默认 3）、单文件 trialMaxMB（默认 50）；实名提交（企业名、统一社会信用代码含校验位、联系人、手机）
//         → 管理员审核通过后每天 dailyJobs 次（默认 50）、单文件 maxMB（默认 1024）
//   隔离：任务只对所属账号可见；会话令牌（HMAC 签名，12 小时）或账号 API 密钥（CI 用，只保存哈希）
//   合规：加固前比对恶意样本哈希黑名单 + 可选外部扫描器（saas.scanCmd，如 "clamscan --no-summary {file}"，退出码非 0 即拒绝）；
//         每次提交与完成都写审计（账号、IP、文件名、原包 / 产物 SHA-256、大小）；原包保留 saas.retentionDays 天（默认 180）便于追查
import { createHash, createHmac, randomBytes, randomInt, scryptSync, timingSafeEqual } from 'crypto'
import { createReadStream, existsSync, readFileSync, readdirSync, rmSync, statSync } from 'fs'
import { join } from 'path'
import { spawn } from 'child_process'

const CREDIT_CHARS = '0123456789ABCDEFGHJKLMNPQRTUWXY'
const CREDIT_W = [1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28]
/** 统一社会信用代码（GB 32100-2015）校验位 */
export function validCreditCode(code) {
  const c = String(code || '').toUpperCase()
  if (!/^[0-9A-HJ-NPQRTUWXY]{2}\d{6}[0-9A-HJ-NPQRTUWXY]{10}$/.test(c)) return false
  let sum = 0
  for (let i = 0; i < 17; i++) sum += CREDIT_CHARS.indexOf(c[i]) * CREDIT_W[i]
  return CREDIT_CHARS[(31 - (sum % 31)) % 31] === c[17]
}
const sha256File = (f) =>
  new Promise((resolve, reject) => {
    const h = createHash('sha256')
    createReadStream(f).on('data', (d) => h.update(d)).on('end', () => resolve(h.digest('hex'))).on('error', reject)
  })

export function createSaas({ DATA, readJson, writeJson, event, cfg, autoJob, jobs, send, readBody }) {
  const C = () => ({ trialJobs: 3, trialMaxMB: 50, dailyJobs: 50, maxMB: 1024, retentionDays: 180, ...(cfg().saas || {}) })
  const accounts = () => readJson('saas-accounts.json', {})
  const saveAccounts = (a) => writeJson('saas-accounts.json', a)
  const blocklist = () => readJson('saas-blocklist.json', { sha256: [] })
  const secret = (() => {
    const f = 'saas-secret.json'
    let s = readJson(f, null)
    if (!s) writeJson(f, (s = { k: randomBytes(32).toString('base64') }))
    return Buffer.from(s.k, 'base64')
  })()
  const hashPw = (pw, salt = randomBytes(16)) => `scrypt$${salt.toString('base64')}$${scryptSync(pw, salt, 32).toString('base64')}`
  const checkPw = (pw, stored) => {
    const [, salt, h] = String(stored).split('$')
    const a = scryptSync(pw, Buffer.from(salt, 'base64'), 32)
    const b = Buffer.from(h, 'base64')
    return a.length === b.length && timingSafeEqual(a, b)
  }
  const sessionToken = (id) => {
    const p = Buffer.from(JSON.stringify({ a: id, exp: Date.now() + 12 * 3600_000 })).toString('base64url')
    return `${p}.${createHmac('sha256', secret).update(p).digest('base64url')}`
  }
  const keyHash = (k) => createHash('sha256').update(k).digest('hex')
  /** 当前账号：Bearer 会话令牌或 x-api-key */
  function who(req) {
    const a = accounts()
    const key = req.headers['x-api-key']
    if (key) {
      const h = keyHash(String(key))
      return Object.values(a).find((x) => x.apiKey === h) || null
    }
    const t = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '')
    const [p, sig] = t.split('.')
    if (!p || !sig) return null
    const want = createHmac('sha256', secret).update(p).digest('base64url')
    if (want.length !== sig.length || !timingSafeEqual(Buffer.from(want), Buffer.from(sig))) return null
    const d = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'))
    if (d.exp < Date.now()) return null
    return a[d.a] || null
  }
  const pub = (x) => ({ id: x.id, email: x.email, verified: !!x.verified, realname: x.realname ? { ...x.realname, status: x.realname.status } : null, plan: x.realname?.status === 'approved' ? 'standard' : 'trial', suspended: !!x.suspended, quota: quota(x), createdAt: x.createdAt })
  function quota(x) {
    const c = C()
    const mine = [...jobs.values()].filter((j) => j.account === x.id && j.state !== 'rejected')
    if (x.realname?.status === 'approved') {
      const today = new Date().toISOString().slice(0, 10)
      const used = mine.filter((j) => j.createdAt.startsWith(today)).length
      return { plan: 'standard', limit: c.dailyJobs, used, left: Math.max(0, c.dailyJobs - used), maxMB: c.maxMB, period: 'day' }
    }
    return { plan: 'trial', limit: c.trialJobs, used: mine.length, left: Math.max(0, c.trialJobs - mine.length), maxMB: c.trialMaxMB, period: 'total' }
  }
  const regRate = new Map()
  const tooMany = (ip) => {
    const k = `${ip}|${Math.floor(Date.now() / 3600_000)}`
    const n = (regRate.get(k) || 0) + 1
    regRate.set(k, n)
    return n > 20
  }
  async function sendCode(email, code) {
    const c = C()
    if (c.codeWebhook) {
      try {
        await fetch(c.codeWebhook, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email, code, purpose: 'omnishield-verify' }), signal: AbortSignal.timeout(8000) })
      } catch (e) {
        event({ type: 'saas-code-error', email, error: String(e.message || e) })
      }
    }
  }

  // 原包保留期到了：删除任务目录里的文件（审计记录保留）
  function sweep() {
    const days = C().retentionDays
    const dir = join(DATA, 'jobs')
    if (!existsSync(dir)) return
    for (const j of jobs.values()) {
      if (!j.account || !j.finishedAt || Date.now() - Date.parse(j.finishedAt) < days * 86400_000) continue
      const d = join(dir, j.id)
      if (!existsSync(d)) continue
      for (const f of readdirSync(d)) if (f !== 'job.json') rmSync(join(d, f), { recursive: true, force: true })
      j.purged = true
      event({ type: 'saas-purge', job: j.id, account: j.account })
    }
  }
  setInterval(sweep, 6 * 3600_000).unref()

  async function handle(req, res, u, path, ip) {
    const seg = path.split('/').slice(3)
    const json = async () => JSON.parse((await readBody(req, 64 << 10)).toString('utf8') || '{}')
    if (!C().enabled) return send(res, 404, { error: 'saas-disabled' })
    if (seg[0] === 'register' && req.method === 'POST') {
      if (tooMany(ip)) return send(res, 429, { error: 'rate' })
      const b = await json()
      const email = String(b.email || '').trim().toLowerCase()
      if (!/^[^@\s]{1,64}@[^@\s]{1,190}\.[a-z]{2,}$/i.test(email)) return send(res, 400, { error: 'email' })
      if (String(b.password || '').length < 8) return send(res, 400, { error: 'password-too-short' })
      const a = accounts()
      if (Object.values(a).some((x) => x.email === email && x.verified)) return send(res, 409, { error: 'exists' })
      const old = Object.values(a).find((x) => x.email === email)
      const id = old?.id || `u${Date.now().toString(36)}${randomBytes(3).toString('hex')}`
      const code = String(randomInt(0, 1e6)).padStart(6, '0')
      a[id] = { id, email, pw: hashPw(String(b.password)), verified: false, code: keyHash(code), codeExp: Date.now() + 10 * 60_000, codeTries: 0, createdAt: old?.createdAt || new Date().toISOString(), regIp: ip }
      saveAccounts(a)
      event({ type: 'saas-register', account: id, email, ip })
      await sendCode(email, code)
      return send(res, 200, { ok: true, ...(C().devCodes ? { devCode: code } : {}) })
    }
    if (seg[0] === 'verify' && req.method === 'POST') {
      const b = await json()
      const a = accounts()
      const x = Object.values(a).find((y) => y.email === String(b.email || '').trim().toLowerCase())
      if (!x || x.verified) return send(res, 400, { error: 'invalid' })
      if (x.codeTries >= 5 || Date.now() > x.codeExp) return send(res, 400, { error: 'code-expired' })
      if (keyHash(String(b.code || '')) !== x.code) {
        x.codeTries++
        saveAccounts(a)
        return send(res, 400, { error: 'code' })
      }
      x.verified = true
      delete x.code
      saveAccounts(a)
      event({ type: 'saas-verified', account: x.id, email: x.email, ip })
      return send(res, 200, { ok: true, token: sessionToken(x.id) })
    }
    if (seg[0] === 'login' && req.method === 'POST') {
      if (tooMany(ip)) return send(res, 429, { error: 'rate' })
      const b = await json()
      const x = Object.values(accounts()).find((y) => y.email === String(b.email || '').trim().toLowerCase())
      if (!x || !x.verified || !checkPw(String(b.password || ''), x.pw)) return send(res, 401, { error: 'login' })
      if (x.suspended) return send(res, 403, { error: 'suspended' })
      event({ type: 'saas-login', account: x.id, ip })
      return send(res, 200, { token: sessionToken(x.id) })
    }
    // 以下需要登录
    const me = who(req)
    if (!me) return send(res, 401, { error: 'unauthorized' })
    if (me.suspended) return send(res, 403, { error: 'suspended' })
    if (seg[0] === 'me') return send(res, 200, pub(me))
    if (seg[0] === 'realname' && req.method === 'POST') {
      const b = await json()
      const company = String(b.company || '').trim()
      const creditCode = String(b.creditCode || '').trim().toUpperCase()
      const contact = String(b.contact || '').trim()
      const phone = String(b.phone || '').trim()
      if (company.length < 4 || company.length > 100) return send(res, 400, { error: 'company' })
      if (!validCreditCode(creditCode)) return send(res, 400, { error: 'credit-code' })
      if (!contact || !/^1[3-9]\d{9}$/.test(phone)) return send(res, 400, { error: 'contact-phone' })
      const a = accounts()
      a[me.id].realname = { company, creditCode, contact, phone, status: 'pending', submittedAt: new Date().toISOString() }
      saveAccounts(a)
      event({ type: 'saas-realname', account: me.id, company, creditCode, ip })
      return send(res, 200, pub(a[me.id]))
    }
    if (seg[0] === 'apikey' && req.method === 'POST') {
      const k = `osk_${randomBytes(24).toString('base64url')}`
      const a = accounts()
      a[me.id].apiKey = keyHash(k)
      saveAccounts(a)
      event({ type: 'saas-apikey', account: me.id, ip })
      return send(res, 200, { apiKey: k, note: '只显示这一次，请妥善保存' })
    }
    if (seg[0] === 'jobs') {
      if (req.method === 'POST' && !seg[1]) {
        const q = quota(me)
        if (q.left <= 0) {
          req.resume()
          return send(res, 402, { error: 'quota', quota: q })
        }
        const len = +req.headers['content-length'] || 0
        if (len > q.maxMB * 1048576) {
          req.resume()
          return send(res, 413, { error: 'too-large', maxMB: q.maxMB })
        }
        const r = await autoJob(req, u, {
          meta: { account: me.id },
          maxBytes: q.maxMB * 1048576,
          pre: async (file, j) => {
            const sha = await sha256File(file)
            j.inputSha256 = sha
            j.inputSize = statSync(file).size
            event({ type: 'saas-job', account: me.id, email: me.email, company: me.realname?.company || '', ip, job: j.id, name: j.name, size: j.inputSize, sha256: sha })
            if (blocklist().sha256.includes(sha)) {
              event({ type: 'saas-blocked', account: me.id, job: j.id, sha256: sha, reason: 'blocklist' })
              return '文件在恶意样本黑名单中，平台拒绝加固'
            }
            const cmd = C().scanCmd
            if (cmd) {
              const parts = cmd.split(/\s+/).map((x) => (x === '{file}' ? file : x))
              const code = await new Promise((resolve) => spawn(parts[0], parts.slice(1), { stdio: 'ignore' }).on('exit', resolve).on('error', () => resolve(-1)))
              if (code !== 0) {
                event({ type: 'saas-blocked', account: me.id, job: j.id, sha256: sha, reason: `scan:${code}` })
                return '安全扫描未通过，平台拒绝加固'
              }
            }
            return null
          },
          post: async (j, out) => {
            j.outputSha256 = await sha256File(out)
            event({ type: 'saas-job-done', account: me.id, job: j.id, sha256: j.inputSha256, outputSha256: j.outputSha256, result: j.result })
          }
        })
        if (r.error) return send(res, 403, r)
        return send(res, 200, r)
      }
      if (!seg[1]) return send(res, 200, [...jobs.values()].filter((j) => j.account === me.id).sort((a, b) => b.createdAt.localeCompare(a.createdAt)).map(({ output, ...j }) => j))
      const j = jobs.get(seg[1])
      if (!j || j.account !== me.id) return send(res, 404, { error: 'job' })
      const dir = join(DATA, 'jobs', j.id)
      if (seg[2] === 'log') return send(res, 200, existsSync(join(dir, 'log.txt')) ? readFileSync(join(dir, 'log.txt')) : '', 'text/plain; charset=utf-8')
      if (seg[2] === 'result') {
        const f = j.result ? join(dir, 'output', j.result) : ''
        if (!f || !existsSync(f)) return send(res, 404, { error: 'no result' })
        res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': statSync(f).size, 'content-disposition': `attachment; filename*=UTF-8''${encodeURIComponent(j.result)}` })
        return createReadStream(f).pipe(res)
      }
      const { output, ...rest } = j
      return send(res, 200, rest)
    }
    return send(res, 404, { error: 'not found' })
  }

  /** 管理接口：/api/admin/saas/... */
  async function admin(req, res, seg) {
    const json = async () => JSON.parse((await readBody(req, 64 << 10)).toString('utf8') || '{}')
    if (seg[0] === 'accounts') return send(res, 200, Object.values(accounts()).map((x) => ({ ...pub(x), regIp: x.regIp })))
    if (seg[0] === 'review' && req.method === 'POST') {
      const b = await json()
      const a = accounts()
      const x = a[b.id]
      if (!x || !x.realname) return send(res, 404, { error: 'account' })
      x.realname.status = b.approve ? 'approved' : 'rejected'
      x.realname.reviewedAt = new Date().toISOString()
      x.realname.note = String(b.note || '')
      saveAccounts(a)
      event({ type: 'saas-review', account: x.id, approve: !!b.approve, note: x.realname.note })
      return send(res, 200, pub(x))
    }
    if (seg[0] === 'suspend' && req.method === 'POST') {
      const b = await json()
      const a = accounts()
      if (!a[b.id]) return send(res, 404, { error: 'account' })
      a[b.id].suspended = !!b.suspend
      saveAccounts(a)
      event({ type: 'saas-suspend', account: b.id, suspend: !!b.suspend })
      return send(res, 200, pub(a[b.id]))
    }
    if (seg[0] === 'blocklist') {
      if (req.method === 'PUT') {
        const b = await json()
        writeJson('saas-blocklist.json', { sha256: (b.sha256 || []).map((x) => String(x).toLowerCase()).filter((x) => /^[0-9a-f]{64}$/.test(x)) })
        event({ type: 'admin', action: 'saas-blocklist' })
      }
      return send(res, 200, blocklist())
    }
    return send(res, 404, { error: 'not found' })
  }

  return { handle, admin, sweep, validCreditCode }
}
