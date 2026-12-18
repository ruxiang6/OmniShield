// SLB-Shield 应用完整性令牌 · 离线验证（Node 18+，零依赖）：业务后台 / 网关直接验证，不用访问加固服务器。
// 需要两样材料（管理员从加固服务器 GET /api/admin/token-keys 取一次，存进后台配置）：ecPub（服务端 P-256 公钥，SPKI DER base64）、tokenKey（令牌密钥，base64，保密）
//
//   import { createVerifier } from './verify.mjs'
//   const v = createVerifier({ ecPub, tokenKey, aud: 'com.example.bank', maxLevel: 'medium', requireDevice: false })
//   const r = v.check({ token: req.headers['x-slb-integrity'], sig: req.headers['x-slb-integrity-sig'], method: req.method, path: req.originalUrl, body: rawBodyBuffer })
//   if (!r.ok) return res.status(403).json({ error: r.reason })   // r.claims：app / dev / lvl / risk / bid / ver / sub
import { createHash, createHmac, createPublicKey, hkdfSync, timingSafeEqual, verify } from 'crypto'

export function createVerifier({ ecPub, tokenKey, aud, maxLevel, requireDevice = false, skewMs = 120_000 }) {
  const pub = createPublicKey({ key: Buffer.from(ecPub, 'base64'), format: 'der', type: 'spki' })
  const tk = Buffer.from(tokenKey, 'base64')
  const seen = new Map()
  const order = { low: 0, medium: 1, high: 2 }
  function check({ token, sig, method, path, body, bodySha256, now = Date.now() }) {
    const parts = String(token || '').split('.')
    if (parts.length !== 3 || parts[0] !== 'slb1') return { ok: false, reason: 'token-format' }
    let good = false
    try {
      good = verify('sha256', Buffer.from(`${parts[0]}.${parts[1]}`), { key: pub, dsaEncoding: 'ieee-p1363' }, Buffer.from(parts[2], 'base64url'))
    } catch {}
    if (!good) return { ok: false, reason: 'token-signature' }
    let c
    try {
      c = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
    } catch {
      return { ok: false, reason: 'token-format' }
    }
    if (!c.exp || now > c.exp) return { ok: false, reason: 'token-expired', claims: c }
    if (aud && c.aud !== aud) return { ok: false, reason: 'token-audience', claims: c }
    if (c.app !== 'genuine') return { ok: false, reason: 'app-not-genuine', claims: c }
    if (requireDevice && c.dev !== 'attested') return { ok: false, reason: 'device-not-attested', claims: c }
    if (maxLevel && order[c.lvl] > order[maxLevel]) return { ok: false, reason: `risk-${c.lvl}`, claims: c }
    const m = /^(\d{10,16})\.([A-Za-z0-9_-]{43})$/.exec(String(sig || ''))
    if (!m) return { ok: false, reason: 'sig-format', claims: c }
    const ts = +m[1]
    if (Math.abs(now - ts) > skewMs) return { ok: false, reason: 'sig-stale', claims: c }
    const sk = Buffer.from(hkdfSync('sha256', tk, Buffer.from(c.jti), Buffer.from('slb-token/sk'), 32))
    if (createHash('sha256').update(sk).digest('hex').slice(0, 32) !== c.cnf) return { ok: false, reason: 'token-key-mismatch', claims: c }
    const bh = bodySha256 || createHash('sha256').update(body || Buffer.alloc(0)).digest('hex')
    const want = createHmac('sha256', sk).update(`${ts}\n${String(method).toUpperCase()}\n${path}\n${bh}`).digest()
    const got = Buffer.from(m[2], 'base64url')
    if (got.length !== want.length || !timingSafeEqual(got, want)) return { ok: false, reason: 'sig-mismatch', claims: c }
    // 防重放：时间窗口内同一签名只认一次
    if (seen.has(sig)) return { ok: false, reason: 'sig-replayed', claims: c }
    seen.set(sig, now)
    if (seen.size > 200_000) for (const [k, t] of seen) if (now - t > skewMs * 2) seen.delete(k)
    return { ok: true, claims: c }
  }
  return { check }
}
