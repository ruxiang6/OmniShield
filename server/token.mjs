// 应用完整性令牌（防接口刷单 / 账户盗用：业务后台或 WAF 只放行「真 App + 真设备」的请求）
//
// 签发（POST /api/v1/token，经现有客户端通道，响应带 ECDSA 签名）：
//   App 上报安装包度量（签名证书 / 构建）、本次运行命中的风险、临时 X25519 公钥 → 服务端核对度量、吊销、设备风险等级、平台官方设备证明 →
//   App 是真的才签发；令牌 = 'slb1.' + base64url(声明) + '.' + base64url(ES256 签名)（服务端 P-256 私钥，与客户端通道同一把）
//   声明：iss / aud（应用标识）/ sub（设备号摘要）/ bid（构建号）/ ver / app = genuine / dev = attested | unverified /
//        risk（本次运行命中 + 服务端风险等级理由）/ lvl（low / medium / high）/ iat / exp / jti / cnf（会话密钥摘要）
//   会话密钥 sk = HKDF(令牌密钥, salt = jti, 'slb-token/sk')：经 ECDH 加密下发给 App；验证方用同一令牌密钥按 jti 重新派生，不用存
// 每个请求：X-SLB-Integrity: 令牌；X-SLB-Integrity-Sig: 时间戳(毫秒).base64url(HMAC-SHA256(sk, 时间戳 \n 方法 \n 路径含查询 \n sha256hex(请求体)))
//   令牌被抄走也没用（没有 sk 签不出请求）；时间戳窗口 + 签名去重防重放
// 验证：在线 POST /api/v1/token/verify（请求头 x-slb-verifier: 验证方密钥）；或离线用 sdk/integrity-verify 里的 Node / Java 验证库
import { createCipheriv, createHash, createHmac, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, randomBytes, sign, timingSafeEqual, verify } from 'crypto'

const b64u = (b) => Buffer.from(b).toString('base64url')
export const TOKEN_PREFIX = 'slb1'

/** 会话密钥：HKDF(令牌密钥, jti) */
export const sessionKey = (tokenKey, jti) => Buffer.from(hkdfSync('sha256', Buffer.from(tokenKey, 'base64'), Buffer.from(jti), Buffer.from('slb-token/sk'), 32))

/** 请求签名原文 */
export const sigBase = (ts, method, path, bodySha256) => `${ts}\n${String(method).toUpperCase()}\n${path}\n${bodySha256}`

/**
 * 校验令牌与请求签名（服务端在线接口、Node 离线验证库共用）。
 * opts: { ecPub（SPKI DER base64 或 KeyObject）, tokenKey（base64）, aud?（应用标识，给了就核对）, now?, skewMs?（默认 120 秒）,
 *         seen?（Set，用来去重防重放）, requireDevice?（要求平台设备证明通过）, maxLevel?（'low' | 'medium' | 'high'，默认 'high' 不限）}
 * req: { token, sig（X-SLB-Integrity-Sig）, method, path, bodySha256 }
 */
export function verifyIntegrity(req, opts) {
  const now = opts.now ?? Date.now()
  const parts = String(req.token || '').split('.')
  if (parts.length !== 3 || parts[0] !== TOKEN_PREFIX) return { ok: false, reason: 'token-format' }
  const pub = typeof opts.ecPub === 'string' ? createPublicKey({ key: Buffer.from(opts.ecPub, 'base64'), format: 'der', type: 'spki' }) : opts.ecPub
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
  if (opts.aud && c.aud !== opts.aud) return { ok: false, reason: 'token-audience', claims: c }
  if (c.app !== 'genuine') return { ok: false, reason: 'app-not-genuine', claims: c }
  if (opts.requireDevice && c.dev !== 'attested') return { ok: false, reason: 'device-not-attested', claims: c }
  const order = { low: 0, medium: 1, high: 2 }
  if (opts.maxLevel && order[c.lvl] > order[opts.maxLevel]) return { ok: false, reason: `risk-${c.lvl}`, claims: c }
  // 请求签名
  const m = /^(\d{10,16})\.([A-Za-z0-9_-]{43})$/.exec(String(req.sig || ''))
  if (!m) return { ok: false, reason: 'sig-format', claims: c }
  const ts = +m[1]
  if (Math.abs(now - ts) > (opts.skewMs ?? 120_000)) return { ok: false, reason: 'sig-stale', claims: c }
  const sk = sessionKey(opts.tokenKey, c.jti)
  if (createHash('sha256').update(sk).digest('hex').slice(0, 32) !== c.cnf) return { ok: false, reason: 'token-key-mismatch', claims: c }
  const want = createHmac('sha256', sk).update(sigBase(ts, req.method, req.path, req.bodySha256 || createHash('sha256').update('').digest('hex'))).digest()
  const got = Buffer.from(m[2], 'base64url')
  if (got.length !== want.length || !timingSafeEqual(got, want)) return { ok: false, reason: 'sig-mismatch', claims: c }
  if (opts.seen) {
    if (opts.seen.has(req.sig)) return { ok: false, reason: 'sig-replayed', claims: c }
    opts.seen.add(req.sig)
    if (opts.seen.size > 100_000) opts.seen.clear()
  }
  return { ok: true, claims: c }
}

/**
 * 服务端令牌服务。deps: { readJson, writeJson, serverEc（私钥）, serverEcPub（SPKI DER base64）, score(device) → {level, reasons},
 *   deviceInfo(id), event(e) }
 * 配置（config.json 的 token 段，只读）：{ ttlMinutes: 10, requireDevice: false, denyLevel: 'high'（设备风险达到此级别不签发，'none' 不拦）}
 * 令牌密钥与验证方密钥摘要单独存 token.json（服务器部署时由主密钥加密）
 */
export function createTokenService(deps) {
  const conf = () => ({ ttlMinutes: 10, requireDevice: false, denyLevel: 'high', ...(deps.readJson('config.json', {}).token || {}) })
  const state = () => deps.readJson('token.json', {})
  // 令牌密钥（派生会话密钥用）：首次使用时生成
  const tokenKey = () => {
    const c = state()
    if (c.tokenKey) return c.tokenKey
    c.tokenKey = randomBytes(32).toString('base64')
    deps.writeJson('token.json', c)
    return c.tokenKey
  }
  const seen = new Set()

  /** 签发。body = 客户端通道请求体（含 eph、risks）；mc = 度量核对结果；revoked = 设备是否吊销 */
  function issue(body, mc, revoked) {
    const k = conf()
    const deny = (reason) => {
      deps.event({ type: 'token-deny', device: body.device, buildId: body.buildId, reason })
      return { ok: false, reason }
    }
    if (revoked) return deny('device-revoked')
    if (!mc.ok) return deny(mc.reason || `tampered:${(mc.problems || []).join(',')}`)
    const s = deps.score(String(body.device || ''))
    const order = { low: 0, medium: 1, high: 2 }
    if (k.denyLevel !== 'none' && order[s.level] >= order[k.denyLevel || 'high']) return deny(`risk-${s.level}`)
    const info = deps.deviceInfo(String(body.device || '')) || {}
    const attested = !!info.pattest && Date.now() - info.pattest < 24 * 3600_000
    if (k.requireDevice && !attested) return deny('device-not-attested')
    const jti = randomBytes(12).toString('base64url')
    const sk = sessionKey(tokenKey(), jti)
    const now = Date.now()
    const risks = [...new Set([...(Array.isArray(body.risks) ? body.risks.map((x) => String(x).slice(0, 24)).slice(0, 20) : [])])]
    const claims = {
      iss: 'slb-shield',
      aud: mc.build?.app?.name || '',
      sub: createHash('sha256').update(String(body.device || '')).digest('hex').slice(0, 24),
      bid: body.buildId,
      ver: body.appVersion || '',
      plat: body.platform || '',
      app: 'genuine',
      dev: attested ? 'attested' : 'unverified',
      lvl: s.level,
      risk: [...risks, ...s.reasons.slice(0, 5)],
      iat: now,
      exp: now + Math.max(1, Math.min(60, +k.ttlMinutes || 10)) * 60_000,
      jti,
      cnf: createHash('sha256').update(sk).digest('hex').slice(0, 32)
    }
    const head = `${TOKEN_PREFIX}.${b64u(JSON.stringify(claims))}`
    const token = `${head}.${b64u(sign('sha256', Buffer.from(head), { key: deps.serverEc, dsaEncoding: 'ieee-p1363' }))}`
    // 会话密钥经 ECDH（X25519）加密下发
    let skEnc = ''
    try {
      // 客户端临时公钥：X25519（桌面 / iOS / 鸿蒙）或 P-256（安卓全版本都支持），服务端生成同类型的临时密钥
      const peer = createPublicKey({ key: Buffer.from(String(body.eph || ''), 'base64'), format: 'der', type: 'spki' })
      const eph = peer.asymmetricKeyType === 'ec' ? generateKeyPairSync('ec', { namedCurve: 'prime256v1' }) : generateKeyPairSync('x25519')
      const shared = diffieHellman({ privateKey: eph.privateKey, publicKey: peer })
      if (body.wrap === 'ctr-hmac') {
        // iOS（Objective-C 没有公开的 AES-GCM）：AES-256-CTR + HMAC-SHA256；布局 iv(16) | tag(32) | 密文，tag = HMAC(mk, iv ‖ 密文)
        const ek = Buffer.from(hkdfSync('sha256', shared, Buffer.from(jti), Buffer.from('slb-token/wrap-ctr-e'), 32))
        const mk = Buffer.from(hkdfSync('sha256', shared, Buffer.from(jti), Buffer.from('slb-token/wrap-ctr-m'), 32))
        const iv = randomBytes(16)
        const c = createCipheriv('aes-256-ctr', ek, iv)
        const ct = Buffer.concat([c.update(sk), c.final()])
        skEnc = Buffer.concat([iv, createHmac('sha256', mk).update(iv).update(ct).digest(), ct]).toString('base64')
      } else {
        const kk = Buffer.from(hkdfSync('sha256', shared, Buffer.from(jti), Buffer.from('slb-token/wrap'), 32))
        const iv = randomBytes(12)
        const c = createCipheriv('aes-256-gcm', kk, iv)
        c.setAAD(Buffer.from(jti))
        const ct = Buffer.concat([c.update(sk), c.final()])
        skEnc = Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64')
      }
      deps.event({ type: 'token-issue', device: body.device, buildId: body.buildId, dev: claims.dev, lvl: claims.lvl })
      return { ok: true, token, exp: claims.exp, eph: eph.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'), sk: skEnc }
    } catch {
      return deny('bad-eph')
    }
  }

  /** 在线验证：验证方密钥（只存摘要）+ 令牌 + 请求签名 */
  function verifyOnline(headers, body) {
    const key = String(headers['x-slb-verifier'] || '')
    const hashes = state().verifierKeyHashes || []
    if (!key || !hashes.includes(createHash('sha256').update(key).digest('hex'))) return { status: 401, body: { ok: false, reason: 'verifier-key' } }
    const r = verifyIntegrity({ token: body.token, sig: body.sig, method: body.method, path: body.path, bodySha256: body.bodySha256 }, { ecPub: deps.serverEcPub, tokenKey: tokenKey(), aud: body.aud, seen, requireDevice: !!body.requireDevice, maxLevel: body.maxLevel })
    deps.event({ type: r.ok ? 'token-verify-ok' : 'token-verify-fail', device: r.claims?.sub, buildId: r.claims?.bid, reason: r.reason })
    return { status: 200, body: r }
  }

  /** 新建验证方密钥（只显示一次，存摘要） */
  function newVerifierKey() {
    tokenKey()
    const c = state()
    const key = `slbv_${randomBytes(24).toString('base64url')}`
    c.verifierKeyHashes = [...(c.verifierKeyHashes || []), createHash('sha256').update(key).digest('hex')]
    deps.writeJson('token.json', c)
    return key
  }

  return { issue, verifyOnline, newVerifierKey, tokenKey, conf }
}
