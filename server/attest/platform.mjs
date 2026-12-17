// 平台官方设备证明的服务端校验（零第三方依赖，只用 Node 内置 crypto）。三端都按厂商官方文档的步骤逐项校验，任何一步不过即判失败并给出原因：
//
//   鸿蒙 Device Security Kit：safetyDetect.checkSysIntegrity({ nonce }) 返回 JWS
//     ① header.x5c 三级证书链 → 华为 CBG 根证书 G2（roots/huawei-cbg-root-g2.pem）② 叶证书域名 sysintegrity.platform.hicloud.com
//     ③ 用叶证书验 JWS 签名 ④ payload.nonce = 本次挑战 ⑤ hapBundleName / hapCertificateSha256 与本应用一致 ⑥ basicIntegrity = true（否则 detail 列出原因）
//     依据：华为官方服务端示例 HarmonyOS_Samples/device-security-kit-samplecode-safetydetect-serverdemo-java
//
//   Apple App Attest：DCAppAttestService attestKey(keyId, clientDataHash = SHA256(挑战)) 返回 CBOR 证明对象
//     ① fmt = apple-appattest ② x5c 证书链 → Apple App Attestation Root CA（roots/apple-app-attestation-root-ca.pem）
//     ③ nonce = SHA256(authData ‖ clientDataHash) 等于凭证证书扩展 1.2.840.113635.100.8.2 里的值 ④ SHA256(凭证公钥未压缩点) = keyId
//     ⑤ authData.rpIdHash = SHA256(TeamID.BundleID) ⑥ 计数器 = 0 ⑦ aaguid = appattestdevelop（开发）/ appattest\0×7（生产）⑧ credentialId = keyId
//     依据：Apple「Validating apps that connect to your server」
//
//   Google Play Integrity（经典接口，本地解密校验）：requestIntegrityToken(nonce) 返回 JWE
//     ① JWE：alg A256KW + enc A256GCM，用 Play 管理中心下载的解密密钥解出 JWS ② JWS ES256，用验证密钥验签
//     ③ requestDetails.nonce = 本次挑战、requestPackageName = 本应用 ④ appIntegrity：PLAY_RECOGNIZED、包名与签名证书 SHA-256 一致
//     ⑤ deviceIntegrity.deviceRecognitionVerdict 含 MEETS_DEVICE_INTEGRITY（可配置为 MEETS_BASIC_INTEGRITY 即可）⑥ 时间戳新鲜
//     依据：Google「Integrity verdicts」「Decrypt and verify the integrity verdict」
//
// 挑战：无状态 HMAC（多进程下任一进程都能校验），5 分钟有效；一次性由调用方记录已用挑战保证。
import { createDecipheriv, createHash, createHmac, createPublicKey, randomBytes, timingSafeEqual, verify, X509Certificate } from 'crypto'
import { readFileSync } from 'fs'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const ROOTS = {
  huawei: () => readFileSync(join(HERE, 'roots', 'huawei-cbg-root-g2.pem'), 'utf8'),
  apple: () => readFileSync(join(HERE, 'roots', 'apple-app-attestation-root-ca.pem'), 'utf8')
}
const sha256 = (...b) => {
  const h = createHash('sha256')
  for (const x of b) h.update(x)
  return h.digest()
}
const b64u = (s) => Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64')
const eq = (a, b) => a.length === b.length && timingSafeEqual(a, b)

// ── 挑战 ──
export function makeChallenge(secret, device, now = Date.now()) {
  const body = Buffer.concat([Buffer.alloc(8), randomBytes(16)])
  body.writeBigUInt64BE(BigInt(now))
  const mac = createHmac('sha256', secret).update(body).update(String(device || '')).digest().subarray(0, 16)
  return Buffer.concat([body, mac]).toString('base64url') // 54 字符，满足鸿蒙 16～66 字节、Play 16～500 字符
}
export function checkChallenge(secret, challenge, device, maxAgeMs = 5 * 60_000, now = Date.now()) {
  const b = b64u(challenge)
  if (b.length !== 40) return 'challenge-format'
  const mac = createHmac('sha256', secret).update(b.subarray(0, 24)).update(String(device || '')).digest().subarray(0, 16)
  if (!eq(mac, b.subarray(24))) return 'challenge-forged'
  const t = Number(b.readBigUInt64BE(0))
  if (now - t > maxAgeMs || t - now > 60_000) return 'challenge-expired'
  return null
}

// ── 证书链 ──
function verifyChain(x5c, rootPem, now = new Date()) {
  let certs
  try {
    certs = x5c.map((c) => new X509Certificate(Buffer.isBuffer(c) ? c : Buffer.from(String(c), 'base64')))
  } catch {
    return { reason: 'cert-parse' }
  }
  const root = new X509Certificate(rootPem)
  for (const c of [...certs, root]) if (now < new Date(c.validFrom) || now > new Date(c.validTo)) return { reason: `cert-expired:${c.subject.split('\n').find((l) => l.startsWith('CN=')) || c.subject}` }
  for (let i = 0; i < certs.length; i++) {
    const issuer = certs[i + 1] || root
    if (!certs[i].checkIssued(issuer) || !certs[i].verify(issuer.publicKey)) return { reason: `chain-broken:${i}` }
    if (i > 0 && !certs[i].ca) return { reason: `chain-not-ca:${i}` }
  }
  // 最上一级必须由根签发（或就是根）
  const top = certs[certs.length - 1]
  if (top.fingerprint256 !== root.fingerprint256 && !top.checkIssued(root)) return { reason: 'chain-root' }
  return { leaf: certs[0], certs }
}

// ── JWS ──
function verifyJws(jws, publicKey) {
  const parts = String(jws).split('.')
  if (parts.length !== 3) return { reason: 'jws-format' }
  const header = JSON.parse(b64u(parts[0]).toString('utf8'))
  const data = Buffer.from(`${parts[0]}.${parts[1]}`)
  const sig = b64u(parts[2])
  const alg = header.alg
  let ok = false
  try {
    if (alg === 'ES256' || alg === 'ES384') ok = verify(alg === 'ES256' ? 'sha256' : 'sha384', data, { key: publicKey, dsaEncoding: 'ieee-p1363' }, sig)
    else if (alg === 'RS256') ok = verify('sha256', data, publicKey, sig)
    else if (alg === 'PS256') ok = verify('sha256', data, { key: publicKey, padding: 6 /* RSA_PKCS1_PSS_PADDING */, saltLength: 32 }, sig)
    else return { reason: `jws-alg:${alg}` }
  } catch (e) {
    return { reason: `jws-verify:${e.code || e.message}` }
  }
  if (!ok) return { reason: 'jws-signature' }
  return { header, payload: JSON.parse(b64u(parts[1]).toString('utf8')) }
}
export function jwsHeader(jws) {
  return JSON.parse(b64u(String(jws).split('.')[0]).toString('utf8'))
}

// ── 鸿蒙 ──
export function verifyHarmony(jws, { challenge, bundleName, certSha256, rootPem = ROOTS.huawei(), host = 'sysintegrity.platform.hicloud.com', now = new Date() } = {}) {
  let header
  try {
    header = jwsHeader(jws)
  } catch {
    return { ok: false, reason: 'jws-format' }
  }
  if (!Array.isArray(header.x5c) || header.x5c.length !== 3) return { ok: false, reason: 'x5c-length' }
  const ch = verifyChain(header.x5c, rootPem, now)
  if (ch.reason) return { ok: false, reason: ch.reason }
  if (!ch.leaf.checkHost(host)) return { ok: false, reason: 'leaf-host' }
  const v = verifyJws(jws, ch.leaf.publicKey)
  if (v.reason) return { ok: false, reason: v.reason }
  const p = v.payload
  if (challenge && p.nonce !== challenge && p.nonce !== Buffer.from(challenge).toString('base64')) return { ok: false, reason: 'nonce', payload: p }
  if (bundleName && p.hapBundleName !== bundleName) return { ok: false, reason: 'bundle', payload: p }
  if (certSha256 && String(p.hapCertificateSha256 || '').toLowerCase().replace(/:/g, '') !== String(certSha256).toLowerCase().replace(/:/g, '')) return { ok: false, reason: 'cert', payload: p }
  if (p.basicIntegrity !== true) return { ok: false, reason: `integrity:${(p.detail || []).join(',') || 'false'}`, payload: p, risky: true }
  return { ok: true, payload: p }
}

// ── 最小 CBOR 解码（App Attest 证明对象：map / 字节串 / 文本 / 数组 / 整数） ──
export function cborDecode(buf) {
  let o = 0
  const len = (ai) => {
    if (ai < 24) return ai
    if (ai === 24) return buf[o++]
    if (ai === 25) return (o += 2), buf.readUInt16BE(o - 2)
    if (ai === 26) return (o += 4), buf.readUInt32BE(o - 4)
    if (ai === 27) return (o += 8), Number(buf.readBigUInt64BE(o - 8))
    throw new Error('cbor-indefinite')
  }
  // 输入来自网络，按不可信数据处理：长度不能超过剩余字节、数组 / 字典元素不超过 64、嵌套不超过 16 层
  //（否则一个声称有 40 亿元素的数组就能让服务端内存耗尽崩溃——模糊测试发现）
  let depth = 0
  const item = () => {
    if (o >= buf.length) throw new Error('cbor-truncated')
    if (++depth > 16) throw new Error('cbor-depth')
    const b = buf[o++]
    const mt = b >> 5
    const n = len(b & 31)
    const left = buf.length - o
    let v
    if (mt === 0) v = n
    else if (mt === 1) v = -1 - n
    else if (mt === 2 || mt === 3) {
      if (n > left) throw new Error('cbor-length')
      o += n
      v = mt === 2 ? buf.subarray(o - n, o) : buf.toString('utf8', o - n, o)
    } else if (mt === 4) {
      if (n > 64 || n > left) throw new Error('cbor-array')
      v = []
      for (let i = 0; i < n; i++) v.push(item())
    } else if (mt === 5) {
      if (n > 64 || n * 2 > left) throw new Error('cbor-map')
      v = new Map()
      for (let i = 0; i < n; i++) v.set(item(), item())
    }
    if (v !== undefined) {
      depth--
      return v
    }
    depth--
    if (mt === 7) return n === 20 ? false : n === 21 ? true : null
    throw new Error(`cbor-type:${mt}`)
  }
  const v = item()
  return { value: v, end: o }
}

// ── 最小 DER：在证书里找某个扩展（OID）的 extnValue ──
function derRead(b, o) {
  const tag = b[o]
  let l = b[o + 1]
  let h = 2
  if (l & 0x80) {
    const n = l & 0x7f
    l = 0
    for (let i = 0; i < n; i++) l = l * 256 + b[o + 2 + i]
    h = 2 + n
  }
  return { tag, start: o + h, end: o + h + l, next: o + h + l }
}
const oidBytes = (oid) => {
  const p = oid.split('.').map(Number)
  const out = [p[0] * 40 + p[1]]
  for (const x of p.slice(2)) {
    const s = []
    let v = x
    do {
      s.unshift(v & 0x7f)
      v >>= 7
    } while (v)
    for (let i = 0; i < s.length - 1; i++) s[i] |= 0x80
    out.push(...s)
  }
  return Buffer.from(out)
}
export function certExtension(der, oid) {
  const want = Buffer.concat([Buffer.from([0x06, oidBytes(oid).length]), oidBytes(oid)])
  const i = der.indexOf(want)
  if (i < 0) return null
  // Extension ::= SEQUENCE { extnID OID, critical BOOLEAN OPTIONAL, extnValue OCTET STRING }
  let o = i + want.length
  if (der[o] === 0x01) o = derRead(der, o).next
  const ev = derRead(der, o)
  return ev.tag === 0x04 ? der.subarray(ev.start, ev.end) : null
}

// ── Apple App Attest ──
export function verifyAppAttest(attestation, keyId, { challenge, teamId, bundleId, allowDevelopment = false, rootPem = ROOTS.apple(), now = new Date() } = {}) {
  let att
  try {
    att = cborDecode(Buffer.isBuffer(attestation) ? attestation : b64u(attestation)).value
  } catch (e) {
    return { ok: false, reason: `cbor:${e.message}` }
  }
  if (!(att instanceof Map) || att.get('fmt') !== 'apple-appattest') return { ok: false, reason: 'fmt' }
  const stmt = att.get('attStmt')
  const authData = att.get('authData')
  const x5c = stmt instanceof Map ? stmt.get('x5c') : null
  if (!Array.isArray(x5c) || x5c.length < 2 || !Buffer.isBuffer(authData)) return { ok: false, reason: 'structure' }
  const ch = verifyChain(x5c, rootPem, now)
  if (ch.reason) return { ok: false, reason: ch.reason }
  const clientDataHash = sha256(Buffer.from(String(challenge)))
  const nonce = sha256(authData, clientDataHash)
  const ext = certExtension(Buffer.from(x5c[0]), '1.2.840.113635.100.8.2')
  if (!ext) return { ok: false, reason: 'nonce-ext' }
  // 扩展值：SEQUENCE { [1] EXPLICIT OCTET STRING nonce }
  const seq = derRead(ext, 0)
  const tagged = derRead(ext, seq.start)
  const oct = derRead(ext, tagged.start)
  if (!eq(ext.subarray(oct.start, oct.end), nonce)) return { ok: false, reason: 'nonce' }
  const jwk = ch.leaf.publicKey.export({ format: 'jwk' })
  const point = Buffer.concat([Buffer.from([4]), b64u(jwk.x), b64u(jwk.y)])
  const kid = Buffer.isBuffer(keyId) ? keyId : Buffer.from(String(keyId), 'base64')
  if (!eq(sha256(point), kid)) return { ok: false, reason: 'key-id' }
  if (!eq(authData.subarray(0, 32), sha256(Buffer.from(`${teamId}.${bundleId}`)))) return { ok: false, reason: 'app-id' }
  if (authData.readUInt32BE(33) !== 0) return { ok: false, reason: 'counter' }
  const aaguid = authData.subarray(37, 53)
  const dev = aaguid.equals(Buffer.from('appattestdevelop'))
  const prod = aaguid.equals(Buffer.concat([Buffer.from('appattest'), Buffer.alloc(7)]))
  if (!prod && !(dev && allowDevelopment)) return { ok: false, reason: dev ? 'development-environment' : 'aaguid' }
  const idLen = authData.readUInt16BE(53)
  if (!eq(authData.subarray(55, 55 + idLen), kid)) return { ok: false, reason: 'credential-id' }
  return { ok: true, environment: dev ? 'development' : 'production', publicKey: point.toString('base64') }
}

// ── Google Play Integrity（经典接口） ──
export function decryptPlayToken(token, decryptionKeyB64) {
  const p = String(token).split('.')
  if (p.length !== 5) throw new Error('jwe-format')
  const header = JSON.parse(b64u(p[0]).toString('utf8'))
  if (header.alg !== 'A256KW' || header.enc !== 'A256GCM') throw new Error(`jwe-alg:${header.alg}/${header.enc}`)
  const kek = Buffer.from(decryptionKeyB64, 'base64')
  const unwrap = createDecipheriv('id-aes256-wrap', kek, Buffer.from('A6A6A6A6A6A6A6A6', 'hex'))
  const cek = Buffer.concat([unwrap.update(b64u(p[1])), unwrap.final()])
  const d = createDecipheriv('aes-256-gcm', cek, b64u(p[2]))
  d.setAAD(Buffer.from(p[0]))
  d.setAuthTag(b64u(p[4]))
  return Buffer.concat([d.update(b64u(p[3])), d.final()]).toString('utf8')
}
export function verifyPlayIntegrity(token, { challenge, packageName, certSha256 = [], decryptionKey, verificationKey, requireStrong = false, requireDevice = true, maxAgeMs = 10 * 60_000, now = Date.now() } = {}) {
  if (!decryptionKey || !verificationKey) return { ok: false, reason: 'server-no-play-keys' }
  let jws
  try {
    jws = decryptPlayToken(token, decryptionKey)
  } catch (e) {
    return { ok: false, reason: `jwe:${e.message}` }
  }
  const v = verifyJws(jws, createPublicKey({ key: Buffer.from(verificationKey, 'base64'), format: 'der', type: 'spki' }))
  if (v.reason) return { ok: false, reason: v.reason }
  const p = v.payload
  const rd = p.requestDetails || {}
  if (rd.nonce !== challenge) return { ok: false, reason: 'nonce', payload: p }
  if (packageName && rd.requestPackageName !== packageName) return { ok: false, reason: 'package', payload: p }
  if (now - Number(rd.timestampMillis || 0) > maxAgeMs) return { ok: false, reason: 'stale', payload: p }
  const ai = p.appIntegrity || {}
  if (ai.appRecognitionVerdict !== 'PLAY_RECOGNIZED') return { ok: false, reason: `app:${ai.appRecognitionVerdict || 'none'}`, payload: p, risky: true }
  if (packageName && ai.packageName !== packageName) return { ok: false, reason: 'app-package', payload: p, risky: true }
  const certs = (ai.certificateSha256Digest || []).map((x) => b64u(x).toString('hex'))
  const want = [].concat(certSha256).map((x) => String(x).toLowerCase().replace(/:/g, '')).filter(Boolean)
  if (want.length && !certs.some((c) => want.includes(c))) return { ok: false, reason: 'app-cert', payload: p, risky: true }
  const dv = (p.deviceIntegrity || {}).deviceRecognitionVerdict || []
  const need = requireStrong ? 'MEETS_STRONG_INTEGRITY' : requireDevice ? 'MEETS_DEVICE_INTEGRITY' : 'MEETS_BASIC_INTEGRITY'
  if (!dv.includes(need)) return { ok: false, reason: `device:${dv.join(',') || 'none'}`, payload: p, risky: true }
  const risk = ((p.environmentDetails || {}).appAccessRiskVerdict || {}).appsDetected || []
  return { ok: true, payload: p, warnings: risk.filter((x) => /CAPTURING|CONTROLLING/.test(x)) }
}
