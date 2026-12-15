// SLB-Shield 通信加密组件（服务端，Node.js 18+，无第三方依赖）：解开客户端 SlbChannel 的加密请求、加密响应
//   协议 v1：客户端一次性 ECC P-256 公钥 + 服务端私钥 ECDH → HKDF-SHA256(盐 = 随机数) 派生请求 / 响应密钥 → AES-256-GCM
//   校验：时间窗（默认 ±5 分钟）、随机数防重放（窗口内记住已用过的）、AAD 绑定接口路径（报文不能挪到别的接口）
// 用法：
//   import { createChannel, generateChannelKeys } from './channel.mjs'
//   const { privateKeyPem, publicKeyBase64 } = generateChannelKeys()   // 公钥给客户端，私钥只放服务端
//   const ch = createChannel({ privateKeyPem })
//   const { plaintext, reply } = ch.open(req.url, requestBody)           // 失败抛出 ChannelError（status 400 / 401 / 409）
//   res.end(reply(JSON.stringify(result)))                              // 用本次响应密钥加密返回
import { createCipheriv, createDecipheriv, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, randomBytes } from 'crypto'

export class ChannelError extends Error {
  constructor(status, msg) {
    super(msg)
    this.status = status
  }
}

export function generateChannelKeys() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  return { privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(), publicKeyBase64: publicKey.export({ type: 'spki', format: 'der' }).toString('base64') }
}

const kdf = (shared, salt, info) => Buffer.from(hkdfSync('sha256', shared, salt, Buffer.from(info), 32))

export function createChannel({ privateKeyPem, windowMs = 5 * 60 * 1000, now = () => Date.now() }) {
  const priv = createPrivateKey(privateKeyPem)
  const seen = new Map() // 随机数 → 到期时间（防重放）
  const sweep = () => {
    const t = now()
    for (const [k, exp] of seen) if (exp < t) seen.delete(k)
  }
  return {
    /** 解开请求：path 为实际请求的接口路径；返回明文与「加密响应」函数 */
    open(path, body) {
      let env
      try {
        env = JSON.parse(typeof body === 'string' ? body : Buffer.from(body).toString('utf8'))
      } catch {
        throw new ChannelError(400, '报文不是加密信封')
      }
      if (env.v !== 1 || !env.k || !env.n || !env.i || !env.c || typeof env.t !== 'number') throw new ChannelError(400, '报文格式不对')
      if (env.p !== path) throw new ChannelError(400, '报文与接口路径不符')
      if (Math.abs(now() - env.t) > windowMs) throw new ChannelError(401, '报文已过期（时间戳超出窗口）')
      sweep()
      if (seen.has(env.n)) throw new ChannelError(409, '重放的报文')
      let shared
      try {
        const pub = createPublicKey({ key: Buffer.from(env.k, 'base64'), format: 'der', type: 'spki' })
        shared = diffieHellman({ privateKey: priv, publicKey: pub })
      } catch {
        throw new ChannelError(400, '客户端公钥无效')
      }
      const salt = Buffer.from(env.n, 'hex')
      const reqKey = kdf(shared, salt, 'slb-channel/v1 request')
      const respKey = kdf(shared, salt, 'slb-channel/v1 response')
      shared.fill(0)
      const ct = Buffer.from(env.c, 'base64')
      let plaintext
      try {
        const d = createDecipheriv('aes-256-gcm', reqKey, Buffer.from(env.i, 'base64'))
        d.setAAD(Buffer.from(`slb-channel/v1|${env.t}|${env.n}|${env.p}`))
        d.setAuthTag(ct.subarray(ct.length - 16))
        plaintext = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]).toString('utf8')
      } catch {
        throw new ChannelError(400, '报文被篡改或密钥不符（认证失败）')
      } finally {
        reqKey.fill(0)
      }
      seen.set(env.n, now() + windowMs) // 认证通过才记入，防止伪造报文占满缓存
      const reply = (text) => {
        const iv = randomBytes(12)
        const c = createCipheriv('aes-256-gcm', respKey, iv)
        c.setAAD(Buffer.from('slb-channel/v1|response'))
        const out = Buffer.concat([c.update(Buffer.from(text, 'utf8')), c.final(), c.getAuthTag()])
        return JSON.stringify({ i: iv.toString('base64'), c: out.toString('base64') })
      }
      return { plaintext, reply, sentAt: env.t }
    }
  }
}

/** 测试 / 对照用：Node 端按同一协议生成请求（与 SlbChannel.seal 等价） */
export function sealForTest(publicKeyBase64, path, plaintext, t = Date.now()) {
  const { privateKey: eph, publicKey: ephPub } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  const server = createPublicKey({ key: Buffer.from(publicKeyBase64, 'base64'), format: 'der', type: 'spki' })
  const shared = diffieHellman({ privateKey: eph, publicKey: server })
  const nonce = randomBytes(16)
  const iv = randomBytes(12)
  const c = createCipheriv('aes-256-gcm', kdf(shared, nonce, 'slb-channel/v1 request'), iv)
  c.setAAD(Buffer.from(`slb-channel/v1|${t}|${nonce.toString('hex')}|${path}`))
  const ct = Buffer.concat([c.update(Buffer.from(plaintext, 'utf8')), c.final(), c.getAuthTag()])
  const respKey = kdf(shared, nonce, 'slb-channel/v1 response')
  return { envelope: JSON.stringify({ v: 1, k: ephPub.export({ type: 'spki', format: 'der' }).toString('base64'), t, n: nonce.toString('hex'), p: path, i: iv.toString('base64'), c: ct.toString('base64') }), respKey }
}
