// 公共工具：哈希、遍历、密钥、日志。所有模块共用，不依赖第三方库。
import { createHash, createPrivateKey, createPublicKey, randomBytes, hkdfSync, createCipheriv, sign, verify } from 'crypto'
import { existsSync, readdirSync, readFileSync, statSync, mkdirSync } from 'fs'
import { dirname, join, relative, sep } from 'path'
import { fileURLToPath } from 'url'

export const SHIELD_DIR = join(dirname(fileURLToPath(import.meta.url)), '..')
/** DemoApp 项目根目录（本插件放在 OmniShield 下）；独立部署时可用环境变量 SHIELD_PROJECT_ROOT 指定 */
export const PROJECT_ROOT = process.env.SHIELD_PROJECT_ROOT || (existsSync(join(SHIELD_DIR, 'node_modules')) ? SHIELD_DIR : join(SHIELD_DIR, '..', '..'))
/** 缓存目录（编译好的加载桩、字节码工具等）：客户端安装目录只读时由 SHIELD_CACHE_DIR 指到用户数据目录 */
export const CACHE_DIR = process.env.SHIELD_CACHE_DIR || join(SHIELD_DIR, '.cache')
export const SHIELD_VERSION = '1.3.0'

export const sha256 = (buf) => createHash('sha256').update(buf).digest('hex')
export const sha256Buf = (buf) => createHash('sha256').update(buf).digest()
export const rand = (n) => randomBytes(n)
export const posix = (p) => p.split(sep).join('/')

export function walk(dir, out = []) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name)
    if (e.isSymbolicLink()) continue
    if (e.isDirectory()) walk(p, out)
    else if (e.isFile()) out.push(p)
  }
  return out
}

export const rel = (base, p) => posix(relative(base, p))
export const ensureDir = (d) => (mkdirSync(d, { recursive: true }), d)
export const sizeOf = (p) => (existsSync(p) ? statSync(p).size : 0)

/** glob 简化版：支持 * 与 **，用于策略里的文件匹配 */
export function globToRe(g) {
  const s = g
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*\//g, '\u0000')
    .replace(/\*\*/g, '\u0001')
    .replace(/\*/g, '[^/]*')
    .replace(/\?/g, '[^/]')
    .replace(/\u0000/g, '(?:.*/)?')
    .replace(/\u0001/g, '.*')
  return new RegExp(`^${s}$`)
}
export const matchAny = (p, globs = []) => globs.some((g) => globToRe(g).test(p))

/** 读取策略：默认策略 + 用户策略（深合并） */
export function deepMerge(a, b) {
  if (Array.isArray(b) || typeof b !== 'object' || b === null) return b === undefined ? a : b
  const o = { ...(a || {}) }
  for (const k of Object.keys(b)) o[k] = deepMerge(o[k], b[k])
  return o
}
export function loadPolicy(file) {
  const base = JSON.parse(readFileSync(join(SHIELD_DIR, 'policy.json'), 'utf8'))
  if (!file) return base
  return deepMerge(base, JSON.parse(readFileSync(file, 'utf8')))
}

/**
 * 签名私钥：与授权签发用同一把 Ed25519 私钥（应用内已内置对应公钥）。
 * 来源顺序：环境变量 SLBAGENT_SIGN_KEY（PEM）→ 策略里的 signing.privateKeyFile → 项目默认位置。
 */
export function signingKey(policy) {
  if (process.env.SLBAGENT_SIGN_KEY) return createPrivateKey(process.env.SLBAGENT_SIGN_KEY)
  const cands = [policy?.signing?.privateKeyFile && join(PROJECT_ROOT, policy.signing.privateKeyFile), join(PROJECT_ROOT, 'keys', 'sign-private.pem')].filter(Boolean)
  for (const f of cands) if (existsSync(f)) return createPrivateKey(readFileSync(f))
  throw new Error('找不到签名私钥（SLBAGENT_SIGN_KEY 或 keys/sign-private.pem）')
}
export const publicPem = (priv) => createPublicKey(priv).export({ type: 'spki', format: 'pem' }).toString()
export const edSign = (priv, msg) => sign(null, Buffer.from(msg), priv).toString('base64url')
export const edVerify = (pubPem, msg, sigB64) => {
  try {
    return verify(null, Buffer.from(msg), createPublicKey(pubPem), Buffer.from(sigB64, 'base64url'))
  } catch {
    return false
  }
}

export const hkdf = (ikm, salt, info, len = 32) => Buffer.from(hkdfSync('sha256', ikm, salt, Buffer.from(info), len))
export function aesGcmEncrypt(key, plain, aad = '') {
  const iv = rand(12)
  const c = createCipheriv('aes-256-gcm', key, iv)
  if (aad) c.setAAD(Buffer.from(aad))
  const ct = Buffer.concat([c.update(plain), c.final()])
  return Buffer.concat([iv, c.getAuthTag(), ct]) // iv(12) | tag(16) | ct
}

/** 稳定序列化（键排序），用于签名 */
export function canonical(v) {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`
  if (v && typeof v === 'object') return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`
  return JSON.stringify(v)
}

const C = { cyan: 36, green: 32, red: 31, yellow: 33, gray: 90 }
const paint = (c, s) => (process.stdout.isTTY ? `\x1b[${C[c]}m${s}\x1b[0m` : s)
export const log = {
  step: (s) => console.log(paint('cyan', `\n▶ ${s}`)),
  ok: (s) => console.log(`  ${paint('green', '✔')} ${s}`),
  warn: (s) => console.log(`  ${paint('yellow', '!')} ${s}`),
  bad: (s) => console.log(`  ${paint('red', '✖')} ${s}`),
  info: (s) => console.log(`  ${paint('gray', '·')} ${s}`)
}

/** 随机但合法的 JS 标识符（每次加固都不同，配合多样性混淆） */
export const randIdent = (n = 8) => '_0x' + rand(n).toString('hex').slice(0, n)
