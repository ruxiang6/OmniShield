// 客户现场的数据加密（服务器部署）：服务端私钥、证明密钥、配置（含风险情报密钥、CI 令牌摘要、SaaS 账号）、构建记录（含在线托管密钥、
// 混淆种子）在磁盘上用主密钥加密（AES-256-GCM，附加数据 = 文件名，防止互换）。
// 主密钥来源（按顺序）：环境变量 SHIELD_MASTER_KEY（32 字节，base64 / base64url / 十六进制）→ SHIELD_MASTER_KEY_FILE（文件路径，
//   如 Docker secret /run/secrets/omnishield_master_key、KMS 挂载的文件）→ 服务器首次启动在数据目录生成 master.key（权限 600）。
//   建议用前两种，把主密钥和数据目录分开存放：只有数据目录（或它的备份）泄露时，里面的密钥与记录仍是密文。
// 格式：'SLBE1' | iv(12) | tag(16) | 密文；不带这个前缀的按明文读（老数据，服务器启动时迁移成密文）。
import { createCipheriv, createDecipheriv, randomBytes } from 'crypto'
import { existsSync, readFileSync, renameSync, writeFileSync } from 'fs'
import { basename } from 'path'

const MAGIC = Buffer.from('SLBE1')
let KEY = null

function parseKey(s) {
  const t = String(s || '').trim()
  for (const enc of ['hex', 'base64url', 'base64']) {
    try {
      const b = Buffer.from(t, enc)
      if (b.length === 32 && (enc !== 'hex' || /^[0-9a-f]{64}$/i.test(t))) return b
    } catch {}
  }
  return null
}

/** 当前进程的主密钥（没有返回 null）：环境变量 → 密钥文件 */
export function masterKey() {
  if (KEY) return KEY
  if (process.env.SHIELD_MASTER_KEY) {
    KEY = parseKey(process.env.SHIELD_MASTER_KEY)
    if (!KEY) throw new Error('SHIELD_MASTER_KEY 格式不对：要 32 字节（base64 或 64 位十六进制），例如 openssl rand -base64 32 生成')
  } else if (process.env.SHIELD_MASTER_KEY_FILE) {
    const f = process.env.SHIELD_MASTER_KEY_FILE
    if (!existsSync(f)) throw new Error(`主密钥文件不存在：${f}`)
    KEY = parseKey(readFileSync(f, 'utf8'))
    if (!KEY) throw new Error(`主密钥文件 ${f} 格式不对：要 32 字节（base64 或 64 位十六进制）`)
  }
  return KEY
}

/**
 * 服务器启动：确定主密钥（没有配置就在数据目录生成 master.key），并让子进程（加固任务）继承；返回 { source }
 */
export function initMasterKey(dataDir, F) {
  let source = process.env.SHIELD_MASTER_KEY ? 'env' : process.env.SHIELD_MASTER_KEY_FILE ? 'file' : ''
  if (!source) {
    const f = F('master.key')
    if (!existsSync(f)) writeFileSync(f, randomBytes(32).toString('base64') + '\n', { mode: 0o600 })
    process.env.SHIELD_MASTER_KEY_FILE = f
    source = 'data'
  }
  KEY = null
  masterKey()
  // 主密钥对不对：用校验块判断（换了主密钥、数据又是老密钥加密的 → 拒绝启动，而不是把数据当坏的覆盖掉）
  const chk = F('master.check')
  if (existsSync(chk)) {
    if (!openSealed(readFileSync(chk), 'master.check')) throw new Error('主密钥不对：数据目录里的加密数据解不开（SHIELD_MASTER_KEY / SHIELD_MASTER_KEY_FILE 是否换了？换主密钥要先用原密钥运行 node shield.mjs rekey）')
  } else writeFileSync(chk, seal(Buffer.from('ok'), 'master.check'), { mode: 0o600 })
  return { source }
}

export const isSealed = (buf) => Buffer.isBuffer(buf) && buf.length > 33 && buf.subarray(0, 5).equals(MAGIC)

export function seal(buf, aad, key = masterKey()) {
  const iv = randomBytes(12)
  const c = createCipheriv('aes-256-gcm', key, iv)
  c.setAAD(Buffer.from(aad))
  const ct = Buffer.concat([c.update(buf), c.final()])
  return Buffer.concat([MAGIC, iv, c.getAuthTag(), ct])
}
/** 解密；失败返回 null */
export function openSealed(buf, aad, key = masterKey()) {
  if (!key || !isSealed(buf)) return null
  try {
    const d = createDecipheriv('aes-256-gcm', key, buf.subarray(5, 17))
    d.setAAD(Buffer.from(aad))
    d.setAuthTag(buf.subarray(17, 33))
    return Buffer.concat([d.update(buf.subarray(33)), d.final()])
  } catch {
    return null
  }
}

/** 读文件：密文就解密（附加数据 = 文件名），明文原样返回；密文解不开抛错 */
export function readMaybeSealed(file) {
  const b = readFileSync(file)
  if (!isSealed(b)) return b
  const p = openSealed(b, basename(file))
  if (!p) throw new Error(`${basename(file)} 解不开：主密钥不对或文件被改动`)
  return p
}
/** 写文件：有主密钥就加密，否则明文；先写临时文件再改名（不会写一半），权限 600 */
export function writeMaybeSealed(file, data) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data)
  const out = masterKey() ? seal(buf, basename(file)) : buf
  const tmp = `${file}.tmp-${process.pid}`
  writeFileSync(tmp, out, { mode: 0o600 })
  renameSync(tmp, file)
}
/** 明文文件就地转成密文（迁移）；返回是否转换了 */
export function sealInPlace(file) {
  if (!masterKey() || !existsSync(file)) return false
  const b = readFileSync(file)
  if (isSealed(b)) return false
  writeMaybeSealed(file, b)
  return true
}
