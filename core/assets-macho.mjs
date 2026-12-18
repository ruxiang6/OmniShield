// 资产识别（iOS / macOS 安装包，按代码行为分级，不靠名字猜）：
//   每个函数扫直接调用（arm64 BL、x86_64 call rel32），落在 __stubs / __auth_stubs 上的按间接符号表还原成导入函数名：
//   · 核心：调用 CommonCrypto（CCCrypt / CCHmac / CC_SHA* / 密钥派生）、Security 的密钥与签名接口（SecKeyCreateSignature / 加解密 / 验签）、
//          CryptoKit（Swift 符号里的 9CryptoKit）
//   · 重要：钥匙串读写（SecItem*）、生物识别 / 设备认证（LocalAuthentication）、App Attest；以及与核心函数同类的方法（ObjC 类 / Swift 类型）
//   · 基础：其余
// 去掉全部符号的发布包也能分析（函数起点来自 LC_FUNCTION_STARTS，名字来自 ObjC 元数据；导入函数名在间接符号表里，发布包同样保留）
import { machoFunctions, segments } from './macho.mjs'

const CORE_IMPORTS = [
  [/^_?CCCrypt|^_?CCCryptor/, 'CommonCrypto 加解密'],
  [/^_?CCHmac/, 'CommonCrypto HMAC'],
  [/^_?CC_(SHA|MD5)/, 'CommonCrypto 摘要'],
  [/^_?CCKeyDerivation|^_?CCCalibratePBKDF/, '口令派生（PBKDF2）'],
  [/^_?SecKeyCreate(Signature|EncryptedData|DecryptedData|RandomKey|WithData)|^_?SecKeyVerifySignature|^_?SecKeyCopyKeyExchangeResult/, 'Security 密钥 / 签名'],
  [/9CryptoKit/, 'CryptoKit'],
  [/^_?(EVP_|HMAC_|AES_|RSA_|SM2|SM3|SM4|mbedtls_)/, '内置密码库调用']
]
const IMPORTANT_IMPORTS = [
  [/^_?SecItem(CopyMatching|Add|Update|Delete)/, '钥匙串读写'],
  [/^_?SecTrust|^_?SecCertificate/, '证书 / 信任校验'],
  [/LocalAuthentication|LAContext/, '生物识别 / 设备认证'],
  [/DeviceCheck|DCAppAttest/, '设备证明（App Attest）']
]

/** 桩地址 → 导入符号名（__stubs / __auth_stubs，按间接符号表） */
export function stubTargets(buf, sl) {
  let c = sl.off + 32
  let st = null
  let dy = null
  const stubSects = []
  for (let i = 0; i < sl.ncmds; i++) {
    const cmd = buf.readUInt32LE(c)
    if (cmd === 0x2) st = { symoff: buf.readUInt32LE(c + 8), nsyms: buf.readUInt32LE(c + 12), stroff: buf.readUInt32LE(c + 16) }
    if (cmd === 0xb) dy = { indirectoff: buf.readUInt32LE(c + 56), nindirect: buf.readUInt32LE(c + 60) }
    if (cmd === 0x19) {
      const ns = buf.readUInt32LE(c + 64)
      for (let j = 0; j < ns; j++) {
        const s = c + 72 + j * 80
        const name = buf.toString('latin1', s, s + 16).replace(/\0+$/, '')
        if (name === '__stubs' || name === '__auth_stubs') stubSects.push({ addr: Number(buf.readBigUInt64LE(s + 32)), size: Number(buf.readBigUInt64LE(s + 40)), r1: buf.readUInt32LE(s + 68), r2: buf.readUInt32LE(s + 72) })
      }
    }
    c += buf.readUInt32LE(c + 4)
  }
  const out = new Map()
  if (!st || !dy) return out
  for (const s of stubSects) {
    if (!s.r2) continue
    for (let k = 0; k * s.r2 < s.size; k++) {
      const ii = s.r1 + k
      if (ii >= dy.nindirect) break
      const si = buf.readUInt32LE(sl.off + dy.indirectoff + ii * 4)
      if (si & 0xc0000000 || si >= st.nsyms) continue // INDIRECT_SYMBOL_LOCAL / ABS
      const so = sl.off + st.stroff + buf.readUInt32LE(sl.off + st.symoff + si * 16)
      out.set(s.addr + k * s.r2, buf.toString('latin1', so, buf.indexOf(0, so)))
    }
  }
  return out
}

/** 一个函数直接调用到的导入函数名 */
function importsOf(buf, sl, f, stubs, arm) {
  const out = new Set()
  const end = Math.min(f.off + f.size, buf.length)
  if (arm) {
    for (let o = f.off; o + 4 <= end; o += 4) {
      const w = buf.readUInt32LE(o)
      if ((w & 0xfc000000) >>> 0 !== 0x94000000 && (w & 0xfc000000) >>> 0 !== 0x14000000) continue // BL / B（尾调用）
      let imm = w & 0x03ffffff
      if (imm & 0x02000000) imm -= 0x04000000
      const t = f.vaddr + (o - f.off) + imm * 4
      const n = stubs.get(t)
      if (n) out.add(n)
    }
  } else {
    for (let o = f.off; o + 5 <= end; o++) {
      if (buf[o] !== 0xe8 && buf[o] !== 0xe9) continue
      const t = f.vaddr + (o - f.off) + 5 + buf.readInt32LE(o + 1)
      const n = stubs.get(t)
      if (n) out.add(n)
    }
  }
  return out
}

/** 函数所属的「类」：ObjC -[类 方法] / +[类 方法]；Swift 可读名 模块.类型.方法；C 函数没有 */
const classOf = (label) => {
  const m = /^[-+]\[([^\s(]+)/.exec(label)
  if (m) return m[1]
  const parts = label.replace(/\(.*$/, '').split('.')
  return parts.length >= 3 ? parts.slice(0, -1).join('.') : ''
}

/** 一个切片的资产分级：[{ name, label, cls, size, imports, signals, grade }] */
export function gradeMacho(buf, sl) {
  const funcs = machoFunctions(buf, sl)
  const stubs = stubTargets(buf, sl)
  const arm = sl.arch === 'arm64' || sl.arch === 'arm64e'
  const all = []
  for (const [name, f] of funcs) {
    if (f.size < 8) continue
    const label = f.alias || name
    // 编译器生成的辅助函数（Swift 元数据访问器、协议见证、闭包转接、block 调用）不是业务资产
    if (/(metadata accessor|value witness|protocol witness|reabstraction|partial apply|outlined|block_invoke|\.cxx_destruct|__swift|objc_msgSend\$)/i.test(label)) continue
    const imp = importsOf(buf, sl, f, stubs, arm)
    const core = new Set()
    const important = new Set()
    for (const n of imp) {
      for (const [r, s] of CORE_IMPORTS) if (r.test(n)) core.add(s)
      for (const [r, s] of IMPORTANT_IMPORTS) if (r.test(n)) important.add(s)
    }
    all.push({ name, label, cls: classOf(label), size: f.size, imports: [...imp], core: [...core], imp: [...important] })
  }
  const coreCls = new Set(all.filter((x) => x.core.length && x.cls).map((x) => x.cls))
  for (const x of all) {
    x.grade = x.core.length ? 'core' : x.imp.length ? 'important' : x.cls && coreCls.has(x.cls) ? 'important' : 'basic'
    if (x.grade === 'important' && !x.imp.length) x.imp.push('与核心函数同类')
    x.signals = [...new Set([...x.core, ...x.imp])]
  }
  return { methods: all, byGrade: { core: all.filter((x) => x.grade === 'core'), important: all.filter((x) => x.grade === 'important'), basic: all.filter((x) => x.grade === 'basic') } }
}
