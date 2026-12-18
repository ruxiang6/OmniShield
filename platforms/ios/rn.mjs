// React Native 包加密（iOS 安装包模式）：.app 里的 main.jsbundle 等（Hermes 字节码或 JS）压缩 + AES-256-CTR + HMAC-SHA256 加密成随机名的资源，
// 原位置留一个随机内容的占位文件（应用自己 URLForResource:@"main" withExtension:@"jsbundle" 照样拿得到地址）；
// 防护动态库替换 RCTJavaScriptLoader 的读包方法（attemptSynchronousLoadOfBundleAtURL:sourceLength:error:，新旧架构都经它读本地包），
// 读的是占位文件时在内存里校验、解密、解压后交给 RN，明文不落盘；密文被改则不交出明文并按 integrity 处置。
// 密钥随机生成，掩码后写进防护动态库（库本身做字符串加密 + 平坦化）。策略：ios.rn.encrypt（默认开）
import { createCipheriv, createHmac, randomBytes } from 'crypto'
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from 'fs'
import { deflateRawSync } from 'zlib'
import { join } from 'path'
import { HERMES_MAGIC } from '../android/rn.mjs'

/** .app 根目录下的 RN 包：Hermes 魔数或 Metro 包特征 */
export function findIosRnBundles(app) {
  if (!existsSync(app)) return []
  const out = []
  for (const f of readdirSync(app)) {
    const p = join(app, f)
    if (!/\.(jsbundle|bundle\.js|hbc)$/i.test(f) || !statSync(p).isFile()) continue
    const b = readFileSync(p)
    if (b.subarray(0, 8).equals(HERMES_MAGIC)) out.push({ name: f, kind: 'hermes', size: b.length })
    else if (/__BUNDLE_START_TIME__|__d\(function|__r\(\d|__fbBatchedBridge/.test(b.subarray(0, Math.min(b.length, 1 << 20)).toString('latin1'))) out.push({ name: f, kind: 'js', size: b.length })
  }
  return out
}

/** 格式：'SLBR1' | iv(16) | 原长 u64 LE | HMAC-SHA256(iv ‖ 原长 ‖ 密文)(32) | 密文 */
export function sealRnBundle(plain, ek, mk) {
  const iv = randomBytes(16)
  const z = deflateRawSync(plain, { level: 9 })
  const c = createCipheriv('aes-256-ctr', ek, iv)
  const ct = Buffer.concat([c.update(z), c.final()])
  const len = Buffer.alloc(8)
  len.writeBigUInt64LE(BigInt(plain.length))
  const tag = createHmac('sha256', mk).update(iv).update(len).update(ct).digest()
  return Buffer.concat([Buffer.from('SLBR1'), iv, len, tag, ct])
}

/** 加密 .app 里的 RN 包：返回 { bundles, map: {包名: 密文资源名}, ek, mk }；没有 RN 包返回 null */
export function encryptIosRnBundles(app) {
  const bundles = findIosRnBundles(app)
  if (!bundles.length) return null
  const ek = randomBytes(32)
  const mk = randomBytes(32)
  const map = {}
  for (const b of bundles) {
    const blob = `${randomBytes(6).toString('hex')}.dat`
    writeFileSync(join(app, blob), sealRnBundle(readFileSync(join(app, b.name)), ek, mk))
    writeFileSync(join(app, b.name), randomBytes(48))
    map[b.name] = blob
  }
  return { bundles, map, ek, mk }
}
