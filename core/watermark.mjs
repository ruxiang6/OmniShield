// 美术资源不可见水印（游戏招标 GM-064「美术资源水印隐写，侵权取证」）：
//   嵌入：PNG 图片里按密钥派生的伪随机位置，改不透明像素（alpha ≥ 128）蓝色通道的最低位，写入载荷
//         'SW' | 标识 8 字节（构建号等） | CRC16，共 96 位，每位重复多次（按像素数自动定，至少 5 次）；改动只在最低位，肉眼不可见（PSNR > 50 dB）
//   提取：同一密钥找回同样的位置，按多数表决还原载荷，CRC 校验通过才算命中；密钥不对 / 没有水印 → null
//   用途：资源被扒走用在别的游戏 / 页面时，从对方的图片里提取出是哪个构建（哪个客户 / 哪次发版）流出的
//   限制：对无损拷贝（原样复制、PNG 重新保存）有效；转成 JPEG、缩放、裁剪会破坏水印
import { createHash, createHmac } from 'crypto'
import { deflateSync } from 'zlib'
import { decodePng } from './appinfo.mjs'

const MAGIC = Buffer.from('SW')
const crc16 = (b) => {
  let c = 0xffff
  for (const x of b) {
    c ^= x << 8
    for (let k = 0; k < 8; k++) c = c & 0x8000 ? ((c << 1) ^ 0x1021) & 0xffff : (c << 1) & 0xffff
  }
  return c
}
/** 标识（任意字符串）→ 8 字节 */
export const wmId = (s) => createHash('sha256').update(String(s)).digest().subarray(0, 8)

/** RGBA → PNG（无损，8 位 RGBA） */
export function encodeRgbaPng(w, h, rgba) {
  const raw = Buffer.alloc(h * (w * 4 + 1))
  for (let y = 0; y < h; y++) rgba.copy(raw, y * (w * 4 + 1) + 1, y * w * 4, (y + 1) * w * 4)
  const T = []
  for (let n = 0; n < 256; n++) {
    let c = n
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
    T[n] = c >>> 0
  }
  const crc = (b) => {
    let c = 0xffffffff
    for (const x of b) c = T[(c ^ x) & 255] ^ (c >>> 8)
    return (c ^ 0xffffffff) >>> 0
  }
  const chunk = (t, d) => {
    const l = Buffer.alloc(4)
    l.writeUInt32BE(d.length)
    const td = Buffer.concat([Buffer.from(t, 'latin1'), d])
    const c = Buffer.alloc(4)
    c.writeUInt32BE(crc(td))
    return Buffer.concat([l, td, c])
  }
  const ih = Buffer.alloc(13)
  ih.writeUInt32BE(w, 0)
  ih.writeUInt32BE(h, 4)
  ih[8] = 8
  ih[9] = 6
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ih), chunk('IDAT', deflateSync(raw, { level: 9 })), chunk('IEND', Buffer.alloc(0))])
}

/** 按密钥对不透明像素做伪随机排列（同一密钥 + 同一张图的不透明像素集合 → 同样的顺序） */
function positions(img, key) {
  const idx = []
  for (let i = 0; i < img.w * img.h; i++) if (img.rgba[i * 4 + 3] >= 128) idx.push(i)
  // 以密钥为种子的 Fisher-Yates（HMAC 计数器做随机源）
  let ctr = 0
  let pool = Buffer.alloc(0)
  let pp = 0
  const rnd = () => {
    if (pp + 4 > pool.length) {
      pool = createHmac('sha256', key).update(String(ctr++)).digest()
      pp = 0
    }
    const v = pool.readUInt32LE(pp)
    pp += 4
    return v
  }
  for (let i = idx.length - 1; i > 0; i--) {
    const j = rnd() % (i + 1)
    ;[idx[i], idx[j]] = [idx[j], idx[i]]
  }
  return idx
}
const BITS = 96
/** 嵌入：返回新 PNG（Buffer），像素不够返回 null */
export function embedWatermark(png, id8, key) {
  const img = decodePng(png)
  if (!img) return null
  const pos = positions(img, key)
  const rep = Math.min(31, Math.floor(pos.length / BITS))
  if (rep < 5) return null
  const body = Buffer.concat([MAGIC, id8])
  const pl = Buffer.alloc(12)
  body.copy(pl)
  pl.writeUInt16BE(crc16(body), 10)
  const rgba = Buffer.from(img.rgba)
  for (let b = 0; b < BITS; b++) {
    const bit = (pl[b >> 3] >> (7 - (b & 7))) & 1
    for (let r = 0; r < rep; r++) {
      const p = pos[r * BITS + b] * 4 + 2
      rgba[p] = (rgba[p] & 0xfe) | bit
    }
  }
  return encodeRgbaPng(img.w, img.h, rgba)
}
/** 提取：命中返回 { id: 8 字节十六进制, votes: 最弱一位的多数比例 }，否则 null */
export function extractWatermark(png, key) {
  const img = decodePng(png)
  if (!img) return null
  const pos = positions(img, key)
  const rep = Math.min(31, Math.floor(pos.length / BITS))
  if (rep < 5) return null
  const pl = Buffer.alloc(12)
  let weakest = 1
  for (let b = 0; b < BITS; b++) {
    let ones = 0
    for (let r = 0; r < rep; r++) ones += img.rgba[pos[r * BITS + b] * 4 + 2] & 1
    const bit = ones * 2 > rep ? 1 : 0
    weakest = Math.min(weakest, Math.max(ones, rep - ones) / rep)
    pl[b >> 3] |= bit << (7 - (b & 7))
  }
  if (!pl.subarray(0, 2).equals(MAGIC) || crc16(pl.subarray(0, 10)) !== pl.readUInt16BE(10)) return null
  return { id: pl.subarray(2, 10).toString('hex'), votes: +weakest.toFixed(2) }
}
/** 峰值信噪比（dB）：衡量嵌入前后的差异 */
export function psnr(a, b) {
  const x = decodePng(a)
  const y = decodePng(b)
  if (!x || !y || x.w !== y.w || x.h !== y.h) return 0
  let se = 0
  for (let i = 0; i < x.rgba.length; i++) se += (x.rgba[i] - y.rgba[i]) ** 2
  if (!se) return Infinity
  return 10 * Math.log10((255 * 255) / (se / x.rgba.length))
}

/** 水印密钥（每个应用一把，提取时要用）：策略 watermark.key（64 位十六进制）优先，否则 ~/.slb-shield/watermark-keys/<应用>.key（首次生成，权限 600） */
export async function wmKeyFor(app, policyKey = '') {
  if (policyKey) {
    const b = Buffer.from(String(policyKey).trim(), 'hex')
    if (b.length !== 32) throw new Error('watermark.key 要 64 位十六进制')
    return { key: b, file: null }
  }
  const { existsSync, mkdirSync, readFileSync, writeFileSync } = await import('fs')
  const { join } = await import('path')
  const { homedir } = await import('os')
  const { randomBytes } = await import('crypto')
  const dir = join(process.env.SHIELD_HOME || join(homedir(), '.slb-shield'), 'watermark-keys')
  const file = join(dir, `${String(app).replace(/[^\w.-]/g, '_')}.key`)
  if (!existsSync(file)) {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    writeFileSync(file, randomBytes(32).toString('hex') + '\n', { mode: 0o600 })
  }
  return { key: Buffer.from(readFileSync(file, 'utf8').trim(), 'hex'), file }
}
/** 目录里的 PNG 全部嵌入水印（filter(rel) 决定处理哪些）；返回 { files, skipped, bytes } */
export async function watermarkDir(dir, id8, key, filter = () => true) {
  const { readdirSync, readFileSync, writeFileSync } = await import('fs')
  const { join, relative, sep } = await import('path')
  const st = { files: 0, skipped: 0 }
  const walk = (d) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name)
      if (e.isDirectory()) walk(p)
      else if (/\.png$/i.test(e.name) && filter(relative(dir, p).split(sep).join('/'))) {
        const out = embedWatermark(readFileSync(p), id8, key)
        if (out) {
          writeFileSync(p, out)
          st.files++
        } else st.skipped++
      }
    }
  }
  walk(dir)
  return st
}
