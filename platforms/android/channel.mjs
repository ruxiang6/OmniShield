// 安卓多渠道打包（BK-033）：把渠道号写进 APK 签名块（APK Signing Block）里的自定义 ID-值对。
//   不改动任何 ZIP 条目 → v2 / v3 签名、加固的全文件完整性校验都不受影响；出几百个渠道包只需几秒。
//   同时写两种业界通用格式，应用里已有的读取库直接可用：
//     Walle（美团）：ID 0x71777777，值为 JSON {"channel": "...", ...附加信息}
//     VasDolly（腾讯）：ID 0x881155ff，值为渠道字符串
//   壳本身也会读取渠道号，随风险上报一起发到服务端。
import { readFileSync, writeFileSync } from 'fs'

export const WALLE_ID = 0x71777777
export const VASDOLLY_ID = 0x881155ff
const PADDING_ID = 0x42726577
const MAGIC = Buffer.from('APK Sig Block 42')

function locate(buf) {
  let e = buf.length - 22
  while (e >= Math.max(0, buf.length - 22 - 65535) && buf.readUInt32LE(e) !== 0x06054b50) e--
  if (e < 0 || buf.readUInt32LE(e) !== 0x06054b50) throw new Error('不是 ZIP / APK 文件')
  const cd = buf.readUInt32LE(e + 16)
  if (!buf.subarray(cd - 16, cd).equals(MAGIC)) throw new Error('APK 没有 v2 / v3 签名块（只用 v1 签名的包无法写渠道，请用 apksigner 默认参数重签）')
  const sizeTail = Number(buf.readBigUInt64LE(cd - 24))
  const start = cd - sizeTail - 8
  if (start < 0 || Number(buf.readBigUInt64LE(start)) !== sizeTail) throw new Error('APK 签名块损坏')
  // 签名块：size(8) | 若干 [len(8) id(4) value] | size(8) | magic(16)
  const pairs = []
  let p = start + 8
  const end = cd - 24
  while (p < end) {
    const len = Number(buf.readBigUInt64LE(p))
    const id = buf.readUInt32LE(p + 8)
    pairs.push({ id, value: buf.subarray(p + 12, p + 8 + len) })
    p += 8 + len
  }
  return { eocd: e, cd, start, pairs }
}

function buildBlock(pairs, alignTo) {
  const body = (ps) => Buffer.concat(ps.map(({ id, value }) => {
    const h = Buffer.alloc(12)
    h.writeBigUInt64LE(BigInt(4 + value.length))
    h.writeUInt32LE(id, 8)
    return Buffer.concat([h, value])
  }))
  let ps = pairs.filter((x) => x.id !== PADDING_ID)
  let size = body(ps).length + 8 + 16 + 8 // 后部 size + magic，加前部 size
  if (alignTo) {
    // 与 apksigner 一致：整个签名块对齐到 4096（v4 / 增量安装的 verity 依赖它），不足用 padding 对补齐
    const rem = size % alignTo
    if (rem) {
      let pad = alignTo - rem
      if (pad < 12) pad += alignTo
      ps = [...ps, { id: PADDING_ID, value: Buffer.alloc(pad - 12) }]
    }
  }
  const b = body(ps)
  const sz = BigInt(b.length + 8 + 16)
  const head = Buffer.alloc(8)
  head.writeBigUInt64LE(sz)
  const tail = Buffer.alloc(8)
  tail.writeBigUInt64LE(sz)
  return Buffer.concat([head, b, tail, MAGIC])
}

/** 读渠道：返回 { channel, extra } 或 null */
export function readChannel(buf) {
  const { pairs } = locate(buf)
  const w = pairs.find((x) => x.id === WALLE_ID)
  if (w) {
    try {
      const j = JSON.parse(w.value.toString('utf8'))
      const { channel, ...extra } = j
      return { channel, extra }
    } catch {}
  }
  const v = pairs.find((x) => x.id === VASDOLLY_ID)
  return v ? { channel: v.value.toString('utf8'), extra: {} } : null
}

/** 写渠道：返回新的 APK 内容（原 Buffer 不变） */
export function writeChannel(buf, channel, extra = {}) {
  if (!channel || /[\r\n]/.test(channel)) throw new Error(`渠道号不合法：${JSON.stringify(channel)}`)
  const { eocd, cd, start, pairs } = locate(buf)
  const hadPadding = pairs.some((x) => x.id === PADDING_ID)
  const keep = pairs.filter((x) => x.id !== WALLE_ID && x.id !== VASDOLLY_ID)
  keep.push({ id: WALLE_ID, value: Buffer.from(JSON.stringify({ ...extra, channel }), 'utf8') })
  keep.push({ id: VASDOLLY_ID, value: Buffer.from(channel, 'utf8') })
  const block = buildBlock(keep, hadPadding ? 4096 : 0)
  const out = Buffer.concat([buf.subarray(0, start), block, buf.subarray(cd)])
  // 中央目录整体后移：改 EOCD 里的中央目录偏移
  out.writeUInt32LE(start + block.length, start + block.length + (eocd - cd) + 16)
  return out
}

/** 批量：一个加固包 → 每个渠道一个包。返回 [{ channel, file }] */
export function makeChannels(apk, channels, outPattern, extra = {}) {
  const buf = readFileSync(apk)
  return channels.map((ch) => {
    const file = outPattern.replace('{channel}', ch.replace(/[^\w.\-一-龥]/g, '_'))
    writeFileSync(file, writeChannel(buf, ch, extra))
    return { channel: ch, file }
  })
}

/** 渠道列表：逗号分隔字符串，或文件（每行一个，# 开头为注释） */
export function parseChannels(spec) {
  if (!spec) return []
  let text = String(spec)
  try {
    if (!/[,\n]/.test(text)) text = readFileSync(text, 'utf8')
  } catch {}
  return [...new Set(text.split(/[,\n]/).map((x) => x.replace(/#.*/, '').trim()).filter(Boolean))]
}
