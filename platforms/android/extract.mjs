// DEX 函数抽取（BK-003）：把每个方法 code_item 里的指令（insns）抽出来单独存放，DEX 里对应位置清零（结构不变），
// 重算校验和与签名。运行时由原生核心 hook ART 的 ClassLinker::LoadMethod，类被加载时才把它的方法指令写回内存。
// 抽取表格式（小端）：u32 DEX 数；每个 DEX：u32 file_size, u32 map_off, u32 条目数, 每条 [u32 method_idx, u32 code_off, u32 字节数]，随后依次是各条目的指令字节
import { createHash } from 'crypto'

function uleb(buf, p) {
  let v = 0
  let shift = 0
  let b
  do {
    b = buf[p.o++]
    v |= (b & 0x7f) << shift
    shift += 7
  } while (b & 0x80)
  return v >>> 0
}

function adler32(buf) {
  let a = 1
  let b = 0
  for (let i = 0; i < buf.length; i++) {
    a = (a + buf[i]) % 65521
    b = (b + a) % 65521
  }
  return ((b << 16) | a) >>> 0
}

/** 抽取一个 DEX：返回 { dex（已清零、重算校验）, entries: [{ midx, codeOff, bytes }] } */
export function extractDex(src, opts = {}) {
  const dex = Buffer.from(src)
  const classDefsSize = dex.readUInt32LE(96)
  const classDefsOff = dex.readUInt32LE(100)
  const minUnits = opts.minUnits ?? 2
  const entries = []
  const seen = new Set()
  for (let i = 0; i < classDefsSize; i++) {
    const cd = classDefsOff + i * 32
    const dataOff = dex.readUInt32LE(cd + 24)
    if (!dataOff) continue
    const p = { o: dataOff }
    const sf = uleb(dex, p)
    const inf = uleb(dex, p)
    const dm = uleb(dex, p)
    const vm = uleb(dex, p)
    for (let k = 0; k < sf + inf; k++) {
      uleb(dex, p)
      uleb(dex, p)
    }
    for (const n of [dm, vm]) {
      let midx = 0
      for (let k = 0; k < n; k++) {
        midx += uleb(dex, p)
        uleb(dex, p) // access_flags
        const codeOff = uleb(dex, p)
        if (!codeOff || seen.has(codeOff)) continue // 共享 code_item（极少见）只处理一次
        const units = dex.readUInt32LE(codeOff + 12)
        if (units < minUnits) continue
        seen.add(codeOff)
        const start = codeOff + 16
        const bytes = Buffer.from(dex.subarray(start, start + units * 2))
        dex.fill(0, start, start + units * 2) // 0x0000 = nop：结构、长度、try 表都不变
        entries.push({ midx, codeOff, bytes })
      }
    }
  }
  // 重算签名（SHA-1，覆盖 32 字节起）与校验和（Adler-32，覆盖 12 字节起）
  createHash('sha1').update(dex.subarray(32)).digest().copy(dex, 12)
  dex.writeUInt32LE(adler32(dex.subarray(12)), 8)
  return { dex, entries }
}

/** 多个 DEX → 抽取后的 DEX 列表 + 抽取表 */
export function extractAll(dexes, opts = {}) {
  const out = []
  const parts = [u32(dexes.length)]
  const blobs = []
  let methods = 0
  let bytes = 0
  for (const d of dexes) {
    const r = extractDex(d, opts)
    r.entries.sort((a, b) => a.codeOff - b.codeOff) // 运行时按 code_off 二分查找
    out.push(r.dex)
    parts.push(u32(r.dex.readUInt32LE(32)), u32(r.dex.readUInt32LE(52)), u32(r.entries.length))
    for (const e of r.entries) {
      parts.push(u32(e.midx), u32(e.codeOff), u32(e.bytes.length))
      blobs.push(e.bytes)
      bytes += e.bytes.length
    }
    methods += r.entries.length
  }
  return { dexes: out, table: Buffer.concat([...parts, ...blobs]), methods, bytes }
}

function u32(n) {
  const b = Buffer.alloc(4)
  b.writeUInt32LE(n >>> 0)
  return b
}
