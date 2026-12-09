// 公共：Mach-O 工具（iOS 安装包模式与桌面 macOS 共用）——切片解析、代码段哈希、完整性清单、在头部空隙插入 LC_LOAD_DYLIB
import { closeSync, openSync, readFileSync, readSync, readdirSync, statSync } from 'fs'
import { join } from 'path'
import { createHash } from 'crypto'

const MH64 = 0xfeedfacf
const FAT = 0xcafebabe
const CPU = { 0x0100000c: 'arm64', 0x01000007: 'x86_64' }
const PLATFORM = { 1: 'macos', 2: 'ios', 7: 'ios-simulator' }

/** 列出 Mach-O 的各个切片：{ off, size, arch, platform, minos, encrypted } */
export function slices(buf) {
  const out = []
  const one = (off, size) => {
    if (buf.readUInt32LE(off) !== MH64) throw new Error('只支持 64 位 Mach-O')
    const cpu = buf.readUInt32LE(off + 4)
    const ncmds = buf.readUInt32LE(off + 16)
    const sizeofcmds = buf.readUInt32LE(off + 20)
    let c = off + 32
    let platform = null
    let minos = '12.0'
    let encrypted = false
    let firstSect = Infinity
    for (let i = 0; i < ncmds; i++) {
      const cmd = buf.readUInt32LE(c)
      const cs = buf.readUInt32LE(c + 4)
      if (cmd === 0x32) {
        platform = PLATFORM[buf.readUInt32LE(c + 8)] || String(buf.readUInt32LE(c + 8))
        const v = buf.readUInt32LE(c + 12)
        minos = `${v >> 16}.${(v >> 8) & 0xff}`
      }
      if (cmd === 0x2c && buf.readUInt32LE(c + 16) !== 0) encrypted = true // LC_ENCRYPTION_INFO_64 cryptid
      if (cmd === 0x19) {
        const ns = buf.readUInt32LE(c + 64)
        for (let j = 0; j < ns; j++) {
          const so = buf.readUInt32LE(c + 72 + j * 80 + 48)
          if (so) firstSect = Math.min(firstSect, so)
        }
      }
      c += cs
    }
    out.push({ off, size, arch: CPU[cpu] || cpu.toString(16), platform, minos, encrypted, ncmds, sizeofcmds, firstSect })
  }
  if (buf.readUInt32BE(0) === FAT) {
    const n = buf.readUInt32BE(4)
    for (let i = 0; i < n; i++) one(buf.readUInt32BE(8 + i * 20 + 8), buf.readUInt32BE(8 + i * 20 + 12))
  } else one(0, buf.length)
  return out
}

/** 切片里 __TEXT,__text 代码段的 SHA-256（重签名只改 __LINKEDIT，不改代码段） */
export function textHash(buf, sl) {
  const ncmds = buf.readUInt32LE(sl.off + 16)
  let c = sl.off + 32
  for (let i = 0; i < ncmds; i++) {
    const cmd = buf.readUInt32LE(c)
    if (cmd === 0x19 && buf.toString('latin1', c + 8, c + 24).replace(/\0+$/, '') === '__TEXT') {
      const ns = buf.readUInt32LE(c + 64)
      for (let j = 0; j < ns; j++) {
        const sc = c + 72 + j * 80
        if (buf.toString('latin1', sc, sc + 16).replace(/\0+$/, '') !== '__text') continue
        const size = Number(buf.readBigUInt64LE(sc + 40))
        const off = buf.readUInt32LE(sc + 48)
        return createHash('sha256').update(buf.subarray(sl.off + off, sl.off + off + size)).digest('hex')
      }
    }
    c += buf.readUInt32LE(c + 4)
  }
  return null
}

export const isMachO = (f) => {
  try {
    const b = Buffer.alloc(4)
    const fd = openSync(f, 'r')
    readSync(fd, b, 0, 4, 0)
    closeSync(fd)
    return [0xfeedfacf, 0xfeedface, 0xcafebabe, 0xbebafeca].includes(b.readUInt32LE(0)) || b.readUInt32BE(0) === 0xcafebabe
  } catch {
    return false
  }
}

/** 完整性清单：代码段哈希（按 CPU 类型）+ 资源文件 [大小, SHA-256]；Mach-O（嵌套框架二进制，客户重签时会变）与签名文件跳过 */
export function integrityManifest(app, exeName, bin, sls) {
  const text = {}
  for (const s of sls) {
    const h = textHash(bin, s)
    if (h) text[String(bin.readInt32LE(s.off + 4))] = h
  }
  const files = {}
  const skip = []
  const walkDir = (d, rel = '') => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const r = rel ? `${rel}/${e.name}` : e.name
      const p = join(d, e.name)
      if (e.name === '_CodeSignature' || e.name === 'SC_Info' || e.name === 'embedded.mobileprovision') continue
      if (e.isDirectory()) walkDir(p, r)
      else if (r === exeName || isMachO(p)) skip.push(r)
      else {
        const st = statSync(p)
        files[r] = st.size <= 16 << 20 ? [st.size, createHash('sha256').update(readFileSync(p)).digest('hex')] : [st.size]
      }
    }
  }
  walkDir(app)
  return { text, files, skip }
}

/** 在切片头部空隙插入 LC_LOAD_DYLIB（不移动任何段，空隙不够则报错） */
export function addLoadDylib(buf, sl, dylibPath) {
  const name = Buffer.from(dylibPath + '\0')
  const cmdsize = Math.ceil((24 + name.length) / 8) * 8
  const at = sl.off + 32 + sl.sizeofcmds
  const room = sl.off + sl.firstSect - at
  if (room < cmdsize) throw new Error(`主程序头部空隙不足（剩 ${room} 字节，需要 ${cmdsize}），无法注入`)
  if (buf.subarray(at, at + cmdsize).some((b) => b !== 0)) throw new Error('主程序头部空隙不是空白，放弃注入')
  const c = Buffer.alloc(cmdsize)
  c.writeUInt32LE(0xc, 0) // LC_LOAD_DYLIB
  c.writeUInt32LE(cmdsize, 4)
  c.writeUInt32LE(24, 8) // name.offset
  c.writeUInt32LE(2, 12) // timestamp
  c.writeUInt32LE(0x10000, 16) // current_version 1.0
  c.writeUInt32LE(0x10000, 20) // compatibility_version 1.0
  name.copy(c, 24)
  c.copy(buf, at)
  buf.writeUInt32LE(sl.ncmds + 1, sl.off + 16)
  buf.writeUInt32LE(sl.sizeofcmds + cmdsize, sl.off + 20)
}


/** 切片头部（加载命令之后、第一个节之前）剩余字节数 */
export function headerRoom(buf, sl) {
  return sl.firstSect - (32 + sl.sizeofcmds)
}

/** 切片里的 LC_RPATH 列表 */
export function rpaths(buf, sl) {
  const out = []
  let c = sl.off + 32
  for (let i = 0; i < sl.ncmds; i++) {
    const cmd = buf.readUInt32LE(c)
    if (cmd === 0x8000001c) {
      const o = buf.readUInt32LE(c + 8)
      out.push(buf.toString('utf8', c + o, buf.indexOf(0, c + o)))
    }
    c += buf.readUInt32LE(c + 4)
  }
  return out
}

/** LC_LOAD_DYLIB 需要的字节数 */
export const loadCmdSize = (path) => Math.ceil((24 + Buffer.byteLength(path) + 1) / 8) * 8

/** 删除切片里第一条指定类型的加载命令（后续命令前移、尾部清零），返回腾出的字节数；用于给注入腾空间（只删运行时不用的命令） */
export function removeLoadCommand(buf, sl, type) {
  let c = sl.off + 32
  const end = sl.off + 32 + sl.sizeofcmds
  for (let i = 0; i < sl.ncmds; i++) {
    const cs = buf.readUInt32LE(c + 4)
    if (buf.readUInt32LE(c) === type) {
      buf.copy(buf, c, c + cs, end)
      buf.fill(0, end - cs, end)
      buf.writeUInt32LE(sl.ncmds - 1, sl.off + 16)
      buf.writeUInt32LE(sl.sizeofcmds - cs, sl.off + 20)
      return cs
    }
    c += cs
  }
  return 0
}

/** 切片的段 / 节：[{ seg, vmaddr, vmsize, fileoff, sects: [{ name, addr, size, offset }] }] */
export function segments(buf, sl) {
  const out = []
  let c = sl.off + 32
  for (let i = 0; i < sl.ncmds; i++) {
    if (buf.readUInt32LE(c) === 0x19) {
      const seg = { seg: buf.toString('latin1', c + 8, c + 24).replace(/\0+$/, ''), vmaddr: Number(buf.readBigUInt64LE(c + 24)), vmsize: Number(buf.readBigUInt64LE(c + 32)), fileoff: Number(buf.readBigUInt64LE(c + 40)), sects: [] }
      const ns = buf.readUInt32LE(c + 64)
      for (let j = 0; j < ns; j++) {
        const s = c + 72 + j * 80
        seg.sects.push({ name: buf.toString('latin1', s, s + 16).replace(/\0+$/, ''), addr: Number(buf.readBigUInt64LE(s + 32)), size: Number(buf.readBigUInt64LE(s + 40)), offset: buf.readUInt32LE(s + 48) })
      }
      out.push(seg)
    }
    c += buf.readUInt32LE(c + 4)
  }
  return out
}

/** __TEXT,__text 里的函数：符号表（LC_SYMTAB）中的已定义符号，大小按相邻符号地址推算。返回 Map(名字 → { vaddr, size, off }) */
export function machoFunctions(buf, sl) {
  const segs = segments(buf, sl)
  const tseg = segs.find((s) => s.seg === '__TEXT')
  const text = tseg?.sects.find((s) => s.name === '__text')
  const res = new Map()
  if (!text) return res
  let c = sl.off + 32
  let st = null
  for (let i = 0; i < sl.ncmds; i++) {
    if (buf.readUInt32LE(c) === 0x2) st = { symoff: buf.readUInt32LE(c + 8), nsyms: buf.readUInt32LE(c + 12), stroff: buf.readUInt32LE(c + 16) }
    c += buf.readUInt32LE(c + 4)
  }
  if (!st) return res
  const syms = []
  for (let i = 0; i < st.nsyms; i++) {
    const o = sl.off + st.symoff + i * 16
    const type = buf[o + 4]
    if (type & 0xe0 || (type & 0x0e) !== 0x0e) continue
    const v = Number(buf.readBigUInt64LE(o + 8))
    if (v < text.addr || v >= text.addr + text.size) continue
    const so = sl.off + st.stroff + buf.readUInt32LE(o)
    syms.push({ name: buf.toString('latin1', so, buf.indexOf(0, so)).replace(/^_/, ''), v })
  }
  const addrs = [...new Set(syms.map((s) => s.v)), text.addr + text.size].sort((a, b) => a - b)
  for (const s of syms) {
    if (res.has(s.name)) continue
    const next = addrs[addrs.indexOf(s.v) + 1]
    res.set(s.name, { vaddr: s.v, size: next - s.v, off: sl.off + text.offset + (s.v - text.addr) })
  }
  return res
}

/** __DATA 段末尾（最后一节之后、段边界之前）找一个 8 字节对齐的空闲槽位（运行时可写），没有返回 0 */
export function dataSlot(buf, sl) {
  const d = segments(buf, sl).find((s) => s.seg === '__DATA')
  if (!d || !d.sects.length) return 0
  const end = Math.max(...d.sects.map((s) => s.addr + s.size))
  const slot = Math.ceil(end / 8) * 8
  return slot + 8 <= d.vmaddr + d.vmsize ? slot : 0
}

/** LC_DATA_IN_CODE：代码段里的数据区（x86_64 跳转表等），返回 [{ off: 文件绝对偏移, len }] */
export function dataInCode(buf, sl) {
  let c = sl.off + (sl.is64 === false ? 28 : 32)
  const res = []
  for (let i = 0; i < sl.ncmds; i++) {
    if (buf.readUInt32LE(c) === 0x29) {
      const off = buf.readUInt32LE(c + 8)
      const size = buf.readUInt32LE(c + 12)
      for (let o = 0; o + 8 <= size; o += 8) res.push({ off: sl.off + buf.readUInt32LE(sl.off + off + o), len: buf.readUInt16LE(sl.off + off + o + 4) })
    }
    c += buf.readUInt32LE(c + 4)
  }
  return res
}
