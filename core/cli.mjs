// 公共：跨平台命令行替代（Windows 客户端没有 zip / unzip / nm / strings / which）。
//   zip / unzip 用 fflate（纯 JS），nm 只解析 ELF 符号表，strings 按可打印字符提取，which 按平台用 where / which。
import { execFileSync } from 'child_process'
import { createRequire } from 'module'
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'fs'
import { dirname, join, relative, sep } from 'path'
import zlib from 'zlib'
import { PROJECT_ROOT, SHIELD_DIR } from './util.mjs'

let _fflate = null
function fflate() {
  if (_fflate) return _fflate
  for (const base of [SHIELD_DIR, PROJECT_ROOT]) {
    try {
      _fflate = createRequire(join(base, 'package.json'))('fflate')
      return _fflate
    } catch {}
  }
  throw new Error('缺少依赖 fflate（在加固目录执行 npm install）')
}

/** 找可执行文件：找不到返回 null */
export function which(cmd) {
  try {
    const out = execFileSync(process.platform === 'win32' ? 'where' : 'which', [cmd], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] })
    return out.split(/\r?\n/).find(Boolean)?.trim() || null
  } catch {
    return null
  }
}

const glob = (p) => new RegExp('^' + p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*').replace(/\?/g, '.') + '$')
const posix = (p) => p.split(sep).join('/')

/** 压缩包里的条目名（等同 unzip -Z1） */
export function zipList(file) {
  const out = []
  fflate().unzipSync(readFileSync(file), { filter: (f) => (out.push(f.name), false) })
  return out
}

/** 读一个条目（等同 unzip -p），没有返回 null */
export function zipRead(file, name) {
  const r = fflate().unzipSync(readFileSync(file), { filter: (f) => f.name === name })
  return r[name] ? Buffer.from(r[name]) : null
}

/** 解压到目录（等同 unzip -q -o file [模式...] -d dir），patterns 支持 * ? 通配 */
export function unzipTo(file, dir, patterns = null) {
  const res = patterns ? patterns.map(glob) : null
  const files = fflate().unzipSync(readFileSync(file), { filter: (f) => !res || res.some((r) => r.test(f.name)) })
  for (const [name, data] of Object.entries(files)) {
    if (name.split('/').includes('..')) continue
    const p = join(dir, name)
    if (name.endsWith('/')) {
      mkdirSync(p, { recursive: true })
      continue
    }
    mkdirSync(dirname(p), { recursive: true })
    writeFileSync(p, data)
  }
  return Object.keys(files)
}

function walk(d, acc = []) {
  for (const e of readdirSync(d)) {
    const p = join(d, e)
    if (statSync(p).isDirectory()) walk(p, acc)
    else acc.push(p)
  }
  return acc
}

/** 读出压缩包的全部条目（保持原压缩数据）：[{ name, method, crc, csize, usize, data, time, date, ext }] */
function rawEntries(buf) {
  let e = buf.length - 22
  while (e >= 0 && buf.readUInt32LE(e) !== 0x06054b50) e--
  if (e < 0) throw new Error('不是 ZIP 文件')
  const n = buf.readUInt16LE(e + 10)
  let c = buf.readUInt32LE(e + 16)
  const out = []
  for (let i = 0; i < n; i++) {
    const madeBy = buf.readUInt16LE(c + 4)
    const method = buf.readUInt16LE(c + 10)
    const time = buf.readUInt16LE(c + 12)
    const date = buf.readUInt16LE(c + 14)
    const crc = buf.readUInt32LE(c + 16)
    const csize = buf.readUInt32LE(c + 20)
    const usize = buf.readUInt32LE(c + 24)
    const nl = buf.readUInt16LE(c + 28)
    const xl = buf.readUInt16LE(c + 30)
    const cl = buf.readUInt16LE(c + 32)
    const ext = buf.readUInt32LE(c + 38)
    const lho = buf.readUInt32LE(c + 42)
    const name = buf.toString('utf8', c + 46, c + 46 + nl)
    const lnl = buf.readUInt16LE(lho + 26)
    const lxl = buf.readUInt16LE(lho + 28)
    const ds = lho + 30 + lnl + lxl
    out.push({ name, madeBy, method, crc, csize, usize, data: buf.subarray(ds, ds + csize), time, date, ext })
    c += 46 + nl + xl + cl
  }
  return out
}

/** 按条目写出 ZIP（不写数据描述符、不加目录条目） */
function writeZip(entries) {
  const parts = []
  const cen = []
  let off = 0
  for (const x of entries) {
    const nb = Buffer.from(x.name, 'utf8')
    // x.align：不压缩条目的数据按 align 字节对齐（本地头的扩展字段补零，同 zipalign）——系统直接从包里映射的原生库要页对齐
    const pad = x.align && x.method === 0 ? (x.align - ((off + 30 + nb.length) % x.align)) % x.align : 0
    const lh = Buffer.alloc(30 + pad)
    lh.writeUInt32LE(0x04034b50, 0)
    lh.writeUInt16LE(x.method === 8 ? 20 : 10, 4)
    lh.writeUInt16LE(0x800, 6)
    lh.writeUInt16LE(x.method, 8)
    lh.writeUInt16LE(x.time ?? 0, 10)
    lh.writeUInt16LE(x.date ?? 0x5021, 12)
    lh.writeUInt32LE(x.crc >>> 0, 14)
    lh.writeUInt32LE(x.csize, 18)
    lh.writeUInt32LE(x.usize, 22)
    lh.writeUInt16LE(nb.length, 26)
    lh.writeUInt16LE(pad, 28)
    parts.push(lh.subarray(0, 30), nb, lh.subarray(30), x.data)
    const ch = Buffer.alloc(46)
    ch.writeUInt32LE(0x02014b50, 0)
    ch.writeUInt16LE(x.madeBy ?? 0x0314, 4)
    ch.writeUInt16LE(x.method === 8 ? 20 : 10, 6)
    ch.writeUInt16LE(0x800, 8)
    ch.writeUInt16LE(x.method, 10)
    ch.writeUInt16LE(x.time ?? 0, 12)
    ch.writeUInt16LE(x.date ?? 0x5021, 14)
    ch.writeUInt32LE(x.crc >>> 0, 16)
    ch.writeUInt32LE(x.csize, 20)
    ch.writeUInt32LE(x.usize, 24)
    ch.writeUInt16LE(nb.length, 28)
    ch.writeUInt32LE(x.ext ?? 0x81a40000, 38)
    ch.writeUInt32LE(off, 42)
    cen.push(ch, nb)
    off += 30 + pad + nb.length + x.data.length
  }
  const cd = Buffer.concat(cen)
  const eo = Buffer.alloc(22)
  eo.writeUInt32LE(0x06054b50, 0)
  eo.writeUInt16LE(entries.length, 8)
  eo.writeUInt16LE(entries.length, 10)
  eo.writeUInt32LE(cd.length, 12)
  eo.writeUInt32LE(off, 16)
  return Buffer.concat([...parts, cd, eo])
}

function newEntry(name, data, store) {
  const crc = crc32(data)
  const comp = store ? data : zlib.deflateRawSync(data, { level: 6 })
  return { name, method: store ? 0 : 8, crc, csize: comp.length, usize: data.length, data: comp }
}

/**
 * 写入 / 追加条目（等同 zip [-0] out 文件...，在 cwd 下按相对路径）。已有条目的压缩数据原样保留（APK 里必须不压缩的条目不受影响）。
 * entries：相对 cwd 的文件或目录；store：新条目不压缩（等同 -0）
 */
export function zipAdd(out, cwd, entries, { store = false } = {}) {
  const add = []
  for (const e of entries) {
    const abs = join(cwd, e)
    for (const p of statSync(abs).isDirectory() ? walk(abs) : [abs]) add.push(newEntry(posix(relative(cwd, p)), readFileSync(p), store))
  }
  const names = new Set(add.map((x) => x.name))
  const old = existsSync(out) && statSync(out).size ? rawEntries(readFileSync(out)).filter((x) => !names.has(x.name)) : []
  writeFileSync(out, writeZip([...old, ...add]))
}

/** 删除条目（等同 zip -d out 模式...），其余条目原样保留 */
export function zipDelete(out, patterns) {
  const res = patterns.map(glob)
  writeFileSync(out, writeZip(rawEntries(readFileSync(out)).filter((x) => !res.some((r) => r.test(x.name)))))
}

// CRC-32：Node 22 起有 zlib.crc32；DevEco 自带的 Node 18 没有，退回查表实现（结果相同）
let CRC_T = null
function crc32(buf) {
  if (typeof zlib.crc32 === 'function') return zlib.crc32(buf)
  if (!CRC_T) {
    CRC_T = new Int32Array(256)
    for (let n = 0; n < 256; n++) {
      let c = n
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
      CRC_T[n] = c
    }
  }
  let c = -1
  for (let i = 0; i < buf.length; i++) c = CRC_T[(c ^ buf[i]) & 255] ^ (c >>> 8)
  return (c ^ -1) >>> 0
}

/** 整个目录打包（等同 cd dir && zip -q -r -X out .，不含目录条目）；storeExt：这些后缀不压缩 */
export function zipDir(dir, out, { store = false, storeExt = [], executable = [], align = null, order = null } = {}) {
  // order：按给定的条目名顺序写（如保持原安装包的条目顺序），其余按名称排序接在后面
  const files = walk(dir).sort()
  if (order) {
    const rank = new Map(order.map((n, i) => [n, i]))
    files.sort((a, b) => (rank.get(posix(relative(dir, a))) ?? 1e9) - (rank.get(posix(relative(dir, b))) ?? 1e9))
  }
  writeFileSync(out, writeZip(files.map((p) => {
    const name = posix(relative(dir, p))
    const e = newEntry(name, readFileSync(p), store || storeExt.some((x) => name.endsWith(x)))
    if (align) e.align = align(name)
    // executable：这些后缀记为可执行（0755），解压后可直接运行（如 macOS 的 .command）
    if (executable.some((x) => name.endsWith(x))) e.ext = 0x81ed0000
    return e
  })))
}

/** ELF 符号表（.symtab）：名字 → 值（等同 nm 的地址列） */
export function elfSymbols(file) {
  const b = readFileSync(file)
  const is64 = b[4] === 2
  const U = (o) => (is64 ? Number(b.readBigUInt64LE(o)) : b.readUInt32LE(o))
  const shoff = U(is64 ? 40 : 32)
  const shentsize = b.readUInt16LE(is64 ? 58 : 46)
  const shnum = b.readUInt16LE(is64 ? 60 : 48)
  const sh = []
  for (let i = 0; i < shnum; i++) {
    const o = shoff + i * shentsize
    sh.push(is64 ? { type: b.readUInt32LE(o + 4), offset: U(o + 24), size: U(o + 32), link: b.readUInt32LE(o + 40) } : { type: b.readUInt32LE(o + 4), offset: b.readUInt32LE(o + 16), size: b.readUInt32LE(o + 20), link: b.readUInt32LE(o + 24) })
  }
  const out = {}
  for (const s of sh.filter((x) => x.type === 2)) {
    const str = sh[s.link]
    const ent = is64 ? 24 : 16
    for (let o = s.offset; o + ent <= s.offset + s.size; o += ent) {
      const nameOff = b.readUInt32LE(o)
      const value = is64 ? Number(b.readBigUInt64LE(o + 8)) : b.readUInt32LE(o + 4)
      const nm = b.toString('latin1', str.offset + nameOff, b.indexOf(0, str.offset + nameOff))
      if (nm) out[nm] = value
    }
  }
  return out
}

/** 可打印字符串（等同 strings，最短 4 个字符） */
export function printableStrings(buf, min = 4) {
  return (buf.toString('latin1').match(new RegExp(`[\\x20-\\x7e]{${min},}`, 'g')) || []).join('\n')
}
