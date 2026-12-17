// 公共：Mach-O 工具（iOS 安装包模式与桌面 macOS 共用）——切片解析、代码段哈希、完整性清单、在头部空隙插入 LC_LOAD_DYLIB
import { execFileSync } from 'child_process'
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

/** LC_FUNCTION_STARTS：全部函数起点（去掉符号的发布包也有），返回升序的虚拟地址 */
export function functionStarts(buf, sl) {
  let c = sl.off + 32
  let fs = null
  for (let i = 0; i < sl.ncmds; i++) {
    if (buf.readUInt32LE(c) === 0x26) fs = { off: buf.readUInt32LE(c + 8), size: buf.readUInt32LE(c + 12) }
    c += buf.readUInt32LE(c + 4)
  }
  const tseg = segments(buf, sl).find((x) => x.seg === '__TEXT')
  if (!fs || !tseg) return []
  const out = []
  let addr = tseg.vmaddr
  let p = sl.off + fs.off
  const end = p + fs.size
  while (p < end) {
    let v = 0
    let sh = 0
    let b
    do {
      b = buf[p++]
      v += (b & 0x7f) * 2 ** sh
      sh += 7
    } while (b & 0x80 && p < end)
    if (!v) break
    addr += v
    out.push(addr)
  }
  return out
}

/**
 * ObjC 方法：__objc_classlist / __objc_catlist 里各类（含元类）、分类的方法表 → Map(实现地址 → "-[类 方法]" / "+[类 方法]")。
 * 指针兼容 chained fixups（iOS 15+ 部署目标）：低 36 位为目标（偏移格式时加映像基址），高 8 位在 36..43 位
 */
export function objcMethods(buf, sl) {
  const segs = segments(buf, sl)
  const base = segs.find((x) => x.seg === '__TEXT')?.vmaddr || 0
  const res = new Map()
  const off = (va) => {
    for (const g of segs) if (va >= g.vmaddr && va < g.vmaddr + g.vmsize && g.seg !== '__PAGEZERO') return sl.off + g.fileoff + (va - g.vmaddr)
    return -1
  }
  const ptr = (fo) => {
    if (fo < 0 || fo + 8 > buf.length) return 0
    const v = buf.readBigUInt64LE(fo)
    if (v >> 63n) return 0 // 绑定（外部符号）
    let t = Number(v & 0xfffffffffn) + Number((v >> 36n) & 0xffn) * 2 ** 56
    if (t && t < base) t += base
    return t
  }
  const cstr = (va) => {
    const o = off(va)
    if (o < 0) return ''
    const e = buf.indexOf(0, o)
    return e < 0 || e - o > 512 ? '' : buf.toString('utf8', o, e)
  }
  const methods = (listVa, cls, plus) => {
    // 64 位地址不能用 JS 位运算（会截成 32 位）：用取余对齐
    const lva = listVa - (listVa % 4)
    const lo = off(lva)
    if (!listVa || lo < 0) return
    const flags = buf.readUInt32LE(lo)
    const count = buf.readUInt32LE(lo + 4)
    const rel = (flags & 0x80000000) !== 0
    const es = flags & 0xfffc
    if (count > 10000) return
    for (let i = 0; i < count; i++) {
      const e = lo + 8 + i * (rel ? 12 : es || 24)
      let sel = ''
      let imp = 0
      if (rel) {
        const eVa = lva + 8 + i * 12
        const nameRef = eVa + buf.readInt32LE(e)
        sel = cstr(ptr(off(nameRef)))
        imp = eVa + 8 + buf.readInt32LE(e + 8)
      } else {
        sel = cstr(ptr(e))
        imp = ptr(e + 16)
      }
      if (sel && imp) res.set(imp, `${plus ? '+' : '-'}[${cls} ${sel}]`)
    }
  }
  const ro = (clsVa) => {
    const co = off(clsVa)
    if (co < 0) return null
    const dv = ptr(co + 32)
    const roVa = dv - (dv % 8)
    const r = off(roVa)
    if (r < 0) return null
    return { name: cstr(ptr(r + 24)), methods: ptr(r + 32), isa: ptr(co) }
  }
  const sect = (name) => segs.flatMap((g) => g.sects.filter((x) => x.name === name))
  for (const sc of sect('__objc_classlist'))
    for (let i = 0; i < sc.size; i += 8) {
      const clsVa = ptr(sl.off + sc.offset + i)
      const c = ro(clsVa)
      if (!c || !c.name) continue
      methods(c.methods, c.name, false)
      const m = c.isa ? ro(c.isa) : null
      if (m) methods(m.methods, c.name, true)
    }
  for (const sc of sect('__objc_catlist'))
    for (let i = 0; i < sc.size; i += 8) {
      const o = off(ptr(sl.off + sc.offset + i))
      if (o < 0) continue
      const cat = cstr(ptr(o))
      const cls = ptr(o + 8)
      const cn = (cls && ro(cls)?.name) || cat
      methods(ptr(o + 16), `${cn}(${cat})`, false)
      methods(ptr(o + 24), `${cn}(${cat})`, true)
    }
  return res
}

/** Swift 符号还原成可读名字（xcrun swift-demangle --simplified，没有时返回空表） */
export function demangleSwift(names) {
  const sw = names.filter((n) => /^\$s|^\$S|^_T0/.test(n))
  const out = new Map()
  if (!sw.length) return out
  try {
    const r = execFileSync('xcrun', ['swift-demangle', '--simplified'], { input: sw.join('\n'), encoding: 'utf8', maxBuffer: 64 << 20 })
    r.split('\n').forEach((l, i) => {
      if (sw[i] && l && l !== sw[i]) out.set(sw[i], l)
    })
  } catch {}
  return out
}

/**
 * __TEXT,__text 里的函数 → Map(名字 → { vaddr, size, off, alias? })。
 *   名字：符号表（LC_SYMTAB）里的已定义符号；去掉符号的发布包用 ObjC 元数据里的「-[类 方法]」补上；
 *   边界：LC_FUNCTION_STARTS（有就用，比按相邻符号推算准确）；alias：Swift 符号的可读名字（匹配时一起比）
 */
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
  const syms = []
  if (st)
    for (let i = 0; i < st.nsyms; i++) {
      const o = sl.off + st.symoff + i * 16
      const type = buf[o + 4]
      if (type & 0xe0 || (type & 0x0e) !== 0x0e) continue
      const v = Number(buf.readBigUInt64LE(o + 8))
      if (v < text.addr || v >= text.addr + text.size) continue
      const so = sl.off + st.stroff + buf.readUInt32LE(o)
      syms.push({ name: buf.toString('latin1', so, buf.indexOf(0, so)).replace(/^_/, ''), v })
    }
  const named = new Set(syms.map((s) => s.v))
  // 去掉符号的发布包：ObjC 方法名补上
  for (const [v, name] of objcMethods(buf, sl)) if (!named.has(v) && v >= text.addr && v < text.addr + text.size) syms.push({ name, v }), named.add(v)
  const starts = functionStarts(buf, sl).filter((a) => a >= text.addr && a < text.addr + text.size)
  const addrs = [...new Set([...syms.map((s) => s.v), ...starts, text.addr + text.size])].sort((a, b) => a - b)
  const idx = new Map(addrs.map((a, i) => [a, i]))
  const dem = demangleSwift(syms.map((s) => s.name))
  for (const s of syms) {
    if (res.has(s.name)) continue
    const next = addrs[idx.get(s.v) + 1]
    res.set(s.name, { vaddr: s.v, size: next - s.v, off: sl.off + text.offset + (s.v - text.addr), ...(dem.has(s.name) ? { alias: dem.get(s.name) } : {}) })
  }
  return res
}

/** 自动挑选疑似关键业务函数（ios.vmp.auto）：名字（含 Swift 可读名）带签名 / 加解密 / 令牌 / 口令 / 认证 / 支付等特征，
 *  排除编译器生成的辅助函数与常见密码库（它们在热点路径上，虚拟化会明显变慢），限大小与数量 */
const KEY_RE = /(?<![a-z])(sign(?!al)|signature|encrypt|decrypt|cipher|crypt|token|passw|pwd|secret|privatekey|auth|verify|login|pay(?!load)|license|cert(?!ain)|hmac|digest|checksum|otp|pincode)/i
const SKIP_RE = /(^|[^a-z])(outlined|thunk|merged|\.cold|metadata accessor|value witness|protocol witness|block_invoke|__swift|objc_|swift_|EVP_|RSA_|AES_|SHA\d|ssl|BN_|EC_|mbedtls|CC_|crypto_|curve25519|ed25519|deinit|init\(|\.cxx_destruct|reabstraction|partial apply|closure #\d+ in)/i
export function keyFunctionCandidates(funcs, { max = 30, minSize = 32, maxSize = 4096 } = {}) {
  const out = []
  for (const [name, f] of funcs) {
    const label = f.alias || name
    if (f.size < minSize || f.size > maxSize) continue
    if (!KEY_RE.test(label) || SKIP_RE.test(label) || SKIP_RE.test(name)) continue
    out.push({ name, label, size: f.size })
    if (out.length >= max) break
  }
  return out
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
