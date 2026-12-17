// Windows PE（x64 .exe / .dll）加壳：.text / .rdata 加密 + 新节 .slb（加载桩）+ 入口 / TLS 回调接管
//   跳过表：加载器在入口之前就要读写的位置保持明文——基址重定位、各数据目录、导入名表与 IAT、加载配置及 CFG 表、
//          TLS 模板 / 索引 / 回调表；加载桩解密时同样跳过（重定位处的值已被加载器改过）
//   TLS 回调：原有回调会先于入口执行，改成 [加载桩回调, 原回调...]，并为新表补基址重定位
//   原 Authenticode 签名失效并移除（加固后请重新签名）
import { execFileSync } from 'child_process'
import { createHash, randomBytes } from 'crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'
import { SHIELD_DIR, CACHE_DIR } from '../../core/util.mjs'
import { sdk } from '../../core/toolchain.mjs'
import { elfSymbols } from '../../core/cli.mjs'
import { translateX64, makeX64Perm, encodeX64, redirectX64 } from '../../core/x64vm.mjs'
import { chachaBlock as vmChacha } from '../../core/elf/sopack.mjs'
import { cPath, cText } from '../../core/sealed.mjs'
import { newBuildId } from '../../core/build-record.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const align = (v, a) => Math.ceil(v / a) * a

/** 编译加载桩为平坦映像（ELF 目标、位置无关、Windows API 按 ms_abi 调用），按源码哈希缓存 */
export function buildPeStub(arch = 'x64', withVm = false) {
  const src = join(HERE, 'pe', 'pestub.c')
  const hdr = join(SHIELD_DIR, 'core', 'native', 'crypto.h')
  const vsrc = join(SHIELD_DIR, 'core', 'elf', 'stub', 'sovm_x64.c')
  const h = createHash('sha256').update(readFileSync(src)).update(readFileSync(hdr)).update(arch).update(withVm ? cText(vsrc) : '').digest('hex').slice(0, 12) + (withVm ? '-vm' : '')
  const dir = join(CACHE_DIR, `pestub-${arch}-${h}`)
  const bin = join(dir, 'stub.bin')
  const meta = join(dir, 'stub.json')
  if (!existsSync(bin) || !existsSync(meta)) {
    mkdirSync(dir, { recursive: true })
    const { lld } = sdk()
    const res = execFileSync('clang', ['-print-resource-dir'], { encoding: 'utf8' }).trim()
    const obj = join(dir, 'stub.o')
    execFileSync('clang', ['-target', arch === 'x86' ? 'i386-linux-gnu' : 'x86_64-linux-gnu', '-std=c11', '-O2', '-fPIC', '-ffreestanding', '-fno-stack-protector', '-mno-red-zone', '-fno-jump-tables', '-fno-builtin', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-fvisibility=hidden', '-w', '-nostdinc', '-isystem', `${res}/include`, '-c', src, '-o', obj], { stdio: 'pipe' })
    const objs = [obj]
    if (withVm) {
      // x64 函数虚拟化解释器（与 Linux / macOS 同一份源码；VirtualAlloc 经 slb_pe_api）
      const vobj = join(dir, 'sovm.o')
      execFileSync('clang', ['-target', 'x86_64-linux-gnu', '-DSLB_PE', '-std=c11', '-O2', '-fPIC', '-ffreestanding', '-fno-stack-protector', '-mno-red-zone', '-fno-jump-tables', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-fno-math-errno', '-fvisibility=hidden', '-w', '-nostdinc', '-isystem', `${res}/include`, '-c', cPath(vsrc), '-o', vobj], { stdio: 'pipe' })
      objs.push(vobj)
    }
    const ld = join(dir, 'stub.ld')
    writeFileSync(ld, 'SECTIONS { . = 0; .all : { *(.text.entry) *(.text*) *(.rodata*) *(.got*) *(.data.params) *(.data.vmp) *(.data*) *(.bss*) *(COMMON) } /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) } }\n')
    const elf = join(dir, 'stub.elf')
    execFileSync(lld, ['-flavor', 'gnu', '-static', '--no-dynamic-linker', '-T', ld, '-e', 'slb_pe_entry', '-o', elf, ...objs], { stdio: 'pipe' })
    execFileSync(lld, ['-flavor', 'gnu', '-static', '--no-dynamic-linker', '-T', ld, '-e', 'slb_pe_entry', '--oformat', 'binary', '-o', bin, ...objs], { stdio: 'pipe' })
    const syms = elfSymbols(elf)
    const sym = (n) => syms[n]
    writeFileSync(meta, JSON.stringify({ entry: sym('slb_pe_entry'), tls: sym('slb_pe_tls'), params: sym('slb_pe_params'), ...(withVm ? { vmEntry: sym('slb_vm_entry'), vmp: sym('slb_vmp') } : {}) }))
  }
  return { bin: readFileSync(bin), ...JSON.parse(readFileSync(meta, 'utf8')) }
}

/** 解析 PE（只支持 PE32+） */
export function parsePe(b) {
  if (b.readUInt16LE(0) !== 0x5a4d) throw new Error('不是 PE 文件')
  const nt = b.readUInt32LE(0x3c)
  if (b.readUInt32LE(nt) !== 0x4550) throw new Error('不是 PE 文件')
  const fh = nt + 4
  const opt = fh + 20
  const p = {
    nt, fh, opt,
    machine: b.readUInt16LE(fh),
    nsec: b.readUInt16LE(fh + 2),
    optSize: b.readUInt16LE(fh + 16),
    chars: b.readUInt16LE(fh + 18),
    magic: b.readUInt16LE(opt)
  }
  if (p.magic !== 0x20b && p.magic !== 0x10b) return p
  p.is64 = p.magic === 0x20b
  const dd = p.is64 ? 112 : 96
  Object.assign(p, {
    entry: b.readUInt32LE(opt + 16),
    imageBase: p.is64 ? b.readBigUInt64LE(opt + 24) : BigInt(b.readUInt32LE(opt + 28)),
    secAlign: b.readUInt32LE(opt + 32),
    fileAlign: b.readUInt32LE(opt + 36),
    sizeOfImage: b.readUInt32LE(opt + 56),
    sizeOfHeaders: b.readUInt32LE(opt + 60),
    dllChars: b.readUInt16LE(opt + 70),
    nDirs: b.readUInt32LE(opt + dd - 4)
  })
  p.dirs = []
  for (let i = 0; i < Math.min(16, p.nDirs); i++) p.dirs.push({ rva: b.readUInt32LE(opt + dd + i * 8), size: b.readUInt32LE(opt + dd + 4 + i * 8), o: opt + dd + i * 8 })
  p.secOff = opt + p.optSize
  p.secs = []
  for (let i = 0; i < p.nsec; i++) {
    const o = p.secOff + i * 40
    p.secs.push({ o, name: b.toString('latin1', o, o + 8).replace(/\0+$/, ''), vsize: b.readUInt32LE(o + 8), rva: b.readUInt32LE(o + 12), rawSize: b.readUInt32LE(o + 16), raw: b.readUInt32LE(o + 20), chars: b.readUInt32LE(o + 36) })
  }
  p.off = (rva) => {
    const s = p.secs.find((x) => rva >= x.rva && rva < x.rva + Math.max(x.vsize, x.rawSize))
    return s && rva - s.rva < s.rawSize ? rva - s.rva + s.raw : -1
  }
  return p
}

/** 加载阶段（入口之前）会被加载器读写的位置：[rva, len] 列表 */
function loaderTouched(b, p) {
  const out = []
  const add = (rva, len) => len > 0 && rva > 0 && out.push([rva, len])
  const va2rva = (va) => Number(BigInt(va) - p.imageBase)
  const PS = p.is64 ? 8 : 4
  const u64 = (rva) => (p.is64 ? b.readBigUInt64LE(p.off(rva)) : BigInt(b.readUInt32LE(p.off(rva))))
  const ORD = p.is64 ? 63n : 31n
  const u32 = (rva) => b.readUInt32LE(p.off(rva))
  const cstr = (rva) => {
    const o = p.off(rva)
    return o < 0 ? 0 : b.indexOf(0, o) - o + 1
  }
  // 1. 全部数据目录（安全目录是文件偏移，不算）
  p.dirs.forEach((d, i) => i !== 4 && add(d.rva, d.size))
  // 2. 基址重定位
  let relocs = []
  const rd = p.dirs[5]
  if (rd && rd.rva) {
    for (let o = 0; o < rd.size; ) {
      const page = u32(rd.rva + o)
      const sz = u32(rd.rva + o + 4)
      if (sz < 8) break
      for (let k = 8; k < sz; k += 2) {
        const e = b.readUInt16LE(p.off(rd.rva + o + k))
        const t = e >> 12
        if (t === 10) relocs.push([page + (e & 0xfff), 8])
        else if (t === 3) relocs.push([page + (e & 0xfff), 4])
      }
      o += sz
    }
  }
  out.push(...relocs)
  // 3. 导入：描述符、INT、IAT、名字
  const id = p.dirs[1]
  if (id && id.rva) {
    for (let o = id.rva; ; o += 20) {
      const oft = u32(o)
      const name = u32(o + 12)
      const ft = u32(o + 16)
      if (!oft && !name && !ft) break
      add(name, cstr(name))
      for (const t of [oft, ft].filter(Boolean)) {
        let n = 0
        for (; u64(t + n * PS) !== 0n; n++) {
          const v = u64(t + n * PS)
          if (t === oft && !(v >> ORD)) {
            const hn = Number(v & 0x7fffffffn)
            add(hn, 2 + cstr(hn + 2))
          }
        }
        add(t, (n + 1) * PS)
      }
    }
  }
  // 4. TLS：模板、索引、回调表
  const td = p.dirs[9]
  let tls = null
  if (td && td.rva) {
    const o = td.rva
    const start = va2rva(u64(o))
    const end = va2rva(u64(o + PS))
    const index = va2rva(u64(o + PS * 2))
    const cbs = u64(o + PS * 3)
    add(start, end - start)
    add(index, 4)
    tls = { dirRva: o, field: o + PS * 3, callbacks: [] }
    if (cbs) {
      const cr = va2rva(cbs)
      let n = 0
      for (; u64(cr + n * PS) !== 0n; n++) tls.callbacks.push(u64(cr + n * PS))
      add(cr, (n + 1) * PS)
    }
  }
  // 5. 加载配置：CFG 等表（加载器建立 CFG 位图时读取）、各函数指针
  const lc = p.dirs[10]
  let lcUnknown = false
  if (lc && lc.rva) {
    const size = u32(lc.rva)
    const fP = (off) => (off + PS <= size ? u64(lc.rva + off) : 0n)
    if (p.is64) {
      const flags = 0x94 <= size ? u32(lc.rva + 0x90) : 0
      const ent = 4 + ((flags >>> 28) & 0xf)
      for (const off of [0x58, 0x70, 0x78, 0xd0, 0xd8, 0xe8, 0x120, 0x128, 0x130, 0x140]) {
        const v = fP(off)
        if (v) add(va2rva(v), 8)
      }
      for (const [tOff, cOff] of [[0x80, 0x88], [0xa0, 0xa8], [0xb0, 0xb8], [0x110, 0x118]]) {
        const t = fP(tOff)
        const c = Number(fP(cOff))
        if (t && c) add(va2rva(t), c * ent)
      }
      // 动态值重定位表、易失元数据：结构不定，出现时不加密 .rdata
      if (fP(0xc0) || fP(0x108)) lcUnknown = true
    } else {
      // 32 位：SafeSEH 处理函数表（每项 4 字节 RVA）、CFG 表、各函数指针
      const flags = 0x5c <= size ? u32(lc.rva + 0x58) : 0
      const ent = 4 + ((flags >>> 28) & 0xf)
      for (const off of [0x3c, 0x48, 0x4c]) {
        const v = fP(off)
        if (v) add(va2rva(v), 4)
      }
      const seh = fP(0x40)
      const nseh = Number(fP(0x44))
      if (seh && nseh) add(va2rva(seh), nseh * 4)
      for (const [tOff, cOff] of [[0x50, 0x54], [0x68, 0x6c], [0x70, 0x74]]) {
        const t = fP(tOff)
        const c = Number(fP(cOff))
        if (t && c) add(va2rva(t), c * ent)
      }
      if (size > 0x78 && fP(0x78)) lcUnknown = true
    }
  }
  return { ranges: out, relocs, tls, lcUnknown }
}

/** 区间并集，按 rva 升序 */
function mergeRanges(rs) {
  const s = rs.filter(([, l]) => l > 0).sort((a, b) => a[0] - b[0])
  const out = []
  for (const [a, l] of s) {
    const last = out[out.length - 1]
    if (last && a <= last[0] + last[1]) last[1] = Math.max(last[1], a + l - last[0])
    else out.push([a, l])
  }
  return out
}

function chachaBlock(key, ctr) {
  const s = new Uint32Array(16)
  s.set([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574])
  for (let i = 0; i < 8; i++) s[4 + i] = key.readUInt32LE(i * 4)
  s[12] = ctr
  const x = Uint32Array.from(s)
  const R = (v, c) => ((v << c) | (v >>> (32 - c))) >>> 0
  const Q = (a, b, c, d) => {
    x[a] = (x[a] + x[b]) >>> 0; x[d] = R(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) >>> 0; x[b] = R(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) >>> 0; x[d] = R(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) >>> 0; x[b] = R(x[b] ^ x[c], 7)
  }
  for (let i = 0; i < 10; i++) {
    Q(0, 4, 8, 12); Q(1, 5, 9, 13); Q(2, 6, 10, 14); Q(3, 7, 11, 15)
    Q(0, 5, 10, 15); Q(1, 6, 11, 12); Q(2, 7, 8, 13); Q(3, 4, 9, 14)
  }
  const out = Buffer.alloc(64)
  for (let i = 0; i < 16; i++) out.writeUInt32LE((x[i] + s[i]) >>> 0, i * 4)
  return out
}

/** 对一个区段做与加载桩完全相同的异或（跳过表处不动） */
function xorRange(buf, fileOff, rva, size, ri, key, skips) {
  let si = 0
  let ks = null
  for (let pos = 0; pos < size; pos++) {
    if (pos === 0 || (pos & 63) === 0) ks = chachaBlock(key, ((pos >>> 6) + ri * 0x01000000) >>> 0)
    const a = rva + pos
    while (si < skips.length && skips[si][0] + skips[si][1] <= a) si++
    if (si < skips.length && a >= skips[si][0]) continue
    buf[fileOff + pos] ^= ks[pos & 63]
  }
}

function textHash(buf, fileOff, rva, size, skips) {
  const h = createHash('sha256')
  const t = Buffer.from(buf.subarray(fileOff, fileOff + size))
  for (const [a, l] of skips) for (let x = Math.max(a, rva); x < Math.min(a + l, rva + size); x++) t[x - rva] = 0
  return h.update(t).digest()
}

function peChecksum(b, ckOff) {
  let sum = 0
  for (let i = 0; i < b.length; i += 2) {
    if (i === ckOff || i === ckOff + 2) continue
    sum += i + 1 < b.length ? b.readUInt16LE(i) : b[i]
    sum = (sum & 0xffff) + Math.floor(sum / 0x10000)
  }
  sum = (sum & 0xffff) + (sum >>> 16)
  return (sum + b.length) >>> 0
}

/**
 * 加壳。opts：{ antiDebug, integrity, rdata（默认 true）}。返回 { buf, isDll, ranges, skips, warn[] } 或 { skip: 原因 }
 */
/**
 * PE 函数表：COFF 符号表（MinGW / clang 未去符号）+ 导出表 → 名字与 RVA；其余 .pdata 函数命名 sub_<虚拟地址>（IDA 习惯）；大小 = 到下一个已知函数起点
 * （已知起点还包括 .pdata 里非链式的 RUNTIME_FUNCTION），翻译时再按可达范围裁剪
 */
export function peFunctions(b, p) {
  const text = p.secs.find((s) => p.entry >= s.rva && p.entry < s.rva + s.vsize && s.chars & 0x20) || p.secs.find((s) => s.name === '.text')
  const res = new Map()
  if (!text) return res
  const tEnd = text.rva + Math.min(text.vsize || text.rawSize, text.rawSize)
  const named = []
  const symOff = b.readUInt32LE(p.fh + 8)
  const nsym = b.readUInt32LE(p.fh + 12)
  if (symOff && nsym && symOff + nsym * 18 <= b.length) {
    const strTab = symOff + nsym * 18
    const tIdx = p.secs.indexOf(text) + 1
    for (let i = 0; i < nsym; i++) {
      const o = symOff + i * 18
      const sec = b.readInt16LE(o + 12)
      const cls = b[o + 16]
      const aux = b[o + 17]
      if (sec === tIdx && (cls === 2 || cls === 3) && (b.readUInt16LE(o + 14) & 0x30) === 0x20) {
        const name = b.readUInt32LE(o) === 0 ? b.toString('latin1', strTab + b.readUInt32LE(o + 4), b.indexOf(0, strTab + b.readUInt32LE(o + 4))) : b.toString('latin1', o, o + 8).replace(/\0.*$/, '')
        named.push({ name, rva: text.rva + b.readUInt32LE(o + 8) })
      }
      i += aux
    }
  }
  const ed = p.dirs[0]
  if (ed && ed.rva && p.off(ed.rva) >= 0) {
    const e = p.off(ed.rva)
    const nNames = b.readUInt32LE(e + 24)
    const fTab = p.off(b.readUInt32LE(e + 28))
    const nTab = p.off(b.readUInt32LE(e + 32))
    const oTab = p.off(b.readUInt32LE(e + 36))
    for (let i = 0; i < nNames && nTab >= 0; i++) {
      const no = p.off(b.readUInt32LE(nTab + i * 4))
      const rva = b.readUInt32LE(fTab + b.readUInt16LE(oTab + i * 2) * 4)
      if (no >= 0 && rva >= text.rva && rva < tEnd) named.push({ name: b.toString('latin1', no, b.indexOf(0, no)), rva })
    }
  }
  const starts = new Set(named.map((x) => x.rva))
  const pd = p.dirs[3]
  if (pd && pd.rva && p.off(pd.rva) >= 0) {
    const o = p.off(pd.rva)
    for (let i = 0; i + 12 <= pd.size; i += 12) {
      const begin = b.readUInt32LE(o + i)
      const ui = p.off(b.readUInt32LE(o + i + 8) & ~1)
      const chained = ui >= 0 && (b[ui] >> 3) & 4
      if (!chained && begin >= text.rva && begin < tEnd) starts.add(begin)
    }
  }
  const sorted = [...starts, tEnd].sort((a, c) => a - c)
  // 没有名字的函数（.pdata 里的起点）按 IDA 习惯命名 sub_<虚拟地址>，便于按反编译工具里的地址选择
  const hasName = new Set(named.map((x) => x.rva))
  for (const rva of starts) if (!hasName.has(rva)) named.push({ name: 'sub_' + (p.imageBase + BigInt(rva)).toString(16).toUpperCase(), rva })
  for (const { name, rva } of named) {
    if (res.has(name)) continue
    const next = sorted.find((x) => x > rva) || tEnd
    res.set(name, { rva, size: next - rva, off: p.off(rva) })
  }
  return res
}

export function packPe(input, opts = {}) {
  const p = parsePe(input)
  const x64 = p.machine === 0x8664 && p.magic === 0x20b
  const x86 = p.machine === 0x14c && p.magic === 0x10b
  if (!x64 && !x86) return { skip: '只支持 x64 / x86 的 PE（ARM64 PE 暂不支持）' }
  const PS = x64 ? 8 : 4
  if (p.dirs[14]?.rva) return { skip: '.NET 程序集（托管代码）不适用原生加壳' }
  const warn = []
  const isDll = !!(p.chars & 0x2000)
  // 文件尾：证书（安全目录，文件偏移）之外还有附加数据（安装包自解压数据等）则不处理
  const sec = p.dirs[4]
  const rawEnd = Math.max(...p.secs.map((s) => s.raw + s.rawSize))
  const certStart = sec && sec.rva ? sec.rva : input.length
  if (Math.min(certStart, input.length) > rawEnd) return { skip: '文件尾有附加数据（如安装包载荷），加壳会破坏其偏移' }
  const buf = Buffer.from(input.subarray(0, rawEnd))
  if (sec && sec.rva) warn.push('原 Authenticode 签名已失效并移除，请加固后重新签名')
  // 新节表项空间
  const hdrEnd = p.secOff + (p.nsec + 1) * 40
  if (hdrEnd > p.sizeOfHeaders || hdrEnd > Math.min(...p.secs.map((s) => s.raw).filter(Boolean))) return { skip: '节表后没有空间增加新节' }
  const touched = loaderTouched(buf, p)
  // 加密区段：入口所在的代码节；.rdata（只读数据）除非加载配置里有结构不定的表
  const text = p.secs.find((s) => p.entry >= s.rva && p.entry < s.rva + s.vsize && s.chars & 0x20) || p.secs.find((s) => s.name === '.text')
  if (!text) return { skip: '找不到代码节' }
  const encSecs = [text]
  const rdata = p.secs.find((s) => s.name === '.rdata')
  if (opts.rdata !== false && rdata && rdata !== text) {
    if (touched.lcUnknown) warn.push('加载配置含动态值重定位 / 易失元数据，.rdata 不加密，只加密代码')
    else encSecs.push(rdata)
  }
  const ranges = encSecs.map((s) => ({ name: s.name, rva: s.rva, size: Math.min(s.vsize || s.rawSize, s.rawSize), raw: s.raw }))
  // x64 函数虚拟化（opts.vmp = 函数名 → 是否虚拟化）：函数内有基址重定位的跳过（64 位绝对地址立即数，ASLR 下会变）
  let vm = null
  if (opts.vmp && x64) {
    const relocSites = []
    if (p.dirs[5] && p.dirs[5].rva) {
      const ro = p.off(p.dirs[5].rva)
      for (let o = 0; o + 8 <= p.dirs[5].size;) {
        const page = buf.readUInt32LE(ro + o)
        const bs = buf.readUInt32LE(ro + o + 4)
        if (bs < 8) break
        for (let k = 8; k + 2 <= bs; k += 2) {
          const e = buf.readUInt16LE(ro + o + k)
          if (e >> 12) relocSites.push(page + (e & 0xfff))
        }
        o += bs
      }
    }
    const picked = []
    const skipped = []
    for (const [name, f] of peFunctions(buf, p)) {
      if (!opts.vmp(name)) continue
      if (f.size < 16 || f.off < 0) {
        skipped.push(`${name}：太短`)
        continue
      }
      const code = buf.subarray(f.off, f.off + f.size)
      const t = translateX64(code, f.rva, { trim: true })
      if (t.reason) skipped.push(`${name}：${t.reason}`)
      else if (relocSites.some((r) => r >= f.rva - 7 && r < f.rva + t.size)) skipped.push(`${name}：函数内有基址重定位`)
      else if (!redirectX64(code.subarray(0, t.size), f.rva, 0, { entry: 0 }, t.keep)) skipped.push(`${name}：太短`)
      else if (picked.some((x) => x.rva < f.rva + t.size && f.rva < x.rva + x.size)) skipped.push(`${name}：与已选函数重叠`)
      else picked.push({ name, rva: f.rva, off: f.off, size: t.size, ins: t.ins, keep: t.keep })
      if (picked.length >= (opts.vmpMax || 500)) break
    }
    vm = { picked, skipped }
  }
  // 新节布局：[加载桩][跳过表][新 TLS 回调表][新重定位][虚拟化函数表 + 指令]
  const stub = buildPeStub(x64 ? 'x64' : 'x86', !!vm?.picked.length)
  const newRvaPre = align(p.secs[p.secs.length - 1].rva + Math.max(p.secs[p.secs.length - 1].vsize, p.secs[p.secs.length - 1].rawSize), p.secAlign)
  if (vm?.picked.length) {
    vm.perm = makeX64Perm()
    vm.key = randomBytes(32)
    vm.picked.forEach((f, id) => redirectX64(buf.subarray(f.off, f.off + f.size), f.rva, id, { entry: newRvaPre + stub.vmEntry }, f.keep).copy(buf, f.off))
  }
  const last = p.secs[p.secs.length - 1]
  const newRva = align(last.rva + Math.max(last.vsize, last.rawSize), p.secAlign)
  const newRaw = align(buf.length, p.fileAlign)
  let tlsArr = null
  let relocData = null
  const touchedRanges = [...touched.ranges]
  // 跳过表与 TLS 新表位置要在写参数前确定
  const skipsAll = mergeRanges(touchedRanges)
  const skips = skipsAll.filter(([a, l]) => ranges.some((r) => a < r.rva + r.size && r.rva < a + l))
  let cur = align(stub.bin.length, 16)
  const skipRva = newRva + cur
  cur += skips.length * 8
  if (touched.tls && touched.tls.callbacks.length) {
    cur = align(cur, 8)
    tlsArr = { rva: newRva + cur, n: touched.tls.callbacks.length + 2 }
    cur += tlsArr.n * PS
  }
  const relocsPresent = p.dirs[5] && p.dirs[5].rva
  if (tlsArr && relocsPresent) {
    // 原重定位块 + 新 TLS 表各项（DIR64）
    cur = align(cur, 4)
    const old = buf.subarray(p.off(p.dirs[5].rva), p.off(p.dirs[5].rva) + p.dirs[5].size)
    const page = tlsArr.rva & ~0xfff
    const ents = []
    for (let i = 0; i < tlsArr.n - 1; i++) ents.push(((x64 ? 10 : 3) << 12) | ((tlsArr.rva + i * PS) - page))
    // 跨页时分块
    const blocks = []
    const byPage = new Map()
    for (let i = 0; i < tlsArr.n - 1; i++) {
      const r = tlsArr.rva + i * PS
      const pg = r & ~0xfff
      if (!byPage.has(pg)) byPage.set(pg, [])
      byPage.get(pg).push(((x64 ? 10 : 3) << 12) | (r - pg))
    }
    for (const [pg, es] of byPage) {
      if (es.length % 2) es.push(0)
      const blk = Buffer.alloc(8 + es.length * 2)
      blk.writeUInt32LE(pg, 0)
      blk.writeUInt32LE(blk.length, 4)
      es.forEach((e, i) => blk.writeUInt16LE(e, 8 + i * 2))
      blocks.push(blk)
    }
    void ents
    relocData = { rva: newRva + cur, data: Buffer.concat([old, ...blocks]) }
    cur += relocData.data.length
  }
  let vmTab = 0
  const vmBlobs = []
  if (vm?.picked.length) {
    cur = align(cur, 16)
    vmTab = cur
    cur += vm.picked.length * 24
    vm.picked.forEach((f, id) => {
      const code = encodeX64(f.ins, vm.perm)
      for (let o = 0; o < code.length; o += 64) {
        const ks = vmChacha(vm.key, ((o >>> 6) + id * 0x01000000) >>> 0)
        for (let k = 0; k < 64 && o + k < code.length; k++) code[o + k] ^= ks[k]
      }
      cur = align(cur, 16)
      vmBlobs.push([cur, code, f])
      cur += code.length
    })
  }
  const secSize = cur
  const seg = Buffer.alloc(align(secSize, p.fileAlign))
  stub.bin.copy(seg, 0)
  if (vm?.picked.length) {
    if (newRva !== newRvaPre) throw new Error('新节地址计算不一致')
    vmBlobs.forEach(([o, code, f], id) => {
      seg.writeBigUInt64LE(BigInt(f.rva), vmTab + id * 24)
      seg.writeBigUInt64LE(BigInt(newRva + o), vmTab + id * 24 + 8)
      seg.writeUInt32LE(f.ins.length, vmTab + id * 24 + 16)
      seg.writeUInt32LE(f.size, vmTab + id * 24 + 20)
      code.copy(seg, o)
    })
    const V = stub.vmp
    seg.writeUInt32LE(0x564d5053, V)
    seg.writeUInt32LE(vm.picked.length, V + 4)
    seg.writeBigUInt64LE(BigInt(newRva + V), V + 8)
    seg.writeBigUInt64LE(BigInt(newRva + vmTab), V + 16)
    vm.key.copy(seg, V + 24)
    vm.perm.dec.copy(seg, V + 56)
  }
  skips.forEach(([a, l], i) => {
    seg.writeUInt32LE(a, skipRva - newRva + i * 8)
    seg.writeUInt32LE(l, skipRva - newRva + i * 8 + 4)
  })
  const imageBase = p.imageBase
  if (tlsArr) {
    const o = tlsArr.rva - newRva
    const wP = (v, at) => (x64 ? seg.writeBigUInt64LE(v, at) : seg.writeUInt32LE(Number(v), at))
    wP(imageBase + BigInt(newRva + stub.tls), o)
    touched.tls.callbacks.forEach((v, i) => wP(v, o + PS + i * PS))
    // 末尾 0 已有
  }
  if (relocData) relocData.data.copy(seg, relocData.rva - newRva)
  // 密钥与加密
  const keymat = randomBytes(32)
  const key = createHash('sha256').update(keymat).digest()
  const tHash = textHash(buf, ranges[0].raw, ranges[0].rva, ranges[0].size, skips)
  ranges.forEach((r, i) => xorRange(buf, r.raw, r.rva, r.size, i, key, skips))
  // 已知密文片段：.text 里第一个不与跳过表重叠的 16 字节
  let canary = ranges[0].rva
  for (; canary + 16 <= ranges[0].rva + ranges[0].size; canary++) if (!skips.some(([a, l]) => a < canary + 16 && canary < a + l)) break
  // 参数
  const P = stub.params
  seg.writeUInt32LE(0x57424c53, P)
  seg.writeUInt32LE(ranges.length, P + 4)
  seg.writeUInt32LE(newRva + stub.entry, P + 8)
  seg.writeUInt32LE(p.entry, P + 12)
  seg.writeUInt32LE(isDll ? 1 : 0, P + 16)
  seg.writeUInt32LE((opts.antiDebug ? 2 : 0) | (opts.integrity ? 8 : 0), P + 20)
  ranges.forEach((r, i) => {
    seg.writeUInt32LE(r.rva, P + 24 + i * 8)
    seg.writeUInt32LE(r.size, P + 28 + i * 8)
  })
  seg.writeUInt32LE(skipRva, P + 88)
  seg.writeUInt32LE(skips.length, P + 92)
  seg.writeUInt32LE(canary, P + 96)
  keymat.copy(seg, P + 104)
  buf.copy(seg, P + 136, p.off(canary), p.off(canary) + 16)
  tHash.copy(seg, P + 152)
  // 拼装
  const out = Buffer.concat([buf, Buffer.alloc(newRaw - buf.length), seg])
  const so = p.secOff + p.nsec * 40
  out.fill(0, so, so + 40)
  out.write(opts.secName || '.slb', so, 'latin1')
  out.writeUInt32LE(secSize, so + 8)
  out.writeUInt32LE(newRva, so + 12)
  out.writeUInt32LE(seg.length, so + 16)
  out.writeUInt32LE(newRaw, so + 20)
  out.writeUInt32LE(0x60000020, so + 36) // CODE | EXECUTE | READ
  out.writeUInt16LE(p.nsec + 1, p.fh + 2)
  out.writeUInt32LE(newRva + stub.entry, p.opt + 16)
  out.writeUInt32LE(align(newRva + secSize, p.secAlign), p.opt + 56)
  // 安全目录清零（签名失效）；TLS 回调表、重定位目录指到新位置
  out.writeUInt32LE(0, p.dirs[4].o)
  out.writeUInt32LE(0, p.dirs[4].o + 4)
  if (tlsArr) {
    if (x64) out.writeBigUInt64LE(imageBase + BigInt(tlsArr.rva), p.off(touched.tls.field))
    else out.writeUInt32LE(Number(imageBase) + tlsArr.rva, p.off(touched.tls.field))
  }
  if (relocData) {
    out.writeUInt32LE(relocData.rva, p.dirs[5].o)
    out.writeUInt32LE(relocData.data.length, p.dirs[5].o + 4)
  }
  if (tlsArr && !relocsPresent && p.dllChars & 0x40) warn.push('没有重定位表却声明了 ASLR，新 TLS 回调表按固定基址写入')
  out.writeUInt32LE(peChecksum(out, p.opt + 64), p.opt + 64)
  return { buf: out, isDll, arch: x64 ? 'x64' : 'x86', tlsField: touched.tls?.field ?? -1, ranges: ranges.map(({ name, rva, size }) => ({ name, rva, size })), skips: skips.length, tlsHooked: !!tlsArr, warn, vm: vm ? { funcs: vm.picked.map((f) => f.name), patched: vm.picked.map((f) => ({ rva: f.rva, size: f.size })), insns: vm.picked.reduce((a, f) => a + f.ins.length, 0), skipped: vm.skipped } : null }
}

/** 静态复检：按产物自带参数还原加密区段（跳过表处原样），返回各区段明文与参数 */
export function unpackPeForVerify(out) {
  const p = parsePe(out)
  const s = p.secs[p.secs.length - 1]
  const seg = out.subarray(s.raw, s.raw + s.rawSize)
  const P = seg.indexOf(Buffer.from('SLBW', 'latin1'))
  if (P < 0) throw new Error('没有加载桩参数')
  const n = seg.readUInt32LE(P + 4)
  const skipRva = seg.readUInt32LE(P + 88)
  const ns = seg.readUInt32LE(P + 92)
  const skips = []
  for (let i = 0; i < ns; i++) skips.push([seg.readUInt32LE(skipRva - s.rva + i * 8), seg.readUInt32LE(skipRva - s.rva + i * 8 + 4)])
  const key = createHash('sha256').update(seg.subarray(P + 104, P + 136)).digest()
  const copy = Buffer.from(out)
  const ranges = []
  for (let i = 0; i < n; i++) {
    const rva = seg.readUInt32LE(P + 24 + i * 8)
    const size = seg.readUInt32LE(P + 28 + i * 8)
    const off = p.off(rva)
    xorRange(copy, off, rva, size, i, key, skips)
    ranges.push({ rva, size, plain: copy.subarray(off, off + size) })
  }
  return { entry: p.entry, newRva: s.rva, entryRva: seg.readUInt32LE(P + 8), oep: seg.readUInt32LE(P + 12), isDll: !!seg.readUInt32LE(P + 16), flags: seg.readUInt32LE(P + 20), skips, ranges, textHash: seg.subarray(P + 152, P + 184).toString('hex'), canaryOk: copy.subarray(p.off(seg.readUInt32LE(P + 96)), p.off(seg.readUInt32LE(P + 96)) + 16).compare(seg.subarray(P + 136, P + 152)) !== 0, hashOf: () => textHash(copy, p.off(ranges[0].rva), ranges[0].rva, ranges[0].size, skips).toString('hex') }
}

/** 桌面方向入口：Windows 原生程序加固（加壳 + 反调试 + 完整性），落盘前静态复检 */
export async function hardenPe(input, policy, opts = {}) {
  const { resolve, basename } = await import('path')
  const { log } = await import('../../core/util.mjs')
  const { writeReport } = await import('../../core/report.mjs')
  const { saveBuild } = await import('../../core/build-record.mjs')
  const t0 = Date.now()
  const P = policy.desktop?.native || {}
  input = resolve(input)
  const out = resolve(opts.out || input.replace(/(\.(exe|dll))?$/i, (m, e) => `-shield${e || ''}`))
  const buildId = newBuildId(randomBytes(2).toString('hex'))
  log.step(`Windows PE 加固 ${basename(input)}  build=${buildId}`)
  const src = readFileSync(input)
  const vpats = (P.vmp?.include || []).map((x) => new RegExp('^' + String(x).replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$'))
  const r = packPe(src, { antiDebug: P.antiDebug !== false, integrity: P.integrity !== false, rdata: P.encryptRdata !== false, vmp: vpats.length ? (fn) => vpats.some((g) => g.test(fn)) : null, vmpMax: P.vmp?.maxFunctions })
  if (r.skip) throw new Error(`无法加固：${r.skip}`)
  const findings = []
  const add = (level, id, msg) => findings.push({ level, id, msg })
  // 静态复检：还原结果必须与原文件一致（TLS 回调表地址字段是有意改写的，除外）
  const u = unpackPeForVerify(r.buf)
  const p0 = parsePe(src)
  const tlsField = r.tlsHooked ? r.tlsField : -1
  const PSZ = r.arch === 'x86' ? 4 : 8
  const same = u.ranges.every((x) => {
    const a = Buffer.from(src.subarray(p0.off(x.rva), p0.off(x.rva) + x.size))
    const b = Buffer.from(x.plain)
    if (tlsField >= x.rva && tlsField < x.rva + x.size) {
      a.fill(0, tlsField - x.rva, tlsField - x.rva + PSZ)
      b.fill(0, tlsField - x.rva, tlsField - x.rva + PSZ)
    }
    // 虚拟化函数的入口区是有意改写的（入口跳板 + 随机字节），除外
    for (const v of r.vm?.patched || []) {
      if (v.rva >= x.rva && v.rva < x.rva + x.size) {
        a.fill(0, v.rva - x.rva, v.rva - x.rva + v.size)
        b.fill(0, v.rva - x.rva, v.rva - x.rva + v.size)
      }
    }
    return a.equals(b)
  })
  const ok = same && u.hashOf() === u.textHash && u.oep === p0.entry && u.canaryOk
  add(ok ? 'ok' : 'error', 'verify', ok ? '静态复检：按产物参数还原的代码 / 常量与原文件一致，完整性哈希、原入口、已解密判定正确' : '静态复检失败')
  add('ok', 'pack', `代码加壳：${r.ranges.map((x) => `${x.name}（${(x.size / 1024).toFixed(1)} KB）`).join('、')} 已加密；加载阶段要读的 ${r.skips} 段结构（重定位、导入、加载配置 / CFG、TLS）保持明文；入口${r.tlsHooked ? '与 TLS 回调' : ''}接管到新节 .slb`)
  if (P.antiDebug !== false) add('ok', 'antidebug', '反调试：PEB BeingDebugged、堆调试标志，命中即终止')
  if (P.integrity !== false) add('ok', 'integrity', '完整性：解密后代码哈希与加固时比对，文件被改 / 打补丁即终止')
  if (r.vm?.funcs.length) add('ok', 'vmp', `函数虚拟化（x64）：${r.vm.funcs.length} 个函数（${r.vm.insns} 条指令）转成随机编码的虚拟指令，解释器编进 .slb`)
  for (const x of (r.vm?.skipped || []).slice(0, 8)) add('warn', 'vmp', `未虚拟化 ${x}`)
  if (vpats.length && r.arch !== 'x64') add('warn', 'vmp', '函数虚拟化只支持 x64 PE，本文件未虚拟化')
  if (vpats.length && r.arch === 'x64' && !r.vm?.funcs.length && !r.vm?.skipped.length) add('warn', 'vmp', '没有找到匹配的函数名（PE 只有导出表 / 未去除的 COFF 符号表里的函数可按名字选择）')
  for (const w of r.warn) add('warn', 'pe', w)
  const errors = findings.filter((x) => x.level === 'error').length
  if (!errors) writeFileSync(out, r.buf)
  const rec = { buildId, platform: 'desktop-pe', createdAt: new Date().toISOString(), app: { name: basename(input), version: '' }, output: out, expect: {}, secrets: {}, platforms: {} }
  saveBuild(rec)
  for (const x of findings) log[x.level === 'error' ? 'bad' : x.level === 'warn' ? 'warn' : 'ok'](x.msg)
  log.info(`报告：${writeReport({ kind: 'desktop-pe', version: '1.0.0', buildId, createdAt: rec.createdAt, target: basename(input), ok: !errors, errors, warns: findings.filter((x) => x.level === 'warn').length, ms: Date.now() - t0, sizeDelta: r.buf.length - src.length, findings })}`)
  if (errors) throw new Error('PE 加固复检失败，未输出')
  log.ok(`输出 ${out}（${r.isDll ? 'DLL' : 'EXE'}，${(src.length / 1024).toFixed(0)} KB → ${(r.buf.length / 1024).toFixed(0)} KB）`)
  return rec
}
