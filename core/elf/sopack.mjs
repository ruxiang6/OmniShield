// 安卓应用自带 SO 加壳（BK-008 / BK-010 / BK-011 / BK-013，不需要源码）：
//   · 加密：.text / .rodata（ChaCha20，密钥 = SHA-256(随机材料 ‖ 包名)）——拿到 .so 文件也看不到代码和常量字符串
//   · 注入：新增一个可执行段放加载桩（sostub.c，独立环境、位置无关），把 .dynamic 复制进新段并加一条 DT_INIT 指向加载桩，
//           PT_DYNAMIC 指过去（占用原 PT_NOTE 的程序头）。动态链接器先执行 DT_INIT（加载桩），再执行 INIT_ARRAY，
//           不依赖重定位格式（RELA / REL / RELR / 压缩重定位都适用）
//   · 防盗用：加载桩核对进程名 = 本应用包名，并且密钥依赖包名；拷到别的应用里加载即终止 / 解不出代码
//   · 防 Hook：返回解密后代码的 SHA-256，运行时由原生核心定期比对（被 inline hook / 打补丁即命中）
import { execFileSync } from 'child_process'
import { createHash, randomBytes } from 'crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'
import { SHIELD_DIR, CACHE_DIR } from '../util.mjs'
import { ABIS, lldPath } from '../toolchain.mjs'
import { encodeIns, funcSymbols, makeVmPerm, redirect, translateA64 } from './sovmp.mjs'
import { translateX64, makeX64Perm, encodeX64, redirectX64 } from '../x64vm.mjs'
import { elfSymbols } from '../cli.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const MACHINE = { 183: 'arm64-v8a', 40: 'armeabi-v7a', 62: 'x86_64', 3: 'x86' }

/** 编译加载桩为平坦二进制（按源码哈希缓存）：返回 { bin, entry, params } */
export function buildStub(abi, withVm = false) {
  const src = join(HERE, 'stub', 'sostub.c')
  const vsrc = join(HERE, 'stub', abi === 'x86_64' ? 'sovm_x64.c' : 'sovm.c')
  const h = createHash('sha256').update(readFileSync(src)).update(readFileSync(join(HERE, '..', 'native', 'crypto.h'))).update(abi).update(withVm ? readFileSync(vsrc) : '').digest('hex').slice(0, 12) + (withVm ? '-vm' : '')
  const dir = join(CACHE_DIR, `sostub-${h}`)
  const bin = join(dir, 'stub.bin')
  const meta = join(dir, 'stub.json')
  if (!existsSync(bin) || !existsSync(meta)) {
    mkdirSync(dir, { recursive: true })
    const A = ABIS[abi]
    const lld = lldPath()
    const res = execFileSync('clang', ['-print-resource-dir'], { encoding: 'utf8' }).trim()
    const obj = join(dir, 'stub.o')
    execFileSync('clang', ['-target', A.triple, ...A.flags, '-std=c11', '-O2', '-fPIC', '-ffreestanding', '-fno-stack-protector', '-fvisibility=hidden', '-fno-jump-tables', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-fno-builtin', '-w', '-nostdinc', '-isystem', `${res}/include`, '-c', src, '-o', obj], { stdio: 'pipe' })
    const objs = [obj]
    if (withVm) {
      // SO 虚拟化解释器（只有 arm64）：同一个平坦映像
      const vobj = join(dir, 'sovm.o')
      execFileSync('clang', ['-target', A.triple, ...A.flags, ...(abi === 'x86_64' ? ['-mno-red-zone'] : []), '-std=c11', '-O2', '-fPIC', '-ffreestanding', '-fno-stack-protector', '-fvisibility=hidden', '-fno-jump-tables', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-fno-math-errno', '-w', '-nostdinc', '-isystem', `${res}/include`, '-c', vsrc, '-o', vobj], { stdio: 'pipe' })
      objs.push(vobj)
    }
    // 链接脚本：入口函数放最前，所有内容合成一个从 0 开始的平坦映像（只有 PC 相对引用，没有需要动态重定位的地址）
    const ld = join(dir, 'stub.ld')
    writeFileSync(ld, `SECTIONS { . = 0; .all : { *(.text.entry) *(.text*) *(.rodata*) *(.got*) *(.data.params) *(.data.vmp) *(.data*) *(.bss*) *(COMMON) } /DISCARD/ : { *(.comment) *(.note*) *(.ARM.exidx*) *(.eh_frame*) } }\n`)
    const elf = join(dir, 'stub.elf')
    execFileSync(lld, ['-flavor', 'gnu', '-static', '--no-dynamic-linker', '-T', ld, '-e', 'slb_entry', '-o', elf, ...objs], { stdio: 'pipe' })
    execFileSync(lld, ['-flavor', 'gnu', '-static', '--no-dynamic-linker', '-T', ld, '-e', 'slb_entry', '--oformat', 'binary', '-o', bin, ...objs], { stdio: 'pipe' })
    const syms = elfSymbols(elf)
    const sym = (n) => syms[n]
    // 不能有残留的动态重定位
    writeFileSync(meta, JSON.stringify({ entry: sym('slb_entry'), params: sym('slb_params'), exec: sym('slb_exec') || 0, ...(withVm ? { vmEntry: sym('slb_vm_entry'), vmp: sym('slb_vmp') } : {}) }))
  }
  return { bin: readFileSync(bin), ...JSON.parse(readFileSync(meta, 'utf8')) }
}

/** 解析 ELF（小端，32 / 64 位） */
export function parse(b) {
  if (b.readUInt32BE(0) !== 0x7f454c46) throw new Error('不是 ELF')
  const is64 = b[4] === 2
  const U = (o) => (is64 ? Number(b.readBigUInt64LE(o)) : b.readUInt32LE(o))
  const e = { is64, machine: b.readUInt16LE(18), phoff: U(is64 ? 32 : 28), shoff: U(is64 ? 40 : 32), phentsize: b.readUInt16LE(is64 ? 54 : 42), phnum: b.readUInt16LE(is64 ? 56 : 44), shentsize: b.readUInt16LE(is64 ? 58 : 46), shnum: b.readUInt16LE(is64 ? 60 : 48), shstrndx: b.readUInt16LE(is64 ? 62 : 50) }
  e.ph = []
  for (let i = 0; i < e.phnum; i++) {
    const o = e.phoff + i * e.phentsize
    e.ph.push(is64 ? { o, type: b.readUInt32LE(o), flags: b.readUInt32LE(o + 4), offset: U(o + 8), vaddr: U(o + 16), filesz: U(o + 32), memsz: U(o + 40), align: U(o + 48) } : { o, type: b.readUInt32LE(o), offset: U(o + 4), vaddr: U(o + 8), filesz: U(o + 16), memsz: U(o + 20), flags: b.readUInt32LE(o + 24), align: U(o + 28) })
  }
  e.sh = []
  for (let i = 0; i < e.shnum && e.shoff; i++) {
    const o = e.shoff + i * e.shentsize
    e.sh.push(is64 ? { name: b.readUInt32LE(o), type: b.readUInt32LE(o + 4), flags: U(o + 8), addr: U(o + 16), offset: U(o + 24), size: U(o + 32), link: b.readUInt32LE(o + 40) } : { name: b.readUInt32LE(o), type: b.readUInt32LE(o + 4), flags: b.readUInt32LE(o + 8), addr: b.readUInt32LE(o + 12), offset: b.readUInt32LE(o + 16), size: b.readUInt32LE(o + 20), link: b.readUInt32LE(o + 24) })
  }
  const str = e.sh[e.shstrndx]
  for (const s of e.sh) s.n = str ? b.toString('latin1', str.offset + s.name, b.indexOf(0, str.offset + s.name)) : ''
  return e
}

/**
 * 加壳一个 SO。pkg = 应用包名。不适合的（无节头、有 TEXTREL、无 PT_NOTE 可占用、非已知架构）返回 { skip: 原因 }
 * 返回 { buf, abi, hash: 解密后代码的 SHA-256（hex）, ranges }
 */
export function packSo(buf, pkg, opts = {}) {
  // opts.vmp：函数名 → 是否虚拟化（只对 arm64 生效）
  const e = parse(buf)
  const abi = MACHINE[e.machine]
  if (!abi) return { skip: `不支持的架构 ${e.machine}` }
  if (!e.sh.length) return { skip: '没有节头（已被 strip 节头）' }
  const dynPh = e.ph.find((p) => p.type === 2)
  // 可执行程序（ET_EXEC，或带 PT_INTERP 的 PIE）：改入口点进加载桩；共享库：加 DT_INIT
  const etype = buf.readUInt16LE(16)
  let exec = opts.exec ?? (etype === 2 || (etype === 3 && e.ph.some((p) => p.type === 3)))
  if (!dynPh && !exec) return { skip: '没有 PT_DYNAMIC' }
  const note = e.ph.find((p) => p.type === 4)
  if (!note) return { skip: '没有可占用的 PT_NOTE' }
  const DS = e.is64 ? 16 : 8
  const dyn = []
  for (let o = dynPh ? dynPh.offset : 0; dynPh && o < dynPh.offset + dynPh.filesz; o += DS) {
    const tag = e.is64 ? Number(buf.readBigInt64LE(o)) : buf.readInt32LE(o)
    const val = e.is64 ? Number(buf.readBigUInt64LE(o + 8)) : buf.readUInt32LE(o + 4)
    dyn.push([tag, val])
    if (tag === 0) break
  }
  const has = (t) => dyn.find(([x]) => x === t)
  // 静态 PIE（ET_DYN、无 PT_INTERP、无 DT_SONAME、有入口）也按可执行程序处理
  if (opts.exec === undefined && !exec && etype === 3 && !has(14) && (e.is64 ? Number(buf.readBigUInt64LE(24)) : buf.readUInt32LE(24))) exec = !!opts.desktop
  if (has(22) || (has(30) && (has(30)[1] & 4))) return { skip: '含 TEXTREL（代码段有重定位）' }
  // 加密范围：.text（可执行代码）与 .rodata（常量、字符串）；都不在动态链接阶段被读取
  const ranges = e.sh.filter((s) => (s.n === '.text' || s.n === '.rodata') && s.size > 0 && s.type === 1).map((s) => ({ vaddr: s.addr, offset: s.offset, size: s.size, n: s.n }))
  if (!ranges.find((r) => r.n === '.text')) return { skip: '没有 .text 节' }
  // .rodata 若与 .dynstr 等动态链接用到的数据重叠（不应出现）则只加密 .text
  const dynUse = e.sh.filter((s) => ['.dynsym', '.dynstr', '.gnu.hash', '.hash', '.rela.dyn', '.rel.dyn', '.rela.plt', '.rel.plt', '.relr.dyn', '.gnu.version', '.gnu.version_r', '.gnu.version_d', '.dynamic', '.init_array', '.fini_array'].includes(s.n))
  // .text 排第一：加载桩按第一段做完整性哈希
  // opts.noEncrypt：只做虚拟化、不加密（鸿蒙：代码签名禁止运行时改写代码页，加载桩不解密、不写 /proc/self/mem）
  const enc = opts.noEncrypt ? [] : ranges.filter((r) => !dynUse.some((d) => r.vaddr < d.addr + d.size && d.addr < r.vaddr + r.size)).sort((a, b) => (a.n === '.text' ? -1 : 0) - (b.n === '.text' ? -1 : 0))
  if (exec && !['arm64-v8a', 'x86_64'].includes(abi)) return { skip: '可执行程序入口模式只支持 x86_64 / arm64' }
  // 新段：放在所有段之后，按页对齐（与原有段的最大对齐一致）
  const align = Math.max(0x1000, ...e.ph.filter((p) => p.type === 1).map((p) => p.align))
  const end = Math.max(...e.ph.filter((p) => p.type === 1).map((p) => p.vaddr + p.memsz))
  const segVaddr = Math.ceil(end / align) * align
  const segOff = Math.ceil(buf.length / align) * align
  // SO 虚拟化（BK-012，arm64）：选中函数翻译成虚拟指令，入口改成跳解释器
  let vm = null
  // x86_64：桌面 Linux（opts.desktop）启用；安卓 x86_64 暂不启用（未在 x86_64 设备实测）
  const x64 = abi === 'x86_64'
  if (opts.vmp && (abi === 'arm64-v8a' || (x64 && opts.desktop))) {
    const text = e.sh.find((s) => s.n === '.text')
    const seen = new Set()
    const picked = []
    const skipped = []
    for (const [name, f] of funcSymbols(buf, e)) {
      if (!opts.vmp(name) || seen.has(f.vaddr)) continue
      if (f.vaddr < text.addr || f.vaddr + f.size > text.addr + text.size || (!x64 && f.vaddr % 4) || f.size < (x64 ? 16 : 20)) {
        skipped.push(`${name}：不在 .text 或太短`)
        continue
      }
      seen.add(f.vaddr)
      const off = f.vaddr - text.addr + text.offset
      const t = x64 ? translateX64(buf.subarray(off, off + f.size), f.vaddr) : translateA64(buf.subarray(off, off + f.size), f.vaddr)
      if (t.reason) skipped.push(`${name}：${t.reason}`)
      else if (x64 && !redirectX64(buf.subarray(off, off + f.size), f.vaddr, 0, { entry: 0 }, t.keep)) skipped.push(`${name}：太短`)
      else picked.push({ name, ...f, off, ins: t.ins, keep: t.keep })
      if (picked.length >= (opts.vmpMax || 500)) break
    }
    if (picked.length) vm = { picked, skipped, perm: x64 ? makeX64Perm() : makeVmPerm(), key: randomBytes(32) }
    else if (skipped.length) vm = { picked, skipped }
  }
  const stub = buildStub(abi, !!vm?.picked.length)
  if (vm?.picked.length) {
    buf = Buffer.from(buf)
    vm.picked.forEach((f, id) => (x64 ? redirectX64(buf.subarray(f.off, f.off + f.size), f.vaddr, id, { entry: segVaddr + stub.vmEntry }, f.keep) : redirect(f.vaddr, f.size, id, segVaddr + stub.vmEntry)).copy(buf, f.off))
  }
  const hash = createHash('sha256')
  for (const r of enc.filter((x) => x.n === '.text')) hash.update(buf.subarray(r.offset, r.offset + r.size))
  // 新段内容：[加载桩][对齐][新的 .dynamic]
  const stubLen = stub.bin.length
  const dynOffInSeg = Math.ceil(stubLen / 16) * 16
  if (exec && !stub.exec) return { skip: '加载桩缺少可执行程序入口' }
  const newDyn = exec ? [] : [[12, segVaddr + stub.entry], ...dyn.filter(([t]) => t !== 12 && t !== 0), [0, 0]]
  const origInit = (has(12) || [0, 0])[1]
  let seg = Buffer.alloc(dynOffInSeg + newDyn.length * DS)
  stub.bin.copy(seg, 0)
  if (vm?.picked.length) {
    // 函数表 + 加密的虚拟指令，接在 .dynamic 副本之后
    const tabOff = Math.ceil(seg.length / 16) * 16
    let codeOff = tabOff + vm.picked.length * 24
    const tab = Buffer.alloc(vm.picked.length * 24)
    const blobs = []
    vm.picked.forEach((f, id) => {
      const code = x64 ? encodeX64(f.ins, vm.perm) : encodeIns(f.ins, vm.perm)
      for (let off = 0; off < code.length; off += 64) {
        const ks = chachaBlock(vm.key, ((off >>> 6) + id * 0x01000000) >>> 0)
        for (let k = 0; k < 64 && off + k < code.length; k++) code[off + k] ^= ks[k]
      }
      codeOff = Math.ceil(codeOff / 16) * 16
      tab.writeBigUInt64LE(BigInt(f.vaddr), id * 24)
      tab.writeBigUInt64LE(BigInt(segVaddr + codeOff), id * 24 + 8)
      tab.writeUInt32LE(f.ins.length, id * 24 + 16)
      tab.writeUInt32LE(f.size, id * 24 + 20)
      blobs.push([codeOff, code])
      codeOff += code.length
    })
    const grown = Buffer.alloc(codeOff)
    seg.copy(grown, 0)
    tab.copy(grown, tabOff)
    for (const [o, c] of blobs) c.copy(grown, o)
    const V = stub.vmp
    grown.writeUInt32LE(0x564d5053, V)
    grown.writeUInt32LE(vm.picked.length, V + 4)
    grown.writeBigUInt64LE(BigInt(segVaddr + V), V + 8)
    grown.writeBigUInt64LE(BigInt(segVaddr + tabOff), V + 16)
    vm.key.copy(grown, V + 24)
    vm.perm.dec.copy(grown, V + 56)
    seg = grown
  }
  newDyn.forEach(([t, v], i) => {
    const o = dynOffInSeg + i * DS
    if (e.is64) {
      seg.writeBigInt64LE(BigInt(t), o)
      seg.writeBigUInt64LE(BigInt(v), o + 8)
    } else {
      seg.writeInt32LE(t, o)
      seg.writeUInt32LE(v >>> 0, o + 4)
    }
  })
  // 参数：入口地址、原 DT_INIT、加密区段、密钥材料、包名
  const keymat = randomBytes(32)
  const P = stub.params
  const w64 = (o, v) => seg.writeBigUInt64LE(BigInt(v), P + o)
  seg.writeUInt32LE(0x534c4250, P)
  seg.writeUInt32LE(enc.length, P + 4)
  w64(8, segVaddr + stub.entry)
  w64(16, exec ? 0 : origInit)
  enc.forEach((r, i) => {
    w64(24 + i * 16, r.vaddr)
    w64(32 + i * 16, r.size)
  })
  keymat.copy(seg, P + 24 + 8 * 16)
  const pb = Buffer.from(pkg || '')
  pb.copy(seg, P + 24 + 8 * 16 + 32)
  seg.writeUInt32LE(pb.length, P + 24 + 8 * 16 + 32 + 128)
  const flags = (opts.exitOnMismatch === false || !pkg ? 0 : 1) | (opts.antiDebug ? 2 : 0) | (exec ? 4 : 0) | (opts.integrity ? 8 : 0)
  seg.writeUInt32LE(flags, P + 24 + 8 * 16 + 32 + 128 + 4)
  // 可执行程序原入口、解密后 .text 的哈希（完整性）
  const origEntry = e.is64 ? Number(buf.readBigUInt64LE(24)) : buf.readUInt32LE(24)
  w64(320, exec ? origEntry : 0)
  const t0 = enc[0]
  if (t0) createHash('sha256').update(buf.subarray(t0.offset, t0.offset + t0.size)).digest().copy(seg, P + 328)
  // 加密
  // 末尾补 16 字节：Android 6 链接器判断「段超出文件末尾」用的是 >=，段恰好结束在文件末尾也会被拒（invalid ELF file）
  const out = Buffer.concat([buf, Buffer.alloc(segOff - buf.length), seg, Buffer.alloc(16)])
  const key = createHash('sha256').update(keymat).update(pb).digest()
  enc.forEach((r, ri) => {
    for (let off = 0; off < r.size; off += 64) {
      const ks = chachaBlock(key, ((off >>> 6) + ri * 0x01000000) >>> 0)
      for (let k = 0; k < 64 && off + k < r.size; k++) out[r.offset + off + k] ^= ks[k]
    }
  })
  // 程序头：PT_NOTE → PT_LOAD（R+X）；PT_DYNAMIC → 新段里的 .dynamic
  const setPh = (p, f) => {
    const o = p.o
    if (e.is64) {
      out.writeUInt32LE(f.type, o)
      out.writeUInt32LE(f.flags, o + 4)
      out.writeBigUInt64LE(BigInt(f.offset), o + 8)
      out.writeBigUInt64LE(BigInt(f.vaddr), o + 16)
      out.writeBigUInt64LE(BigInt(f.vaddr), o + 24)
      out.writeBigUInt64LE(BigInt(f.filesz), o + 32)
      out.writeBigUInt64LE(BigInt(f.memsz), o + 40)
      out.writeBigUInt64LE(BigInt(f.align), o + 48)
    } else {
      out.writeUInt32LE(f.type, o)
      out.writeUInt32LE(f.offset, o + 4)
      out.writeUInt32LE(f.vaddr, o + 8)
      out.writeUInt32LE(f.vaddr, o + 12)
      out.writeUInt32LE(f.filesz, o + 16)
      out.writeUInt32LE(f.memsz, o + 20)
      out.writeUInt32LE(f.flags, o + 24)
      out.writeUInt32LE(f.align, o + 28)
    }
  }
  // 程序头表要求 PT_LOAD 按地址升序：新段地址最大，把占用的 PT_NOTE 表项与最后一个 PT_LOAD 之后的位置交换
  const loads = e.ph.filter((p) => p.type === 1)
  const lastLoad = loads[loads.length - 1]
  const notes = e.ph.indexOf(note)
  const after = e.ph.indexOf(lastLoad)
  // 把 [lastLoad 之后 .. note] 之间的表项整体后移一格，新 LOAD 放在 lastLoad 后面
  if (notes > after + 1) {
    for (let i = notes; i > after + 1; i--) {
      const src = e.ph[i - 1]
      out.copy(out, e.ph[i].o, src.o, src.o + e.phentsize)
    }
  }
  const slot = notes > after ? e.ph[after + 1] : note
  if (notes < after) return { skip: 'PT_NOTE 位于 PT_LOAD 之前，无法保持段顺序' }
  setPh(slot, { type: 1, flags: 5, offset: segOff, vaddr: segVaddr, filesz: seg.length, memsz: seg.length, align })
  if (exec) {
    // 入口点改到加载桩的跳板；.dynamic 不动
    if (e.is64) out.writeBigUInt64LE(BigInt(segVaddr + stub.exec), 24)
    else out.writeUInt32LE(segVaddr + stub.exec, 24)
    return { buf: out, abi, exec: true, hash: hash.digest('hex'), ranges: enc.map((r) => ({ n: r.n, vaddr: r.vaddr, size: r.size })), vm: vm ? { funcs: vm.picked.map((f) => f.name), insns: vm.picked.reduce((a, f) => a + f.ins.length, 0), skipped: vm.skipped } : null }
  }
  // 重新定位 PT_DYNAMIC（表项可能已后移）
  const dynIdx = e.ph.indexOf(dynPh)
  const dynNow = dynIdx > after && dynIdx < notes ? e.ph[dynIdx + 1] : dynPh
  setPh(dynNow, { type: 2, flags: 4, offset: segOff + dynOffInSeg, vaddr: segVaddr + dynOffInSeg, filesz: newDyn.length * DS, memsz: newDyn.length * DS, align: e.is64 ? 8 : 4 })
  // 节头里的 .dynamic 也指向新位置（readelf / objdump 等工具与程序头一致）
  const ds = e.sh.findIndex((x) => x.type === 6)
  if (ds >= 0) {
    const o = e.shoff + ds * e.shentsize
    if (e.is64) {
      out.writeBigUInt64LE(BigInt(segVaddr + dynOffInSeg), o + 16)
      out.writeBigUInt64LE(BigInt(segOff + dynOffInSeg), o + 24)
      out.writeBigUInt64LE(BigInt(newDyn.length * DS), o + 32)
    } else {
      out.writeUInt32LE(segVaddr + dynOffInSeg, o + 12)
      out.writeUInt32LE(segOff + dynOffInSeg, o + 16)
      out.writeUInt32LE(newDyn.length * DS, o + 20)
    }
  }
  return { buf: out, abi, hash: hash.digest('hex'), ranges: enc.map((r) => ({ n: r.n, vaddr: r.vaddr, size: r.size })), keyNote: 'pkg-bound', vm: vm ? { funcs: vm.picked.map((f) => f.name), insns: vm.picked.reduce((a, f) => a + f.ins.length, 0), skipped: vm.skipped } : null }
}

/**
 * 校验用（静态，不运行）：按加固产物自带的参数还原加密区段，返回 { entry, flags, origEntry, ranges: [{vaddr, size, plain}] }。
 * 只适用于未绑定包名的产物（桌面端）；绑定包名的产物需要传 pkg
 */
export function unpackForVerify(out, pkg = '') {
  const e = parse(out)
  const seg = e.ph.filter((p) => p.type === 1).sort((a, b) => b.vaddr - a.vaddr)[0]
  const b = out.subarray(seg.offset, seg.offset + seg.filesz)
  const P = b.indexOf(Buffer.from([0x50, 0x42, 0x4c, 0x53]))
  if (P < 0) throw new Error('没有加载桩参数')
  const n = b.readUInt32LE(P + 4)
  const keymat = b.subarray(P + 152, P + 184)
  const key = createHash('sha256').update(keymat).update(Buffer.from(pkg)).digest()
  const ranges = []
  for (let r = 0; r < n; r++) {
    const vaddr = Number(b.readBigUInt64LE(P + 24 + r * 16))
    const size = Number(b.readBigUInt64LE(P + 32 + r * 16))
    const ph = e.ph.find((p) => p.type === 1 && vaddr >= p.vaddr && vaddr < p.vaddr + p.filesz)
    const off = vaddr - ph.vaddr + ph.offset
    const plain = Buffer.from(out.subarray(off, off + size))
    for (let o = 0; o < size; o += 64) {
      const ks = chachaBlock(key, ((o >>> 6) + r * 0x01000000) >>> 0)
      for (let k = 0; k < 64 && o + k < size; k++) plain[o + k] ^= ks[k]
    }
    ranges.push({ vaddr, size, plain })
  }
  const entry = e.is64 ? Number(out.readBigUInt64LE(24)) : out.readUInt32LE(24)
  return { entry, segVaddr: seg.vaddr, flags: b.readUInt32LE(P + 316), origEntry: Number(b.readBigUInt64LE(P + 320)), textHash: b.subarray(P + 328, P + 360).toString('hex'), ranges }
}

export function chachaBlock(key, ctr) {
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
