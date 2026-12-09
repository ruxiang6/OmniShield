// 公共：x86_64 函数虚拟化翻译器（Linux ELF / Windows PE / macOS Mach-O 共用；解释器 elf/stub/sovm_x64.c）
//   · 逐条预解码：一条机器码 = 一条 32 字节虚拟指令（操作数形式、寄存器、内存寻址、立即数），运算由解释器用宿主同名指令完成
//   · 支持：通用整数指令（含 lock 原子操作、字符串指令、位操作）、分支 / 调用 / 跳转表、fs / gs 段访问、SSE / SSE2 / SSE3 /
//          SSSE3 / SSE4.1 常用指令
//   · 不支持（整个函数跳过、保持原样）：AVX（VEX / EVEX）、x87、MMX、系统指令（syscall / cpuid / rdtsc 等）、32 位寻址
//   · 函数末尾的跳转表 / 填充（无法解码、且直接控制流到不了）截掉
import { readFileSync } from 'fs'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'
import { randomBytes } from 'crypto'

const SRC = join(dirname(fileURLToPath(import.meta.url)), 'elf', 'stub', 'sovm_x64.c')
let META = null
function meta() {
  if (META) return META
  const s = readFileSync(SRC, 'utf8')
  const ops = /enum \{\s*(X_[^}]*)\}/.exec(s)[1].split(',').map((x) => x.trim()).filter((x) => x && x !== 'X__COUNT').map((x) => x.replace(/^X_/, ''))
  const list = (name) => [...new RegExp(`#define ${name}\\(X\\)([\\s\\S]*?)\\n\\n`).exec(s)[1].matchAll(/X\((\w+)\)/g)].map((m) => m[1])
  const sse = {}
  ;[...list('SSE_RR'), ...list('SSE_SP')].forEach((n, i) => (sse[n] = i))
  META = { ops, sse }
  return META
}
export const x64Ops = () => meta().ops

const M_MEM = 1
const M_DIR = 2
const M_IMM = 4
const M_LOCK = 8
const M_REP = 64
const M_REPNE = 128
const B_NONE = 16
const B_RIP = 17
const R_HI8 = 20

// SSE 映射：键 = `${前缀}${操作码}`（前缀 '' / 66 / F3 / F2；0F38 → 'a'，0F3A → 'b'），值 = [助记符或特殊名, 内存宽度]
const PS = (n, w = 16) => ({ '': [n + 'ps', w], 66: [n + 'pd', w], F3: [n + 'ss', 4], F2: [n + 'sd', 8] })
const SSE1 = {
  0x51: PS('sqrt'), 0x58: PS('add'), 0x59: PS('mul'), 0x5c: PS('sub'), 0x5d: PS('min'), 0x5e: PS('div'), 0x5f: PS('max'),
  0x52: { '': ['rsqrtps', 16], F3: ['rsqrtss', 4] }, 0x53: { '': ['rcpps', 16], F3: ['rcpss', 4] },
  0x54: { '': ['andps', 16], 66: ['andpd', 16] }, 0x55: { '': ['andnps', 16], 66: ['andnpd', 16] }, 0x56: { '': ['orps', 16], 66: ['orpd', 16] }, 0x57: { '': ['xorps', 16], 66: ['xorpd', 16] },
  0x14: { '': ['unpcklps', 16], 66: ['unpcklpd', 16] }, 0x15: { '': ['unpckhps', 16], 66: ['unpckhpd', 16] },
  0x5a: { '': ['cvtps2pd', 8], 66: ['cvtpd2ps', 16], F3: ['cvtss2sd', 4], F2: ['cvtsd2ss', 8] },
  0x5b: { '': ['cvtdq2ps', 16], 66: ['cvtps2dq', 16], F3: ['cvttps2dq', 16] },
  0xe6: { 66: ['cvttpd2dq', 16], F3: ['cvtdq2pd', 8], F2: ['cvtpd2dq', 16] },
  0x7c: { 66: ['haddpd', 16], F2: ['haddps', 16] }, 0x7d: { 66: ['hsubpd', 16], F2: ['hsubps', 16] }, 0xd0: { 66: ['addsubpd', 16], F2: ['addsubps', 16] },
  0x10: { '': ['MOV128', 16], 66: ['MOV128', 16], F3: ['MOVS', 4], F2: ['MOVS', 8] },
  0x11: { '': ['ST128', 16], 66: ['ST128', 16], F3: ['MOVS_ST', 4], F2: ['MOVS_ST', 8] },
  0x28: { '': ['MOV128', 16], 66: ['MOV128', 16] }, 0x29: { '': ['ST128', 16], 66: ['ST128', 16] }, 0x2b: { '': ['ST128', 16], 66: ['ST128', 16] },
  0x6f: { 66: ['MOV128', 16], F3: ['MOV128', 16] }, 0x7f: { 66: ['ST128', 16], F3: ['ST128', 16] }, 0xe7: { 66: ['ST128', 16] }, 0xf0: { F2: ['MOV128', 16] },
  0x12: { '': ['MOVLP_LD|MOVHLPS', 8], 66: ['MOVLP_LD', 8], F2: ['movddup', 8], F3: ['movsldup', 16] },
  0x13: { '': ['MOVLP_ST', 8], 66: ['MOVLP_ST', 8] },
  0x16: { '': ['MOVHP_LD|MOVLHPS', 8], 66: ['MOVHP_LD', 8], F3: ['movshdup', 16] },
  0x17: { '': ['MOVHP_ST', 8], 66: ['MOVHP_ST', 8] },
  0x2e: { '': ['UCOMISS', 4], 66: ['UCOMISD', 8] }, 0x2f: { '': ['COMISS', 4], 66: ['COMISD', 8] },
  0x50: { '': ['MOVMSKPS', 16], 66: ['MOVMSKPD', 16] }, 0xd7: { 66: ['PMOVMSKB', 16] },
  0xd6: { 66: ['MOVQ_ST', 8] }, 0x7e: { 66: ['MOVD_FROMX', 0], F3: ['MOVQ_LD', 8] }, 0x6e: { 66: ['MOVD_TOX', 0] },
  0x70: { 66: ['PSHUFD', 16], F2: ['PSHUFLW', 16], F3: ['PSHUFHW', 16] }, 0xc6: { '': ['SHUFPS', 16], 66: ['SHUFPD', 16] },
  0xc4: { 66: ['PINSRW', 2] }, 0xc5: { 66: ['PEXTRW', 16] },
  0x2a: { F3: ['CVTSI2SS', 0], F2: ['CVTSI2SD', 0] }, 0x2c: { F3: ['CVTTSS2SI', 4], F2: ['CVTTSD2SI', 8] }, 0x2d: { F3: ['CVTSS2SI', 4], F2: ['CVTSD2SI', 8] }
}
const INT66 = {
  0x60: 'punpcklbw', 0x61: 'punpcklwd', 0x62: 'punpckldq', 0x63: 'packsswb', 0x64: 'pcmpgtb', 0x65: 'pcmpgtw', 0x66: 'pcmpgtd', 0x67: 'packuswb',
  0x68: 'punpckhbw', 0x69: 'punpckhwd', 0x6a: 'punpckhdq', 0x6b: 'packssdw', 0x6c: 'punpcklqdq', 0x6d: 'punpckhqdq', 0x74: 'pcmpeqb', 0x75: 'pcmpeqw', 0x76: 'pcmpeqd',
  0xd1: 'psrlw', 0xd2: 'psrld', 0xd3: 'psrlq', 0xd4: 'paddq', 0xd5: 'pmullw', 0xd8: 'psubusb', 0xd9: 'psubusw', 0xda: 'pminub', 0xdb: 'pand', 0xdc: 'paddusb', 0xdd: 'paddusw', 0xde: 'pmaxub', 0xdf: 'pandn',
  0xe0: 'pavgb', 0xe1: 'psraw', 0xe2: 'psrad', 0xe3: 'pavgw', 0xe4: 'pmulhuw', 0xe5: 'pmulhw', 0xe8: 'psubsb', 0xe9: 'psubsw', 0xea: 'pminsw', 0xeb: 'por', 0xec: 'paddsb', 0xed: 'paddsw', 0xee: 'pmaxsw', 0xef: 'pxor',
  0xf1: 'psllw', 0xf2: 'pslld', 0xf3: 'psllq', 0xf4: 'pmuludq', 0xf5: 'pmaddwd', 0xf6: 'psadbw', 0xf8: 'psubb', 0xf9: 'psubw', 0xfa: 'psubd', 0xfb: 'psubq', 0xfc: 'paddb', 0xfd: 'paddw', 0xfe: 'paddd'
}
// 0F 38（66 前缀）
const MAP38 = {
  0x00: ['pshufb', 16], 0x01: ['phaddw', 16], 0x02: ['phaddd', 16], 0x05: ['phsubw', 16], 0x06: ['phsubd', 16], 0x04: ['pmaddubsw', 16], 0x08: ['psignb', 16], 0x09: ['psignw', 16], 0x0a: ['psignd', 16], 0x0b: ['pmulhrsw', 16],
  0x10: ['PBLENDVB', 16], 0x14: ['BLENDVPS', 16], 0x15: ['BLENDVPD', 16], 0x17: ['PTEST', 16], 0x1c: ['pabsb', 16], 0x1d: ['pabsw', 16], 0x1e: ['pabsd', 16],
  0x20: ['pmovsxbw', 8], 0x21: ['pmovsxbd', 4], 0x22: ['pmovsxbq', 2], 0x23: ['pmovsxwd', 8], 0x24: ['pmovsxwq', 4], 0x25: ['pmovsxdq', 8],
  0x30: ['pmovzxbw', 8], 0x31: ['pmovzxbd', 4], 0x32: ['pmovzxbq', 2], 0x33: ['pmovzxwd', 8], 0x34: ['pmovzxwq', 4], 0x35: ['pmovzxdq', 8],
  0x28: ['pmuldq', 16], 0x29: ['pcmpeqq', 16], 0x2b: ['packusdw', 16], 0x37: ['pcmpgtq', 16],
  0x38: ['pminsb', 16], 0x39: ['pminsd', 16], 0x3a: ['pminuw', 16], 0x3b: ['pminud', 16], 0x3c: ['pmaxsb', 16], 0x3d: ['pmaxsd', 16], 0x3e: ['pmaxuw', 16], 0x3f: ['pmaxud', 16],
  0x40: ['pmulld', 16], 0x41: ['phminposuw', 16]
}
// 0F 3A（66 前缀，带 imm8）
const MAP3A = {
  0x08: ['ROUNDPS', 16], 0x09: ['ROUNDPD', 16], 0x0a: ['ROUNDSS', 4], 0x0b: ['ROUNDSD', 8], 0x0c: ['BLENDPS', 16], 0x0d: ['BLENDPD', 16], 0x0e: ['PBLENDW', 16], 0x0f: ['PALIGNR', 16],
  0x40: ['DPPS', 16], 0x41: ['DPPD', 16],
  0x14: ['PEXTR', 1], 0x15: ['PEXTR', 2], 0x16: ['PEXTR', 4], 0x17: ['EXTRACTPS', 4], 0x20: ['PINSR', 1], 0x21: ['INSERTPS', 4], 0x22: ['PINSR', 4]
}
const CMPN = ['cmpeq', 'cmplt', 'cmple', 'cmpunord', 'cmpneq', 'cmpnlt', 'cmpnle', 'cmpord']

/** 解码一条指令。返回 { len, ins, flow }；flow：'jmp' / 'jcc' / 'call'（target = 绝对地址）、'ret' / 'jmpi'（终止）、'trap' */
function decode(b, p0, fstart) {
  let p = p0
  let opsz = 0
  let rep = 0
  let lock = 0
  let seg = 0
  let rex = 0
  const need = (k) => p + k <= b.length
  for (;;) {
    if (!need(1)) return { bad: '截断' }
    const x = b[p]
    if (x === 0x66) opsz = 1
    else if (x === 0xf2) rep = 2
    else if (x === 0xf3) rep = 1
    else if (x === 0xf0) lock = 1
    else if (x === 0x64) seg = 1
    else if (x === 0x65) seg = 2
    else if (x === 0x2e || x === 0x3e || x === 0x26 || x === 0x36) {}
    else if (x === 0x67) return { bad: '32 位寻址' }
    else break
    p++
  }
  if (need(1) && (b[p] & 0xf0) === 0x40) rex = b[p++]
  if (!need(1)) return { bad: '截断' }
  const W = (rex >> 3) & 1
  const R = (rex >> 2) & 1
  const X = (rex >> 1) & 1
  const Bx = rex & 1
  let op = b[p++]
  let map = 0
  if (op === 0x0f) {
    if (!need(1)) return { bad: '截断' }
    op = b[p++]
    map = 1
    if (op === 0x38 || op === 0x3a) {
      if (!need(1)) return { bad: '截断' }
      map = op === 0x38 ? 2 : 3
      op = b[p++]
    }
  }
  if (map === 0 && (op === 0xc4 || op === 0xc5 || op === 0x62 || op === 0x8f && false)) return { bad: 'AVX' }
  const osz = W ? 8 : opsz ? 2 : 4
  const breg = (r) => (!rex && r >= 4 && r < 8 ? R_HI8 + r - 4 : r)
  // ModRM
  let mr = null
  const modrm = () => {
    if (!need(1)) return null
    const m = b[p++]
    const mod = m >> 6
    const o = { mod, reg: ((m >> 3) & 7) | (R << 3), ext: (m >> 3) & 7, mem: mod !== 3, base: B_NONE, idx: B_NONE, sc: 0, disp: 0, rip: false, rm: 0 }
    if (mod === 3) {
      o.rm = (m & 7) | (Bx << 3)
      return o
    }
    let rm = m & 7
    if (rm === 4) {
      if (!need(1)) return null
      const s = b[p++]
      o.sc = s >> 6
      const ix = ((s >> 3) & 7) | (X << 3)
      o.idx = ix === 4 ? B_NONE : ix
      const bs = s & 7
      if (bs === 5 && mod === 0) {
        if (!need(4)) return null
        o.disp = b.readInt32LE(p)
        p += 4
      } else o.base = bs | (Bx << 3)
    } else if (rm === 5 && mod === 0) {
      if (!need(4)) return null
      o.rip = true
      o.disp = b.readInt32LE(p)
      p += 4
    } else o.base = rm | (Bx << 3)
    if (mod === 1) {
      if (!need(1)) return null
      o.disp = b.readInt8(p)
      p += 1
    } else if (mod === 2) {
      if (!need(4)) return null
      o.disp = b.readInt32LE(p)
      p += 4
    }
    return o
  }
  const imm = (n) => {
    if (!need(n)) return null
    const v = n === 1 ? b.readInt8(p) : n === 2 ? b.readInt16LE(p) : n === 4 ? b.readInt32LE(p) : b.readBigInt64LE(p)
    p += n
    return BigInt(v)
  }
  const ins = { op: 'NOP', sz: 0, r: 0, base: B_NONE, idx: B_NONE, sc: 0, mode: 0, c: 0, x: 0, y: 0, sub: 0, disp: 0, imm: 0n }
  const segm = () => (seg << 4) | (lock ? M_LOCK : 0)
  // E 操作数写进 ins（byte = 8 位寄存器映射）
  const setE = (o, byte) => {
    if (o.mem) {
      ins.mode |= M_MEM
      ins.base = o.rip ? B_RIP : o.base
      ins.idx = o.idx
      ins.sc = o.sc
      ins.disp = o.disp
      ins.rip = o.rip
    } else ins.base = byte ? breg(o.rm) : o.rm
  }
  const done = (extra = {}) => {
    const len = p - p0
    if (ins.rip) {
      ins.disp = p + ins.disp // 相对函数起点
      delete ins.rip
    }
    return { len, ins: { ...ins, mode: ins.mode | segm() }, ...extra }
  }
  const bad = (why) => ({ bad: why })
  const rel = (n) => {
    const v = imm(n)
    if (v === null) return null
    return fstart + p + Number(v)
  }

  if (map === 0) {
    // ALU 00-3D
    if (op < 0x40 && (op & 7) < 6) {
      const alu = op >> 3
      const k = op & 7
      ins.op = 'ALU'
      ins.c = alu
      const byte = !(k & 1)
      ins.sz = byte ? 1 : osz
      if (k < 4) {
        if (!(mr = modrm())) return bad('截断')
        setE(mr, byte)
        ins.r = byte ? breg(mr.reg) : mr.reg
        if (k >= 2) ins.mode |= M_DIR
      } else {
        ins.base = 0
        ins.mode |= M_IMM
        const v = imm(byte ? 1 : osz === 2 ? 2 : 4)
        if (v === null) return bad('截断')
        ins.imm = v
      }
      return done()
    }
    if (op >= 0x50 && op <= 0x5f) {
      if (opsz) return bad('16 位 push')
      ins.op = op < 0x58 ? 'PUSH' : 'POP'
      ins.base = (op & 7) | (Bx << 3)
      ins.sz = 8
      return done()
    }
    if (op === 0x63) {
      if (!(mr = modrm())) return bad('截断')
      ins.op = 'MOVX'
      ins.c = 1
      ins.x = 4
      ins.sz = osz
      setE(mr, false)
      ins.r = mr.reg
      if (osz !== 8) { ins.c = 0; ins.x = osz } // movsxd 无 REX.W = 普通 mov
      return done()
    }
    if (op === 0x68 || op === 0x6a) {
      if (opsz) return bad('16 位 push')
      const v = imm(op === 0x68 ? 4 : 1)
      if (v === null) return bad('截断')
      Object.assign(ins, { op: 'PUSH', mode: M_IMM, imm: v, sz: 8 })
      return done()
    }
    if (op === 0x69 || op === 0x6b) {
      if (!(mr = modrm())) return bad('截断')
      setE(mr, false)
      ins.r = mr.reg
      ins.op = 'IMUL'
      ins.sz = osz
      ins.mode |= M_IMM
      const v = imm(op === 0x6b ? 1 : osz === 2 ? 2 : 4)
      if (v === null) return bad('截断')
      ins.imm = v
      return done()
    }
    if (op >= 0x70 && op <= 0x7f) {
      const t = rel(1)
      if (t === null) return bad('截断')
      ins.op = 'JCC'
      ins.c = op & 15
      return done({ flow: 'jcc', target: t })
    }
    if (op >= 0x80 && op <= 0x83) {
      if (op === 0x82) return bad('82')
      if (!(mr = modrm())) return bad('截断')
      const byte = op === 0x80
      ins.op = 'ALU'
      ins.c = mr.ext
      ins.sz = byte ? 1 : osz
      setE(mr, byte)
      ins.mode |= M_IMM
      const v = imm(op === 0x81 ? (osz === 2 ? 2 : 4) : 1)
      if (v === null) return bad('截断')
      ins.imm = v
      return done()
    }
    if (op >= 0x84 && op <= 0x8b) {
      if (!(mr = modrm())) return bad('截断')
      const byte = !(op & 1)
      ins.op = 'ALU'
      ins.c = op <= 0x85 ? 8 : op <= 0x87 ? 10 : 9
      ins.sz = byte ? 1 : osz
      setE(mr, byte)
      ins.r = byte ? breg(mr.reg) : mr.reg
      if (op >= 0x8a) ins.mode |= M_DIR
      return done()
    }
    if (op === 0x8d) {
      if (!(mr = modrm()) || !mr.mem) return bad('lea')
      if (seg) seg = 0
      ins.op = 'LEA'
      ins.sz = osz
      setE(mr, false)
      ins.r = mr.reg
      return done()
    }
    if (op === 0x8f) {
      if (!(mr = modrm()) || mr.ext) return bad('8f')
      if (mr.mem && (mr.base === 4 || mr.idx === 4)) return bad('pop [rsp]')
      ins.op = 'POP'
      ins.sz = 8
      setE(mr, false)
      return done()
    }
    if (op === 0x90) {
      if (Bx) {
        Object.assign(ins, { op: 'ALU', c: 10, sz: osz, base: 8, r: 0 })
        return done()
      }
      return done() // nop / pause
    }
    if (op >= 0x91 && op <= 0x97) {
      Object.assign(ins, { op: 'ALU', c: 10, sz: osz, base: (op & 7) | (Bx << 3), r: 0 })
      return done()
    }
    if (op === 0x98 || op === 0x99) {
      Object.assign(ins, { op: 'CONV', c: op & 1, sz: osz })
      return done()
    }
    if (op === 0xa8 || op === 0xa9) {
      const byte = op === 0xa8
      const v = imm(byte ? 1 : osz === 2 ? 2 : 4)
      if (v === null) return bad('截断')
      Object.assign(ins, { op: 'ALU', c: 8, sz: byte ? 1 : osz, base: 0, mode: M_IMM, imm: v })
      return done()
    }
    if (op >= 0xa4 && op <= 0xaf && op !== 0xa8 && op !== 0xa9) {
      if (seg) return bad('段前缀字符串指令')
      const kind = { 0xa4: 0, 0xa5: 0, 0xaa: 1, 0xab: 1, 0xac: 2, 0xad: 2, 0xa6: 3, 0xa7: 3, 0xae: 4, 0xaf: 4 }[op]
      Object.assign(ins, { op: 'STR', c: kind, sz: op & 1 ? osz : 1, mode: rep === 1 ? M_REP : rep === 2 ? M_REPNE : 0 })
      return done()
    }
    if (op >= 0xb0 && op <= 0xbf) {
      const byte = op < 0xb8
      const r = (op & 7) | (Bx << 3)
      const v = imm(byte ? 1 : osz === 8 ? 8 : osz === 2 ? 2 : 4)
      if (v === null) return bad('截断')
      Object.assign(ins, { op: 'ALU', c: 9, sz: byte ? 1 : osz, base: byte ? breg(r) : r, mode: M_IMM, imm: byte ? v & 0xffn : osz === 4 ? v & 0xffffffffn : v })
      return done()
    }
    if (op === 0xc0 || op === 0xc1 || (op >= 0xd0 && op <= 0xd3)) {
      if (!(mr = modrm())) return bad('截断')
      const byte = !(op & 1)
      Object.assign(ins, { op: 'SHIFT', c: mr.ext, sz: byte ? 1 : osz })
      setE(mr, byte)
      if (op <= 0xc1) {
        const v = imm(1)
        if (v === null) return bad('截断')
        ins.mode |= M_IMM
        ins.imm = v & 0xffn
      } else if (op <= 0xd1) {
        ins.mode |= M_IMM
        ins.imm = 1n
      }
      return done()
    }
    if (op === 0xc2 || op === 0xc3) {
      let v = 0n
      if (op === 0xc2) {
        v = imm(2)
        if (v === null) return bad('截断')
        v &= 0xffffn
      }
      Object.assign(ins, { op: 'RET', imm: v })
      return done({ flow: 'ret' })
    }
    if (op === 0xc6 || op === 0xc7) {
      if (!(mr = modrm()) || mr.ext) return bad('c6/c7')
      const byte = op === 0xc6
      Object.assign(ins, { op: 'ALU', c: 9, sz: byte ? 1 : osz })
      setE(mr, byte)
      ins.mode |= M_IMM
      const v = imm(byte ? 1 : osz === 2 ? 2 : 4)
      if (v === null) return bad('截断')
      ins.imm = v
      return done()
    }
    if (op === 0xc9) {
      ins.op = 'LEAVE'
      return done()
    }
    if (op === 0xcc || op === 0xf4) {
      ins.op = 'TRAP'
      return done({ flow: 'trap' })
    }
    if (op === 0xe8 || op === 0xe9 || op === 0xeb) {
      const t = rel(op === 0xeb ? 1 : 4)
      if (t === null) return bad('截断')
      ins.op = op === 0xe8 ? 'CALL' : 'JMP'
      return done({ flow: op === 0xe8 ? 'call' : 'jmp', target: t })
    }
    if (op === 0xf5 || op === 0xf8 || op === 0xf9) {
      Object.assign(ins, { op: 'FLAG', c: op === 0xf8 ? 0 : op === 0xf9 ? 1 : 2 })
      return done()
    }
    if (op === 0xfc) return done() // cld
    if (op === 0xf6 || op === 0xf7) {
      if (!(mr = modrm())) return bad('截断')
      const byte = op === 0xf6
      ins.sz = byte ? 1 : osz
      setE(mr, byte)
      const e = mr.ext
      if (e <= 1) {
        ins.op = 'ALU'
        ins.c = 8
        ins.mode |= M_IMM
        const v = imm(byte ? 1 : osz === 2 ? 2 : 4)
        if (v === null) return bad('截断')
        ins.imm = v
      } else if (e <= 3) {
        ins.op = 'UNARY'
        ins.c = e - 2
      } else {
        ins.op = 'MULDIV'
        ins.c = e
      }
      return done()
    }
    if (op === 0xfe || op === 0xff) {
      if (!(mr = modrm())) return bad('截断')
      const e = mr.ext
      const byte = op === 0xfe
      if (e <= 1) {
        Object.assign(ins, { op: 'UNARY', c: 2 + e, sz: byte ? 1 : osz })
        setE(mr, byte)
        return done()
      }
      if (byte) return bad('fe')
      if (e === 2 || e === 4) {
        Object.assign(ins, { op: e === 2 ? 'CALLI' : 'JMPI', sz: 8 })
        setE(mr, false)
        return done({ flow: e === 2 ? 'calli' : 'jmpi' })
      }
      if (e === 6) {
        if (opsz) return bad('16 位 push')
        Object.assign(ins, { op: 'PUSH', sz: 8 })
        setE(mr, false)
        return done()
      }
      return bad('ff /' + e)
    }
    if (op >= 0xd8 && op <= 0xdf) return bad('x87')
    return bad(`操作码 ${op.toString(16)}`)
  }

  if (map === 1) {
    if (op === 0x0b) {
      ins.op = 'TRAP'
      return done({ flow: 'trap' })
    }
    if (op === 0x1e || op === 0x1f || op === 0x18 || op === 0x0d || op === 0x19 || op === 0x1a || op === 0x1b || op === 0x1c || op === 0x1d) {
      if (!(mr = modrm())) return bad('截断')
      return done() // endbr64 / 多字节 nop / 预取
    }
    if (op >= 0x40 && op <= 0x4f) {
      if (!(mr = modrm())) return bad('截断')
      Object.assign(ins, { op: 'CMOV', c: op & 15, sz: osz, r: mr.reg })
      setE(mr, false)
      return done()
    }
    if (op >= 0x80 && op <= 0x8f) {
      const t = rel(4)
      if (t === null) return bad('截断')
      Object.assign(ins, { op: 'JCC', c: op & 15 })
      return done({ flow: 'jcc', target: t })
    }
    if (op >= 0x90 && op <= 0x9f) {
      if (!(mr = modrm())) return bad('截断')
      Object.assign(ins, { op: 'SETCC', c: op & 15, sz: 1 })
      setE(mr, true)
      return done()
    }
    if (op === 0xa3 || op === 0xab || op === 0xb3 || op === 0xbb) {
      if (!(mr = modrm())) return bad('截断')
      Object.assign(ins, { op: 'BT', c: { 0xa3: 0, 0xab: 1, 0xb3: 2, 0xbb: 3 }[op], sz: osz, r: mr.reg })
      setE(mr, false)
      return done()
    }
    if (op === 0xba) {
      if (!(mr = modrm()) || mr.ext < 4) return bad('ba')
      Object.assign(ins, { op: 'BT', c: mr.ext - 4, sz: osz })
      setE(mr, false)
      const v = imm(1)
      if (v === null) return bad('截断')
      ins.mode |= M_IMM
      ins.imm = v & 0xffn
      return done()
    }
    if (op === 0xa4 || op === 0xa5 || op === 0xac || op === 0xad) {
      if (!(mr = modrm())) return bad('截断')
      Object.assign(ins, { op: 'SHD', c: op >= 0xac ? 1 : 0, sz: osz, r: mr.reg })
      setE(mr, false)
      if (!(op & 1)) {
        const v = imm(1)
        if (v === null) return bad('截断')
        ins.mode |= M_IMM
        ins.imm = v & 0xffn
      }
      return done()
    }
    if (op === 0xaf) {
      if (!(mr = modrm())) return bad('截断')
      Object.assign(ins, { op: 'IMUL', sz: osz, r: mr.reg })
      setE(mr, false)
      return done()
    }
    if (op === 0xb0 || op === 0xb1 || op === 0xc0 || op === 0xc1) {
      if (!(mr = modrm())) return bad('截断')
      const byte = !(op & 1)
      Object.assign(ins, { op: op >= 0xc0 ? 'XADD' : 'CMPXCHG', sz: byte ? 1 : osz, r: byte ? breg(mr.reg) : mr.reg })
      setE(mr, byte)
      return done()
    }
    if (op === 0xb6 || op === 0xb7 || op === 0xbe || op === 0xbf) {
      if (!(mr = modrm())) return bad('截断')
      Object.assign(ins, { op: 'MOVX', c: op >= 0xbe ? 1 : 0, x: op & 1 ? 2 : 1, sz: osz, r: mr.reg })
      setE(mr, !(op & 1))
      return done()
    }
    if (op === 0xbc || op === 0xbd || (op === 0xb8 && rep === 1)) {
      if (!(mr = modrm())) return bad('截断')
      const c = op === 0xb8 ? 4 : (op === 0xbd ? 1 : 0) + (rep === 1 ? 2 : 0)
      Object.assign(ins, { op: 'BITS', c, sz: osz, r: mr.reg })
      setE(mr, false)
      return done()
    }
    if (op >= 0xc8 && op <= 0xcf) {
      Object.assign(ins, { op: 'BSWAP', sz: W ? 8 : 4, r: (op & 7) | (Bx << 3) })
      return done()
    }
    if (op === 0xae) {
      if (!(mr = modrm())) return bad('截断')
      if (!mr.mem && mr.ext >= 5) {
        ins.op = 'FENCE'
        return done()
      }
      if (mr.mem && (mr.ext === 2 || mr.ext === 3) && !rep && !opsz) {
        Object.assign(ins, { op: 'SSE', sub: meta().sse[mr.ext === 2 ? 'LDMXCSR' : 'STMXCSR'], sz: 4 })
        setE(mr, false)
        return done()
      }
      return bad('0f ae')
    }
    if (op === 0xc3) {
      // movnti m, r
      if (!(mr = modrm()) || !mr.mem) return bad('movnti')
      Object.assign(ins, { op: 'ALU', c: 9, sz: osz, r: mr.reg })
      setE(mr, false)
      return done()
    }
    // SSE
    const pfx = rep === 1 ? 'F3' : rep === 2 ? 'F2' : opsz ? '66' : ''
    if (rep && opsz) return bad('前缀冲突')
    let ent = null
    if (SSE1[op]) ent = SSE1[op][pfx]
    else if (INT66[op] && pfx === '66') ent = [INT66[op], 16]
    else if (op === 0xc2) ent = PS('cmp')[pfx]
    else if ((op === 0x71 || op === 0x72 || op === 0x73) && pfx === '66') ent = ['SHIFTIMM', 16]
    if (!ent) return bad(`SSE ${pfx}0f${op.toString(16)}`)
    if (!(mr = modrm())) return bad('截断')
    let [name, w] = ent
    if (name.includes('|')) name = name.split('|')[mr.mem ? 0 : 1]
    ins.op = 'SSE'
    ins.r = mr.reg
    if (op === 0xc2) {
      const v = imm(1)
      if (v === null) return bad('截断')
      if (Number(v & 0xffn) > 7) return bad('cmp 谓词')
      name = CMPN[Number(v & 7n)] + name.replace(/^cmp/, '')
    }
    if (name === 'SHIFTIMM') {
      if (mr.mem) return bad('移位')
      const e = mr.ext
      const t = { 0x71: { 2: 'psrlw', 4: 'psraw', 6: 'psllw' }, 0x72: { 2: 'psrld', 4: 'psrad', 6: 'pslld' }, 0x73: { 2: 'psrlq', 3: 'PSRLDQ', 6: 'psllq', 7: 'PSLLDQ' } }[op][e]
      if (!t) return bad('移位')
      const v = imm(1)
      if (v === null) return bad('截断')
      ins.r = mr.rm
      ins.sub = meta().sse[t]
      ins.mode |= t === 'PSRLDQ' || t === 'PSLLDQ' ? 0 : M_IMM
      ins.imm = v & 0xffn
      ins.base = B_NONE
      return done()
    }
    if (['MOVLP_LD', 'MOVHP_LD', 'MOVLP_ST', 'MOVHP_ST'].includes(name) && !mr.mem) return bad(name)
    if (['MOVHLPS', 'MOVLHPS', 'MOVMSKPS', 'MOVMSKPD', 'PMOVMSKB', 'PEXTRW'].includes(name) && mr.mem) return bad(name)
    if (name === 'ST128' && op === 0x2b && !mr.mem) return bad('movnt')
    if (name === 'MOVD_TOX' || name === 'MOVD_FROMX' || name === 'CVTSI2SS' || name === 'CVTSI2SD') w = W ? 8 : 4
    if (name.startsWith('CVT') && name.endsWith('2SI')) ins.x = W ? 8 : 4
    if (name === 'MOVS' || name === 'MOVS_ST') ins.x = w
    ins.sub = meta().sse[name]
    if (ins.sub === undefined) return bad('SSE ' + name)
    ins.sz = w
    setE(mr, false)
    if (['PSHUFD', 'PSHUFLW', 'PSHUFHW', 'SHUFPS', 'SHUFPD', 'PINSRW', 'PEXTRW'].includes(name)) {
      const v = imm(1)
      if (v === null) return bad('截断')
      ins.imm = v & 0xffn
    }
    return done()
  }

  // 0F 38 / 0F 3A：只认 66 前缀
  if (opsz !== 1 || rep) return bad(`0f${map === 2 ? '38' : '3a'}${op.toString(16)}`)
  const ent = (map === 2 ? MAP38 : MAP3A)[op]
  if (!ent) return bad(`0f${map === 2 ? '38' : '3a'}${op.toString(16)}`)
  if (!(mr = modrm())) return bad('截断')
  let [name, w] = ent
  ins.op = 'SSE'
  ins.r = mr.reg
  if (name === 'PEXTR' || name === 'PINSR') {
    if (w === 4 && W) w = 8
    ins.x = w
  }
  ins.sub = meta().sse[name]
  ins.sz = w
  setE(mr, false)
  if (map === 3) {
    const v = imm(1)
    if (v === null) return bad('截断')
    ins.imm = v & 0xffn
  }
  return done()
}

/**
 * 翻译一个函数：code = 函数机器码，fstart = 函数虚拟地址。返回 { ins } 或 { reason }
 */
export function translateX64(code, fstart, opts = {}) {
  const list = []
  const keep = []
  const data = (opts.data || []).filter(([s, e]) => e > 0 && s < code.length).sort((a, b) => a[0] - b[0])
  let p = 0
  let cut = -1
  // 跳转表识别（clang：lea 表(%rip) → movslq (表,idx,4) → add 表 → jmp；表在函数内、表项 = 目标 − 表基址）
  const tables = new Map()
  const jt = []
  let bound = null
  while (p < code.length) {
    if (tables.has(p)) {
      const base = p
      let n = tables.get(p)
      if (!n) {
        n = 0
        while (base + 4 * n + 4 <= code.length && n < 4096 && (n === 0 || !tables.has(base + 4 * n))) {
          const t = base + code.readInt32LE(base + 4 * n)
          if (t < 0 || t >= code.length || (t >= base && t < base + 4 * n + 4)) break
          n++
        }
      }
      if (!n || base + 4 * n > code.length) {
        cut = p
        list.cutWhy = `跳转表 @0x${(fstart + p).toString(16)}`
        break
      }
      for (let k = 0; k < n; k++) jt.push(base + code.readInt32LE(base + 4 * k))
      keep.push([base, base + 4 * n])
      p = base + 4 * n
      continue
    }
    if (list.length && code.subarray(p).every((x) => x === 0 || x === 0xcc)) {
      // 函数尾部填充（不返回的调用之后）：保留原样
      keep.push([p, code.length])
      break
    }
    const dr = data.find(([s, e]) => p >= s && p < e)
    if (dr) {
      // 代码段里的数据（跳转表）：跳过、保留原样
      keep.push([p, Math.min(dr[1], code.length)])
      p = Math.min(dr[1], code.length)
      continue
    }
    const d = decode(code, p, fstart)
    if (d.bad) {
      cut = p
      list.cutWhy = `${d.bad} @0x${(fstart + p).toString(16)}: ${code.subarray(p, p + 8).toString('hex')}`
      break
    }
    d.off = p
    list.push(d)
    p += d.len
    const I = d.ins
    if (I.op === 'ALU' && I.c === 7 && (I.mode & M_IMM) && !(I.mode & M_MEM)) bound = { n: Number(I.imm) + 1, at: list.length }
    else if (I.op === 'JCC' && I.c === 7 && bound && bound.at === list.length - 1) bound.ja = true
    if (I.op === 'LEA' && I.base === B_RIP && I.disp >= p && I.disp < code.length && !tables.has(I.disp)) {
      const ok = bound && bound.ja && list.length - bound.at <= 8 && bound.n > 0 && bound.n <= 4096
      tables.set(I.disp, ok ? bound.n : 0)
    }
  }
  if (!list.length) return { reason: list.cutWhy || '空函数' }
  const at = new Map(list.map((d, i) => [d.off, i]))
  if (cut >= 0) {
    keep.push([cut, code.length])
    // 解码失败处之后：直接控制流（顺序 / 直接跳转）到不了才允许截掉（函数尾部的跳转表 / 填充）
    const seen = new Set()
    const work = [0]
    for (const t of jt) {
      if (t >= cut) return { reason: list.cutWhy }
      work.push(at.get(t))
    }
    while (work.length) {
      const i = work.pop()
      if (i === undefined || seen.has(i) || i >= list.length) continue
      seen.add(i)
      const d = list[i]
      if ((d.flow === 'jmp' || d.flow === 'jcc') && d.target >= fstart && d.target < fstart + code.length) {
        const t = d.target - fstart
        if (t >= cut) return { reason: list.cutWhy }
        if (at.has(t)) work.push(at.get(t))
      }
      if (d.flow !== 'jmp' && d.flow !== 'ret' && d.flow !== 'jmpi' && d.flow !== 'trap') {
        // 末尾是调用（不返回的函数，如 abort / longjmp）后面紧跟数据：允许
        if (i + 1 >= list.length && d.off + d.len >= cut && d.flow !== 'call' && d.flow !== 'calli') return { reason: list.cutWhy }
        work.push(i + 1)
      }
    }
  }
  for (const t of jt) if (!at.has(t)) return { reason: `跳转表目标不在指令边界 @0x${(fstart + t).toString(16)}` }
  // 按可达范围裁剪（opts.trim，函数边界不可靠时用，如去符号的 PE）：只保留到最后一条可达指令，之后的字节不动；
  // 运行时跳到范围外 = 退出虚拟机回原生代码
  let size = code.length
  if (opts.trim) {
    const seen = new Set()
    const work = [0, ...jt.map((t) => at.get(t))]
    while (work.length) {
      const i = work.pop()
      if (i === undefined || seen.has(i) || i >= list.length) continue
      seen.add(i)
      const d = list[i]
      if ((d.flow === 'jmp' || d.flow === 'jcc' || d.flow === 'call') && d.target > fstart && d.target < fstart + code.length && at.has(d.target - fstart)) work.push(at.get(d.target - fstart))
      if (d.flow !== 'jmp' && d.flow !== 'ret' && d.flow !== 'jmpi' && d.flow !== 'trap') work.push(i + 1)
    }
    let end = 0
    for (const i of seen) end = Math.max(end, list[i].off + list[i].len)
    size = end
    list.splice(list.findIndex((d) => d.off >= end) >>> 0)
    for (let k = keep.length - 1; k >= 0; k--) if (keep[k][0] >= end) keep.splice(k, 1)
  }
  const out = []
  for (const d of list) {
    const ins = { ...d.ins, off: d.off }
    if (d.flow === 'jmp' || d.flow === 'jcc' || d.flow === 'call') {
      const t = d.target - fstart
      if (t >= size && t < code.length) {
        ins.imm = BigInt(t)
        ins.y = 1
        out.push(ins)
        continue
      }
      if (d.target !== fstart && t >= 0 && t < code.length && d.flow !== 'call') {
        if (!at.has(t)) return { reason: `跳到指令中间 @0x${(fstart + d.off).toString(16)}` }
        ins.imm = BigInt(at.get(t))
        ins.y = 0
      } else if (d.flow === 'call' && t >= 0 && t < code.length && d.target !== fstart) {
        if (!at.has(t)) return { reason: `调用指令中间 @0x${(fstart + d.off).toString(16)}` }
        ins.imm = BigInt(at.get(t))
        ins.y = 0
      } else {
        ins.imm = BigInt(t)
        ins.y = 1
      }
    }
    out.push(ins)
  }
  return { ins: out, keep: keep.map(([a, b]) => [a, Math.min(b, size)]).filter(([a, b]) => b > a), size }
}

export function makeX64Perm() {
  const ops = x64Ops()
  const codes = [...Array(256).keys()].sort(() => randomBytes(1)[0] - 128)
  const enc = {}
  const dec = Buffer.alloc(256)
  for (let i = 0; i < 256; i++) dec[i] = randomBytes(1)[0] % ops.length
  ops.forEach((o, i) => {
    enc[o] = codes[i]
    dec[codes[i]] = i
  })
  return { enc, dec, ops }
}

export function encodeX64(ins, perm) {
  const b = Buffer.alloc(ins.length * 32)
  ins.forEach((x, k) => {
    const o = k * 32
    if (perm.enc[x.op] === undefined) throw new Error('未知虚拟指令 ' + x.op)
    b[o] = perm.enc[x.op]
    b[o + 1] = x.sz
    b[o + 2] = x.r
    b[o + 3] = x.base
    b[o + 4] = x.idx
    b[o + 5] = x.sc
    b[o + 6] = x.mode
    b[o + 7] = x.c
    b[o + 8] = x.x
    b[o + 9] = x.y
    b.writeUInt16LE(x.sub, o + 10)
    b.writeInt32LE(x.disp, o + 12)
    b.writeBigInt64LE(BigInt.asIntN(64, x.imm), o + 16)
    b.writeUInt32LE(x.off, o + 24)
    randomBytes(4).copy(b, o + 28)
  })
  return b
}

/**
 * 函数入口改写：[endbr64]; push 编号; jmp 解释器（rel32 = 同一映像内；slot = 经数据槽位间接跳，macOS 防护库）；其余字节随机。
 * 返回 null 表示函数太短
 */
export function redirectX64(code, fstart, id, { entry, slot }, keep = []) {
  const b = randomBytes(code.length)
  for (const [s, e] of keep) code.copy(b, s, s, e) // 跳转表等数据保留原样
  let o = 0
  if (code.length >= 4 && code.readUInt32BE(0) === 0xf30f1efa) {
    b.writeUInt32BE(0xf30f1efa, 0)
    o = 4
  }
  if (o + 11 > code.length || keep.some(([s]) => s < o + 11)) return null
  b[o] = 0x68
  b.writeInt32LE(id, o + 1)
  o += 5
  if (slot !== undefined) {
    b[o] = 0xff
    b[o + 1] = 0x25
    b.writeInt32LE(slot - (fstart + o + 6), o + 2)
  } else {
    b[o] = 0xe9
    b.writeInt32LE(entry - (fstart + o + 5), o + 1)
  }
  return b
}
