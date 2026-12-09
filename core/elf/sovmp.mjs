// SO 虚拟化（BK-012，arm64，不需要源码）：把选中函数的 AArch64 机器码翻译成虚拟指令，由注入段里的解释器（native/sovm.c）执行。
//   · 逐条翻译、与机器码一一对应（第 i 条机器码 = 第 i 条虚拟指令），函数内的 BR 跳转表按地址换算即可
//   · 支持：整数运算 / 位运算 / 移位 / 位域 / 乘除 / 条件选择与比较、各种寻址的读写（含成对、独占、获取释放语义）、
//          分支（函数内跳转、外部调用、尾调用、间接跳转）、TLS（栈保护）、系统调用、标量浮点运算与转换、
//          NEON 向量指令（整数 / 浮点运算、比较、移位、扩宽窄化、按元素、归约、置换、查表、立即数、LD1-4 / ST1-4 结构读写）
//   · 遇到不支持的指令（LSE 原子指令、PAC 认证跳转、饱和舍入类 / 加密扩展向量指令等）整个函数跳过，保持原样
import { readFileSync } from 'fs'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'
import { randomBytes } from 'crypto'

const HERE = dirname(fileURLToPath(import.meta.url))
const XSP = 31
const XZR = 32
const XBASE = 33

/** 虚拟指令顺序从解释器源码的枚举里读，保证两边一致 */
export function vmOps() {
  const src = readFileSync(join(HERE, 'stub', 'sovm.c'), 'utf8')
  const m = /enum \{([^}]*)\}/.exec(src)
  return m[1].split(',').map((x) => x.trim()).filter((x) => x && x !== 'V__COUNT').map((x) => x.replace(/^V_/, ''))
}

const sx = (v, bits) => (v << (32 - bits)) >> (32 - bits) // 32 位以内符号扩展
const u32 = (x) => x >>> 0
const gp = (r, spOk) => (r === 31 ? (spOk ? XSP : XZR) : r)

function bitMask(N, imms, immr, sf) {
  const v = (N << 6) | (~imms & 0x3f)
  let len = -1
  for (let i = 6; i >= 0; i--) if ((v >> i) & 1) { len = i; break }
  if (len < 1) return null
  const levels = (1 << len) - 1
  if ((imms & levels) === levels) return null
  const S = imms & levels
  const R = immr & levels
  const esize = 1 << len
  let welem = (1n << BigInt(S + 1)) - 1n
  const emask = esize === 64 ? (1n << 64n) - 1n : (1n << BigInt(esize)) - 1n
  if (R) welem = ((welem >> BigInt(R)) | (welem << BigInt(esize - R))) & emask
  let r = 0n
  for (let i = 0; i < 64; i += esize) r |= welem << BigInt(i)
  r &= (1n << 64n) - 1n
  if (!sf) r &= 0xffffffffn
  return BigInt.asIntN(64, r)
}

function fpImm(imm8, dbl) {
  const s = BigInt(imm8 >> 7)
  const b6 = (imm8 >> 6) & 1
  const hi = BigInt((imm8 >> 4) & 3)
  const lo = BigInt(imm8 & 15)
  if (dbl) return BigInt.asIntN(64, (s << 63n) | (BigInt(b6 ^ 1) << 62n) | (b6 ? 0xffn << 54n : 0n) | (hi << 52n) | (lo << 48n))
  return (s << 31n) | (BigInt(b6 ^ 1) << 30n) | (b6 ? 0x1fn << 25n : 0n) | (hi << 23n) | (lo << 19n)
}

/**
 * 翻译一个函数。code = 函数机器码，fstart = 函数虚拟地址。返回 { ins: [{op,rd,rn,rm,ra,a,b,c,imm}] } 或 { reason }
 */
export function translateA64(code, fstart, opts = {}) {
  const n = code.length >>> 2
  const fend = fstart + code.length
  const out = []
  const tgt = (addr, extra = {}) => (addr >= fstart && addr < fend && addr !== fstart ? { imm: BigInt((addr - fstart) >>> 2), ...extra, ext: 0 } : { imm: BigInt(addr), ...extra, ext: 1 })
  for (let i = 0; i < n; i++) {
    const w = code.readUInt32LE(i * 4)
    const pc = fstart + i * 4
    const I = (op, f = {}) => ({ op, rd: 0, rn: 0, rm: 0, ra: 0, a: 0, b: 0, c: 0, imm: 0n, ...f })
    const bad = (why) => ({ reason: `${why} @0x${pc.toString(16)}: ${w.toString(16).padStart(8, '0')}` })
    const rd = w & 31
    const rn = (w >>> 5) & 31
    const rm = (w >>> 16) & 31
    const sf = w >>> 31
    let r = null
    const op0 = (w >>> 25) & 15
    if ((op0 & 0b1110) === 0b1000) {
      // 数据处理（立即数）
      const k = (w >>> 23) & 7
      if (k <= 1) {
        const immlo = (w >>> 29) & 3
        const immhi = sx((w >>> 5) & 0x7ffff, 19)
        let t
        if (w >>> 31) t = Math.floor(pc / 4096) * 4096 + ((immhi << 2) | immlo) * 4096
        else t = pc + ((immhi << 2) | immlo)
        r = I('ADDI', { rd: gp(rd, false), rn: XBASE, imm: BigInt(t), a: 1 })
      } else if (k === 2) {
        const S = (w >>> 29) & 1
        const sub = (w >>> 30) & 1
        const imm = ((w >>> 10) & 0xfff) << ((w >>> 22) & 1 ? 12 : 0)
        r = I('ADDI', { rd: gp(rd, !S), rn: gp(rn, true), imm: BigInt(imm), a: sf | (S << 1) | (sub << 2) })
      } else if (k === 4) {
        const opc = (w >>> 29) & 3
        const v = bitMask((w >>> 22) & 1, (w >>> 10) & 63, (w >>> 16) & 63, sf)
        if (v === null) return bad('位掩码')
        r = I('LOGI', { rd: gp(rd, opc !== 3), rn: gp(rn, false), imm: v, a: sf, b: opc })
      } else if (k === 5) {
        const opc = (w >>> 29) & 3
        if (opc === 1) return bad('movw')
        r = I('MOVW', { rd: gp(rd, false), imm: BigInt((w >>> 5) & 0xffff), a: sf, b: opc, c: (w >>> 21) & 3 })
      } else if (k === 6) {
        const opc = (w >>> 29) & 3
        if (opc === 3) return bad('bfm')
        r = I('BFM', { rd: gp(rd, false), rn: gp(rn, false), a: sf, b: opc, c: (w >>> 16) & 63, ra: (w >>> 10) & 63 })
      } else if (k === 7) {
        if ((w >>> 29) & 3 || (w >>> 21) & 1) return bad('extr')
        r = I('EXTR', { rd: gp(rd, false), rn: gp(rn, false), rm: gp(rm, false), a: sf, c: (w >>> 10) & 63 })
      } else return bad('dpimm')
    } else if ((op0 & 0b1110) === 0b1010) {
      // 分支 / 系统
      if (u32(w & 0x7c000000) === 0x14000000) {
        const t = pc + sx(w & 0x3ffffff, 26) * 4
        const T = tgt(t)
        if (w >>> 31) r = T.ext ? I('BLEXT', { imm: T.imm }) : I('BL', { imm: T.imm })
        else r = T.ext ? I('BEXT', { imm: T.imm }) : I('B', { imm: T.imm })
      } else if (u32(w & 0xff000010) === 0x54000000) {
        const T = tgt(pc + sx((w >>> 5) & 0x7ffff, 19) * 4)
        r = I('BCOND', { b: w & 15, imm: T.imm, c: T.ext })
      } else if (u32(w & 0x7e000000) === 0x34000000) {
        const T = tgt(pc + sx((w >>> 5) & 0x7ffff, 19) * 4)
        r = I('CBZ', { rd: gp(rd, false), a: sf, b: (w >>> 24) & 1, imm: T.imm, c: T.ext })
      } else if (u32(w & 0x7e000000) === 0x36000000) {
        const T = tgt(pc + sx((w >>> 5) & 0x3fff, 14) * 4)
        r = I('TBZ', { rd: gp(rd, false), a: (sf << 5) | ((w >>> 19) & 31), b: (w >>> 24) & 1, imm: T.imm, c: T.ext })
      } else if (u32(w & 0xfffffc1f) === 0xd61f0000) r = I('BR', { rn: gp(rn, false) })
      else if (u32(w & 0xfffffc1f) === 0xd63f0000) r = I('BLR', { rn: gp(rn, false) })
      else if (u32(w & 0xfffffc1f) === 0xd65f0000 || w === 0xd65f0bff || w === 0xd65f0fff) r = I('RET', { rn: w === 0xd65f0bff || w === 0xd65f0fff ? 30 : gp(rn, false) })
      else if (u32(w & 0xfffff01f) === 0xd503201f) r = I('NOP')
      else if (u32(w & 0xfffff0ff) === 0xd503309f || u32(w & 0xfffff0ff) === 0xd50330bf || u32(w & 0xfffff0ff) === 0xd50330df) r = I('BAR')
      else if (u32(w & 0xfffff0ff) === 0xd503305f) r = I('BAR', { a: 1 })
      else if (u32(w & 0xfff00000) === 0xd5300000) {
        const sr = (w >>> 5) & 0x7fff
        const id = { 0x5e82: 0, 0x5a10: 1, 0x5a20: 2, 0x5a21: 3, 0x5e83: 4 }[sr]
        if (id === undefined) return bad('mrs')
        r = I('MRS', { rd: gp(rd, false), a: id })
      } else if (u32(w & 0xfff00000) === 0xd5100000) {
        if (((w >>> 5) & 0x7fff) !== 0x5a10) return bad('msr')
        r = I('MSR', { rd: gp(rd, false), a: 1 })
      } else if (u32(w & 0xffe0001f) === 0xd4000001) {
        if (opts.apple) return bad('svc')
        r = I('SVC')
      }
      else if (u32(w & 0xffe0001f) === 0xd4200000) r = I('TRAP')
      else return bad('branch/sys')
    } else if ((op0 & 0b0101) === 0b0100) {
      // 读写
      const V = (w >>> 26) & 1
      if (u32(w & 0x3b000000) === 0x18000000) {
        // 读字面量（PC 相对）
        const opc = w >>> 30
        const t = pc + sx((w >>> 5) & 0x7ffff, 19) * 4
        if (!V && opc === 3) r = I('NOP')
        else if (V) r = I('LDST', { rd, rn: XBASE, imm: BigInt(t), a: [2, 3, 4][opc], b: 1, c: 1 })
        else r = I('LDST', { rd: gp(rd, false), rn: XBASE, imm: BigInt(t), a: opc === 0 ? 2 : opc === 1 ? 3 : 2, b: opc === 2 ? 2 : 1 })
        if (opc === 3 && V) return bad('ldr lit')
      } else if (u32(w & 0x3f000000) === 0x08000000) {
        // 独占 / 获取释放
        const size = w >>> 30
        const o2 = (w >>> 23) & 1
        const L = (w >>> 22) & 1
        const o1 = (w >>> 21) & 1
        if (o1) return bad('ldxp/cas')
        const kind = o2 === 0 ? (L ? 0 : 1) : L ? 2 : 3
        r = I('LDX', { rd: gp(rd, false), rn: gp(rn, true), rm: gp(rm, false), a: size, b: kind })
      } else if (u32(w & 0x3a000000) === 0x28000000) {
        // 成对读写
        const opc = w >>> 30
        const idx = (w >>> 23) & 3
        const L = (w >>> 22) & 1
        let scale
        let signed = 0
        if (V) {
          if (opc === 3) return bad('ldp fp')
          scale = [2, 3, 4][opc]
        } else if (opc === 0) scale = 2
        else if (opc === 1) {
          if (!L) return bad('stgp')
          scale = 2
          signed = 1
        } else if (opc === 2) scale = 3
        else return bad('ldp')
        const imm = BigInt(sx((w >>> 15) & 0x7f, 7) * (1 << scale))
        const rt2 = (w >>> 10) & 31
        r = I('LDP', { rd: V ? rd : gp(rd, false), rm: V ? rt2 : gp(rt2, false), rn: gp(rn, true), a: scale, b: L | (signed << 1), c: V | (idx === 3 ? 2 : 0) | (idx === 1 ? 4 : 0), imm })
      } else if (u32(w & 0x38000000) === 0x38000000) {
        const size = w >>> 30
        const opc = (w >>> 22) & 3
        let scale
        let kind
        if (V) {
          if (opc >= 2) {
            if (size) return bad('ldr q')
            scale = 4
            kind = opc === 2 ? 0 : 1
          } else {
            scale = size
            kind = opc
          }
        } else {
          scale = size
          if (opc === 0) kind = 0
          else if (opc === 1) kind = 1
          else if (opc === 2) {
            if (size === 3) kind = -1 // PRFM
            else kind = 2
          } else {
            if (size >= 2) return bad('ldrs')
            kind = 3
          }
        }
        const rt = V ? rd : gp(rd, false)
        const base = gp(rn, true)
        if ((w >>> 24) & 1) {
          const imm = BigInt(((w >>> 10) & 0xfff) * (1 << scale))
          r = kind < 0 ? I('NOP') : I('LDST', { rd: rt, rn: base, imm, a: scale, b: kind, c: V })
        } else if (!((w >>> 21) & 1)) {
          const imm = BigInt(sx((w >>> 12) & 0x1ff, 9))
          const mode = (w >>> 10) & 3
          r = kind < 0 ? I('NOP') : I('LDST', { rd: rt, rn: base, imm, a: scale, b: kind, c: V | (mode === 3 ? 2 : 0) | (mode === 1 ? 4 : 0) })
        } else if (((w >>> 10) & 3) === 2) {
          const opt = (w >>> 13) & 7
          if (!(opt & 2)) return bad('ldr ext')
          const S = (w >>> 12) & 1
          r = kind < 0 ? I('NOP') : I('LDST', { rd: rt, rn: base, rm: gp(rm, false), a: scale, b: kind, c: V | 8, ra: opt | ((S ? scale : 0) << 4) })
        } else return bad('atomic')
      } else if (u32(w & 0xbf000000) === 0x0c000000 || u32(w & 0xbf000000) === 0x0d000000) {
        // 向量结构读写（LD1-4 / ST1-4，多寄存器 / 单元素 / 复制）
        r = simdLdSt(w, I, gp)
        if (r.bad) return bad(r.bad)
      } else return bad('ldst')
    } else if ((op0 & 0b0111) === 0b0101) {
      // 数据处理（寄存器）
      const op1 = (w >>> 28) & 1
      const op2 = (w >>> 21) & 15
      if (!op1 && (op2 & 8) === 0) {
        // 逻辑（移位寄存器）
        const opc = (w >>> 29) & 3
        const N = (w >>> 21) & 1
        r = I('LOGSR', { rd: gp(rd, false), rn: gp(rn, false), rm: gp(rm, false), a: sf, b: opc | (N << 2), c: (w >>> 22) & 3, imm: BigInt((w >>> 10) & 63) })
      } else if (!op1 && (op2 & 9) === 8) {
        const S = (w >>> 29) & 1
        const sub = (w >>> 30) & 1
        r = I('ADDSR', { rd: gp(rd, false), rn: gp(rn, false), rm: gp(rm, false), a: sf | (S << 1) | (sub << 2), b: (w >>> 22) & 3, c: (w >>> 10) & 63 })
      } else if (!op1 && (op2 & 9) === 9) {
        if ((w >>> 22) & 3) return bad('addext')
        const S = (w >>> 29) & 1
        const sub = (w >>> 30) & 1
        r = I('ADDER', { rd: gp(rd, !S), rn: gp(rn, true), rm: gp(rm, false), a: sf | (S << 1) | (sub << 2), b: (w >>> 13) & 7, c: (w >>> 10) & 7 })
      } else if (op1 && op2 === 0) {
        if ((w >>> 10) & 63) return bad('adc')
        const S = (w >>> 29) & 1
        const sub = (w >>> 30) & 1
        r = I('ADC', { rd: gp(rd, false), rn: gp(rn, false), rm: gp(rm, false), a: sf | (S << 1) | (sub << 2) })
      } else if (op1 && op2 === 2) {
        if (!((w >>> 29) & 1) || (w >>> 4) & 1 || (w >>> 10) & 1) return bad('ccmp')
        const isImm = (w >>> 11) & 1
        r = I('CCMP', { rn: gp(rn, false), rm: isImm ? 0 : gp(rm, false), imm: BigInt(isImm ? rm : 0), a: sf | (isImm << 1) | (((w >>> 30) & 1) << 2), b: (w >>> 12) & 15, c: w & 15 })
      } else if (op1 && op2 === 4) {
        if ((w >>> 29) & 1 || (w >>> 11) & 1) return bad('csel')
        const v = (((w >>> 30) & 1) << 1) | ((w >>> 10) & 1)
        r = I('CSEL', { rd: gp(rd, false), rn: gp(rn, false), rm: gp(rm, false), a: sf, b: (w >>> 12) & 15, c: v })
      } else if (op1 && op2 === 6) {
        const opcode = (w >>> 10) & 63
        if ((w >>> 30) & 1) {
          if ((w >>> 16) & 31 || (w >>> 29) & 1) return bad('dp1')
          let kind
          if (opcode === 0) kind = 0
          else if (opcode === 1) kind = 1
          else if (opcode === 2) kind = sf ? 2 : 3
          else if (opcode === 3 && sf) kind = 3
          else if (opcode === 4) kind = 4
          else if (opcode === 5) kind = 5
          else return bad('dp1')
          // 32 位 REV（opcode 2，sf=0）：整个字反转 = 解释器的 kind 2（sf=0 时只取低 32 位）
          if (opcode === 2 && !sf) kind = 2
          r = I('DP1', { rd: gp(rd, false), rn: gp(rn, false), a: sf, b: kind })
        } else {
          const kind = { 2: 0, 3: 1, 8: 2, 9: 3, 10: 4, 11: 5 }[opcode]
          if (kind === undefined || (w >>> 29) & 1) return bad('dp2')
          r = I('DP2', { rd: gp(rd, false), rn: gp(rn, false), rm: gp(rm, false), a: sf, b: kind })
        }
      } else if (op1 && (op2 & 8)) {
        const op31 = (w >>> 21) & 7
        const o0 = (w >>> 15) & 1
        const kind = { '0,0': 0, '0,1': 1, '1,0': 2, '1,1': 3, '2,0': 4, '5,0': 5, '5,1': 6, '6,0': 7 }[`${op31},${o0}`]
        if (kind === undefined || (w >>> 29) & 3) return bad('dp3')
        r = I('DP3', { rd: gp(rd, false), rn: gp(rn, false), rm: gp(rm, false), ra: gp((w >>> 10) & 31, false), a: kind, b: sf })
      } else return bad('dpreg')
    } else if ((op0 & 0b0111) === 0b0111) {
      // 浮点 / SIMD（标量子集）
      const ptype = (w >>> 22) & 3
      if (u32(w & 0x5f20fc00) === 0x1e200000) {
        const rmode = (w >>> 19) & 3
        const opcode = (w >>> 16) & 7
        if (rmode === 0 && (opcode === 6 || opcode === 7) && ptype <= 1) r = I('FMOVG', { rd: opcode === 6 ? gp(rd, false) : rd, rn: opcode === 6 ? rn : gp(rn, false), a: opcode === 7 ? 1 : 0, b: ptype })
        else if (rmode === 1 && (opcode === 6 || opcode === 7) && ptype === 2) r = I('FMOVG', { rd: opcode === 6 ? gp(rd, false) : rd, rn: opcode === 6 ? rn : gp(rn, false), a: opcode === 7 ? 1 : 0, b: 2 })
        else if (ptype <= 1 && rmode === 0 && (opcode === 2 || opcode === 3)) r = I('FCVTI', { rd, rn: gp(rn, false), a: sf, b: ptype, c: opcode - 2 })
        else if (ptype <= 1 && rmode === 3 && (opcode === 0 || opcode === 1)) r = I('FCVTI', { rd: gp(rd, false), rn, a: sf, b: ptype, c: 2 + opcode })
        else return bad('fcvt')
      } else if (u32(w & 0xff207c00) === 0x1e204000) {
        const opcode = (w >>> 15) & 63
        if (ptype > 1 || opcode > 5) return bad('fp1')
        if ((opcode === 4 && ptype === 0) || (opcode === 5 && ptype === 1)) return bad('fcvt same')
        r = I('FP1', { rd, rn, a: ptype, b: opcode })
      } else if (u32(w & 0xff20fc07) === 0x1e202000) {
        if (ptype > 1) return bad('fcmp')
        r = I('FCMP', { rn, rm, a: ptype, b: (w >>> 3) & 1 })
      } else if (u32(w & 0xff200c00) === 0x1e200800) {
        const opcode = (w >>> 12) & 15
        if (ptype > 1 || opcode > 8) return bad('fp2')
        r = I('FP2', { rd, rn, rm, a: ptype, b: opcode })
      } else if (u32(w & 0xff200c00) === 0x1e200c00) {
        if (ptype > 1) return bad('fcsel')
        r = I('FCSEL', { rd, rn, rm, a: ptype, b: (w >>> 12) & 15 })
      } else if (u32(w & 0xff201fe0) === 0x1e201000) {
        if (ptype > 1) return bad('fmov imm')
        r = I('FMOVI', { rd, a: ptype, imm: fpImm((w >>> 13) & 0xff, ptype === 1) })
      } else if (u32(w & 0xff000000) === 0x1f000000) {
        if (ptype > 1) return bad('fp3')
        r = I('FP3', { rd, rn, rm, ra: (w >>> 10) & 31, a: ptype, b: (((w >>> 21) & 1) << 1) | ((w >>> 15) & 1) })
      } else if (u32(w & 0x9ff80400) === 0x0f000400) {
        // MOVI / MVNI / ORR / BIC（向量立即数）
        const Q = (w >>> 30) & 1
        const op = (w >>> 29) & 1
        const cmode = (w >>> 12) & 15
        const imm8 = (((w >>> 16) & 7) << 5) | ((w >>> 5) & 31)
        // AdvSIMDExpandImm：MOVI / MVNI 全部形式 + FMOV（向量）；ORR / BIC 立即数（cmode 奇数且 < 12）走 V_VEC
        const B = BigInt(imm8)
        const rep32 = (x) => (x & 0xffffffffn) | ((x & 0xffffffffn) << 32n)
        const rep16 = (x) => { x &= 0xffffn; return x | (x << 16n) | (x << 32n) | (x << 48n) }
        let v
        const orrBic = cmode < 12 && (cmode & 1)
        if (cmode < 8) v = rep32(B << BigInt((cmode >> 1) * 8))
        else if (cmode < 12) v = rep16(B << BigInt(((cmode >> 1) & 1) * 8))
        else if (cmode === 12) v = rep32((B << 8n) | 0xffn)
        else if (cmode === 13) v = rep32((B << 16n) | 0xffffn)
        else if (cmode === 14 && op === 0) { v = 0n; for (let k = 0; k < 8; k++) v |= B << BigInt(k * 8) }
        else if (cmode === 14) { v = 0n; for (let k = 0; k < 8; k++) if ((imm8 >> k) & 1) v |= 0xffn << BigInt(k * 8) }
        else if (((w >>> 11) & 1) === 0) {
          const f = fpImm(imm8, op === 1)
          v = op === 1 ? BigInt.asUintN(64, BigInt(f)) : (BigInt(f) | (BigInt(f) << 32n))
        } else return bad('movi')
        // MVNI：op = 1 且 cmode < 12（移位形式）或 12 / 13（移 1 形式）→ 取反
        if (orrBic) r = I('VEC', { rd, rn: rd, rm: rd, b: vsOps()[op ? 'BICI' : 'ORRI'], c: Q, imm: BigInt.asIntN(64, v) })
        else {
          if (op === 1 && cmode < 14) v = ~v & 0xffffffffffffffffn
          r = I('VMOVI', { rd, a: Q, imm: BigInt.asIntN(64, v) })
        }
      } else if (u32(w & 0xbfe0fc00) === 0x0ea01c00 && rm === rn) r = I('VMOV', { rd, rn, a: (w >>> 30) & 1 })
      else if (u32(w & 0xbffffc00) === 0x0e205800) r = I('VCNT', { rd, rn, a: (w >>> 30) & 1 })
      else if (u32(w & 0xbffffc00) === 0x2e303800) r = I('VADDLV', { rd, rn, a: (w >>> 30) & 1 })
      else {
        r = advSimd(w, I, gp)
        if (!r || r.bad) return bad(r?.bad || 'simd')
      }
    } else if (w === 0 || u32(w & 0xffff0000) === 0) r = I('TRAP')
    else return bad('unknown')
    if (r.ext !== undefined) delete r.ext
    out.push(r)
  }
  return { ins: out }
}

// ── AdvSIMD 向量指令 → V_VEC（子操作顺序从解释器 VS_* 枚举读取） ──
let VS = null
function vsOps() {
  if (VS) return VS
  const src = readFileSync(join(HERE, 'stub', 'sovm.c'), 'utf8')
  const m = /enum \{\s*(VS_[^}]*)\}/.exec(src)
  VS = {}
  m[1].split(',').map((x) => x.trim()).filter((x) => x && x !== 'VS__COUNT').forEach((x, i) => (VS[x.replace(/^VS_/, '')] = i))
  return VS
}
const hiBit = (x) => 31 - Math.clz32(x)

/** c 位：0 = Q，1 = 无符号，2 = 取高半（「2」后缀），3 = 标量 */
function advSimd(w, I, gp) {
  const S = vsOps()
  const rd = w & 31
  const rn = (w >>> 5) & 31
  const rm = (w >>> 16) & 31
  const Q = (w >>> 30) & 1
  const U = (w >>> 29) & 1
  const size = (w >>> 22) & 3
  const V = (sub, f = {}) => {
    if (S[sub] === undefined) return { bad: 'simd ' + sub }
    return I('VEC', { rd, rn, rm, b: S[sub], ...f })
  }
  const fes = (w >>> 22) & 1 ? 3 : 2
  // 三同（向量）
  if (u32(w & 0x9f200400) === 0x0e200400 || u32(w & 0xdf200400) === 0x5e200400) {
    const scalar = (w >>> 28) & 1
    const op = (w >>> 11) & 31
    const c = Q | (U << 1) | (scalar << 3)
    if (op >= 0x18) {
      const a = (w >>> 23) & 1
      const t = U
        ? (a ? { 0x1a: 'FABD', 0x1c: 'FCMGT' } : { 0x1a: 'FADDP', 0x1b: 'FMUL', 0x1c: 'FCMGE', 0x1f: 'FDIV' })
        : (a ? { 0x18: 'FMINNM', 0x19: 'FMLS', 0x1a: 'FSUB', 0x1e: 'FMIN' } : { 0x18: 'FMAXNM', 0x19: 'FMLA', 0x1a: 'FADD', 0x1c: 'FCMEQ', 0x1e: 'FMAX' })
      const sub = t[op]
      if (!sub || (scalar && !['FABD', 'FCMGT', 'FCMGE', 'FCMEQ'].includes(sub)) || (!Q && fes === 3)) return { bad: 'simd fp3' }
      return V(sub, { a: fes, c })
    }
    if (op === 3) {
      if (scalar) return { bad: 'simd log' }
      return V((U ? ['EOR', 'BSL', 'BIT', 'BIF'] : ['AND', 'BIC', 'ORR', 'ORN'])[size], { a: 0, c })
    }
    const t = U
      ? { 1: 'QADD', 5: 'QSUB', 6: 'CMHI', 7: 'CMHS', 0xc: 'MAX', 0xd: 'MIN', 0xe: 'ABD', 0x10: 'SUB', 0x11: 'CMEQ', 0x12: 'MLS', 0x14: 'MAXP', 0x15: 'MINP' }
      : { 1: 'QADD', 5: 'QSUB', 6: 'CMGT', 7: 'CMGE', 0xc: 'MAX', 0xd: 'MIN', 0xe: 'ABD', 0x10: 'ADD', 0x11: 'CMTST', 0x12: 'MLA', 0x13: 'MUL', 0x14: 'MAXP', 0x15: 'MINP', 0x17: 'ADDP' }
    const sub = t[op]
    if (!sub) return { bad: 'simd 3same' }
    if (scalar && (size !== 3 || !['ADD', 'SUB', 'CMEQ', 'CMGT', 'CMGE', 'CMHI', 'CMHS', 'CMTST'].includes(sub))) return { bad: 'simd 3same scalar' }
    if (!scalar && size === 3 && !Q) return { bad: 'simd 3same 1d' }
    if (['MUL', 'MLA', 'MLS', 'MAX', 'MIN', 'ABD', 'MAXP', 'MINP'].includes(sub) && size === 3) return { bad: 'simd 3same d' }
    return V(sub, { a: size, c })
  }
  // 二元杂项（向量 / 标量）
  if (u32(w & 0x9f3e0c00) === 0x0e200800 || u32(w & 0xdf3e0c00) === 0x5e200800) {
    const scalar = (w >>> 28) & 1
    const op = (w >>> 12) & 31
    const a = (w >>> 23) & 1
    const c = Q | (U << 1) | (scalar << 3)
    if ((op >= 0x0c && op <= 0x0f && a) || op >= 0x16) {
      // 浮点
      const t = U
        ? (a ? { 0x0f: 'FNEG', 0x1b: 'FCVTZU', 0x1f: 'FSQRT' } : { 0x1d: 'UCVTF' })
        : (a ? { 0x0f: 'FABS', 0x1b: 'FCVTZS' } : { 0x1d: 'SCVTF' })
      const sub = t[op]
      if (!sub || (!Q && !scalar && fes === 3)) return { bad: 'simd fp2' }
      if (scalar && !['FCVTZU', 'FCVTZS', 'UCVTF', 'SCVTF'].includes(sub)) return { bad: 'simd fp2 scalar' }
      return V(sub, { a: fes, c })
    }
    if (op === 0x12 || op === 0x14) {
      if (scalar || size === 3) return { bad: 'simd narrow' }
      const sub = op === 0x12 ? (U ? 'SQXTUN' : 'XTN') : U ? 'UQXTN' : 'SQXTN'
      return V(sub, { a: size, c: Q << 2 | (U << 1) })
    }
    if (op === 5 && U) {
      if (scalar || size > 1) return { bad: 'simd not' }
      return V(size ? 'RBIT' : 'NOT', { a: 0, c })
    }
    const t = U ? { 0: 'REV32', 4: 'CLZ', 8: 'CMGE0', 9: 'CMLE0', 0xb: 'NEG' } : { 0: 'REV64', 1: 'REV16', 8: 'CMGT0', 9: 'CMEQ0', 0xa: 'CMLT0', 0xb: 'ABS' }
    const sub = t[op]
    if (!sub) return { bad: 'simd misc' }
    if (scalar && (size !== 3 || ['REV32', 'REV64', 'REV16', 'CLZ'].includes(sub))) return { bad: 'simd misc scalar' }
    if (!scalar && size === 3 && (!Q || sub.startsWith('REV') || sub === 'CLZ')) return { bad: 'simd misc d' }
    if ((sub === 'REV32' && size > 1) || (sub === 'REV16' && size > 0)) return { bad: 'simd rev' }
    return V(sub, { a: size, c })
  }
  // 跨元素归约
  if (u32(w & 0x9f3e0c00) === 0x0e300800) {
    const op = (w >>> 12) & 31
    const c = Q | (U << 1)
    if (U && (op === 0x0c || op === 0x0f)) {
      if (!Q || (w >>> 22) & 1) return { bad: 'simd fmaxv' }
      const mn = (w >>> 23) & 1
      return V(op === 0x0f ? (mn ? 'FMINV' : 'FMAXV') : mn ? 'FMINNMV' : 'FMAXNMV', { a: 2, c })
    }
    const sub = { 3: 'ADDLV', 0xa: 'MAXV', 0x1a: 'MINV', 0x1b: U ? null : 'ADDV' }[op]
    if (!sub || size === 3 || (size === 2 && !Q)) return { bad: 'simd across' }
    return V(sub, { a: size, c })
  }
  // 标量成对
  if (u32(w & 0xdf3e0c00) === 0x5e300800) {
    const op = (w >>> 12) & 31
    if (!U && op === 0x1b && size === 3) return V('ADDPS', { a: 3 })
    if (U && op === 0x0d && size < 2) return V('FADDPS', { a: fes })
    if (U && op === 0x0f) return V(size & 2 ? 'FMINPS' : 'FMAXPS', { a: fes })
    if (U && op === 0x0c) return V(size & 2 ? 'FMINNMPS' : 'FMAXNMPS', { a: fes })
    return { bad: 'simd pairwise' }
  }
  // 复制 / 插入 / 取元素
  if (u32(w & 0x9fe08400) === 0x0e000400 || u32(w & 0xffe0fc00) === 0x5e000400) {
    const imm5 = (w >>> 16) & 31
    if (!(imm5 & 15)) return { bad: 'simd copy' }
    const es = hiBit(imm5 & -imm5)
    const idx = imm5 >>> (es + 1)
    const imm4 = (w >>> 11) & 15
    if ((w >>> 28) & 1) return V('DUPE', { a: es, c: 8, imm: BigInt(idx) })
    if (U) {
      if (!Q) return { bad: 'simd ins' }
      return V('INSE', { a: es, c: 1, ra: imm4 >>> es, imm: BigInt(idx) })
    }
    if (imm4 === 0) {
      if (es === 3 && !Q) return { bad: 'simd dup' }
      return V('DUPE', { a: es, c: Q, imm: BigInt(idx) })
    }
    if (imm4 === 1) {
      if (es === 3 && !Q) return { bad: 'simd dup' }
      return V('DUPG', { a: es, c: Q, rn: gp(rn, false) })
    }
    if (imm4 === 3 && Q) return V('INSG', { a: es, c: 1, rn: gp(rn, false), imm: BigInt(idx) })
    if (imm4 === 5 && es < (Q ? 3 : 2)) return V('SMOV', { a: es, c: Q, rd: gp(rd, false), imm: BigInt(idx) })
    if (imm4 === 7 && (Q ? es === 3 : es < 3)) return V('UMOV', { a: es, c: Q, rd: gp(rd, false), imm: BigInt(idx) })
    return { bad: 'simd copy' }
  }
  // 置换 / EXT / 查表
  if (u32(w & 0xbf208c00) === 0x0e000800) {
    const sub = [null, 'UZP1', 'TRN1', 'ZIP1', null, 'UZP2', 'TRN2', 'ZIP2'][(w >>> 12) & 7]
    if (!sub || (size === 3 && !Q)) return { bad: 'simd perm' }
    return V(sub, { a: size, c: Q })
  }
  if (u32(w & 0xbfe08400) === 0x2e000000) {
    const imm4 = (w >>> 11) & 15
    if (!Q && imm4 > 7) return { bad: 'simd ext' }
    return V('EXT', { a: 0, c: Q, imm: BigInt(imm4) })
  }
  if (u32(w & 0xbfe08c00) === 0x0e000000) return V((w >>> 12) & 1 ? 'TBX' : 'TBL', { a: 0, c: Q, imm: BigInt((w >>> 13) & 3) })
  // 三异（扩宽）
  if (u32(w & 0x9f200c00) === 0x0e200000) {
    const sub = { 0: 'ADDL', 1: 'ADDW', 2: 'SUBL', 3: 'SUBW', 8: 'MLAL', 0xa: 'MLSL', 0xc: 'MULL' }[(w >>> 12) & 15]
    if (!sub || size === 3) return { bad: 'simd 3diff' }
    return V(sub, { a: size, c: (Q << 2) | (U << 1) })
  }
  // 按元素
  if (u32(w & 0x9f000400) === 0x0f000000 || u32(w & 0xdf000400) === 0x5f000000) {
    const scalar = (w >>> 28) & 1
    const op = (w >>> 12) & 15
    const H = (w >>> 11) & 1
    const L = (w >>> 21) & 1
    const M = (w >>> 20) & 1
    if (!U && (op === 1 || op === 5 || op === 9)) {
      const sz = (w >>> 22) & 1
      if (!(size & 2) || (sz && (L || (!Q && !scalar)))) return { bad: 'simd fp elem' }
      const idx = sz ? H : (H << 1) | L
      return V({ 1: 'FMLAE', 5: 'FMLSE', 9: 'FMULE' }[op], { a: sz ? 3 : 2, c: Q | (scalar << 3), rm: (M << 4) | (rm & 15), imm: BigInt(idx) })
    }
    if (scalar || (size !== 1 && size !== 2)) return { bad: 'simd elem' }
    const idx = size === 1 ? (H << 2) | (L << 1) | M : (H << 1) | L
    const erm = size === 1 ? rm & 15 : (M << 4) | (rm & 15)
    const t = U ? { 0: 'MLAE', 4: 'MLSE', 2: 'MLALE', 6: 'MLSLE', 0xa: 'MULLE' } : { 8: 'MULE', 2: 'MLALE', 6: 'MLSLE', 0xa: 'MULLE' }
    const sub = t[op]
    if (!sub) return { bad: 'simd elem' }
    const long = sub.endsWith('LE') && sub !== 'MLAE' && sub !== 'MLSE' && sub !== 'MULE'
    return V(sub, { a: size, c: long ? (Q << 2) | (U << 1) : Q, rm: erm, imm: BigInt(idx) })
  }
  // 移位（立即数，向量 / 标量 64 位）
  if (u32(w & 0x9f800400) === 0x0f000400 || u32(w & 0xdf800400) === 0x5f000400) {
    const scalar = (w >>> 28) & 1
    const immh = (w >>> 19) & 15
    if (!immh) return { bad: 'movi' }
    const es = hiBit(immh)
    const immhb = (w >>> 16) & 127
    const bits = 8 << es
    const right = 2 * bits - immhb
    const left = immhb - bits
    const op = (w >>> 11) & 31
    const c = Q | (U << 1) | (scalar << 3)
    if (scalar && es !== 3) return { bad: 'simd shift scalar' }
    if (!scalar && es === 3 && !Q && op !== 0x10 && op !== 0x14) return { bad: 'simd shift 1d' }
    switch (op) {
      case 0x00: return V('SHR', { a: es, c, imm: BigInt(right) })
      case 0x02: return V('SRA', { a: es, c, imm: BigInt(right) })
      case 0x0a: return V(U ? 'SLI' : 'SHL', { a: es, c, imm: BigInt(left) })
      case 0x08: if (U) return V('SRI', { a: es, c, imm: BigInt(right) }); break
      case 0x10: if (!U && !scalar && es < 3) return V('SHRN', { a: es, c: Q << 2, imm: BigInt(right) }); break
      case 0x14: if (!scalar && es < 3) return V('SHLL', { a: es, c: (Q << 2) | (U << 1), imm: BigInt(left) }); break
    }
    return { bad: 'simd shift' }
  }
  return null
}

/** 向量结构读写 → V_VLDST */
function simdLdSt(w, I, gp) {
  const Q = (w >>> 30) & 1
  const L = (w >>> 22) & 1
  const post = (w >>> 23) & 1
  const rm = (w >>> 16) & 31
  const rt = w & 31
  const rn = gp((w >>> 5) & 31, true)
  const prm = !post ? 32 : rm === 31 ? 33 : rm
  if (!post && rm) return { bad: 'ldst vec' }
  if (!((w >>> 24) & 1)) {
    const opc = (w >>> 12) & 15
    const t = { 0: [4, 1], 2: [1, 4], 4: [3, 1], 6: [1, 3], 7: [1, 1], 8: [2, 1], 10: [1, 2] }[opc]
    const es = (w >>> 10) & 3
    if (!t || (es === 3 && !Q && t[0] > 1)) return { bad: 'ldst vec multi' }
    return I('VLDST', { rd: rt, rn, rm: prm, a: es, b: t[0], c: Q | (L << 1), ra: t[1] })
  }
  const opc = (w >>> 13) & 7
  const S = (w >>> 12) & 1
  const sz = (w >>> 10) & 3
  const R = (w >>> 21) & 1
  const selem = (((opc & 1) << 1) | R) + 1
  const scale = opc >>> 1
  if (scale === 3) {
    if (!L || S) return { bad: 'ldst vec rep' }
    return I('VLDST', { rd: rt, rn, rm: prm, a: sz, b: selem, c: Q | 2 | 4 | 8 })
  }
  let es, idx
  if (scale === 0) { es = 0; idx = (Q << 3) | (S << 2) | sz }
  else if (scale === 1) { if (sz & 1) return { bad: 'ldst vec h' }; es = 1; idx = (Q << 2) | (S << 1) | (sz >>> 1) }
  else if (sz === 0) { es = 2; idx = (Q << 1) | S }
  else if (sz === 1 && !S) { es = 3; idx = Q }
  else return { bad: 'ldst vec s' }
  return I('VLDST', { rd: rt, rn, rm: prm, a: es, b: selem, c: (L << 1) | 8, imm: BigInt(idx) })
}

/** 解析符号表（.symtab 优先，再补 .dynsym）：函数名 → { vaddr, size } */
export function funcSymbols(buf, e) {
  const res = new Map()
  for (const type of [2, 11]) {
    for (const s of e.sh.filter((x) => x.type === type)) {
      const str = e.sh[s.link]
      if (!str) continue
      const ent = e.is64 ? 24 : 16
      for (let o = s.offset; o + ent <= s.offset + s.size; o += ent) {
        const name = buf.readUInt32LE(o)
        const info = e.is64 ? buf[o + 4] : buf[o + 12]
        const shndx = e.is64 ? buf.readUInt16LE(o + 6) : buf.readUInt16LE(o + 14)
        const value = e.is64 ? Number(buf.readBigUInt64LE(o + 8)) : buf.readUInt32LE(o + 4)
        const size = e.is64 ? Number(buf.readBigUInt64LE(o + 16)) : buf.readUInt32LE(o + 8)
        if ((info & 15) !== 2 || !shndx || !size) continue
        const nm = buf.toString('latin1', str.offset + name, buf.indexOf(0, str.offset + name))
        if (!res.has(nm)) res.set(nm, { vaddr: value, size })
      }
    }
  }
  return res
}

/** 每次加固随机的编码排列 */
export function makeVmPerm() {
  const ops = vmOps()
  const codes = [...Array(256).keys()].sort(() => randomBytes(1)[0] - 128)
  const enc = {}
  const dec = Buffer.alloc(256)
  for (let i = 0; i < 256; i++) dec[i] = randomBytes(1)[0] % ops.length // 未用编码也指向随机指令（干扰静态分析）
  ops.forEach((o, i) => {
    enc[o] = codes[i]
    dec[codes[i]] = i
  })
  return { enc, dec, ops }
}

export function encodeIns(ins, perm) {
  const b = Buffer.alloc(ins.length * 16)
  ins.forEach((x, k) => {
    const o = k * 16
    b[o] = perm.enc[x.op]
    b[o + 1] = x.rd
    b[o + 2] = x.rn
    b[o + 3] = x.rm
    b[o + 4] = x.ra
    b[o + 5] = x.a
    b[o + 6] = x.b
    b[o + 7] = x.c
    b.writeBigInt64LE(BigInt.asIntN(64, x.imm), o + 8)
  })
  return b
}

/** 函数入口改写：bti c; movz x16, #id; adrp x17, 入口页; add x17, x17, #页内偏移; br x17（其余字节随机） */
export function redirect(fstart, size, id, entryVaddr) {
  const b = randomBytes(size)
  const pc = fstart + 8
  const pageDelta = (Math.floor(entryVaddr / 4096) - Math.floor(pc / 4096)) & 0x1fffff
  const lo12 = entryVaddr & 0xfff
  const words = [0xd503245f, (0xd2800010 | (id << 5)) >>> 0, (0x90000000 | ((pageDelta & 3) << 29) | (((pageDelta >>> 2) & 0x7ffff) << 5) | 17) >>> 0, (0x91000000 | (lo12 << 10) | (17 << 5) | 17) >>> 0, 0xd61f0220]
  words.forEach((v, i) => b.writeUInt32LE(v, i * 4))
  return b
}
