// 安卓 DEX 代码虚拟化（VMP，BK-004）：选中的方法转成每次加固都不同的自定义字节码，由原生核心里的解释器执行。
//   加固时：解析 smali → 只接受支持的指令子集（不含 try/catch、构造函数、同步方法、浮点取余、填充数组等）→ 编码为
//           16 字节定长指令 { u16 op, u16 a, u16 b, u16 c, i64 lit }，op 按本次加固的随机排列重新编号；常量 / 类 / 字段 / 方法
//           引用放进常量池 → 原方法体换成桩：参数装箱 → V.i(方法号, this, Object[]) → 返回值拆箱
//   运行时：原生核心解释执行，字段 / 方法 / 对象经 JNI，异常沿调用链抛出
import { randomBytes } from 'crypto'

/** 规范操作码（原生解释器按这个顺序 switch；写进字节码的是随机排列后的值） */
export const OPS = [
  'NOP', 'MOVE', 'MOVE_WIDE', 'MOVE_OBJ', 'MOVE_RESULT', 'MOVE_RESULT_WIDE', 'MOVE_RESULT_OBJ', 'RET_VOID', 'RET', 'RET_WIDE', 'RET_OBJ',
  'CONST', 'CONST_WIDE', 'CONST_STR', 'CONST_CLASS', 'CHECK_CAST', 'INSTANCE_OF', 'ARRAY_LEN', 'NEW_INST', 'NEW_ARR', 'THROW', 'GOTO', 'PSWITCH', 'SSWITCH',
  'CMPL_F', 'CMPG_F', 'CMPL_D', 'CMPG_D', 'CMP_L',
  'IF_EQ', 'IF_NE', 'IF_LT', 'IF_GE', 'IF_GT', 'IF_LE', 'IF_EQZ', 'IF_NEZ', 'IF_LTZ', 'IF_GEZ', 'IF_GTZ', 'IF_LEZ',
  'AGET', 'AGET_WIDE', 'AGET_OBJ', 'AGET_Z', 'AGET_B', 'AGET_C', 'AGET_S', 'APUT', 'APUT_WIDE', 'APUT_OBJ', 'APUT_Z', 'APUT_B', 'APUT_C', 'APUT_S',
  'IGET_I', 'IGET_F', 'IGET_J', 'IGET_D', 'IGET_Z', 'IGET_B', 'IGET_C', 'IGET_S', 'IGET_L', 'IPUT_I', 'IPUT_F', 'IPUT_J', 'IPUT_D', 'IPUT_Z', 'IPUT_B', 'IPUT_C', 'IPUT_S', 'IPUT_L',
  'SGET_I', 'SGET_F', 'SGET_J', 'SGET_D', 'SGET_Z', 'SGET_B', 'SGET_C', 'SGET_S', 'SGET_L', 'SPUT_I', 'SPUT_F', 'SPUT_J', 'SPUT_D', 'SPUT_Z', 'SPUT_B', 'SPUT_C', 'SPUT_S', 'SPUT_L',
  'INV_VIRTUAL', 'INV_SUPER', 'INV_DIRECT', 'INV_STATIC', 'INV_INTERFACE',
  'NEG_I', 'NOT_I', 'NEG_J', 'NOT_J', 'NEG_F', 'NEG_D', 'I2J', 'I2F', 'I2D', 'J2I', 'J2F', 'J2D', 'F2I', 'F2J', 'F2D', 'D2I', 'D2J', 'D2F', 'I2B', 'I2C', 'I2S',
  'ADD_I', 'SUB_I', 'MUL_I', 'DIV_I', 'REM_I', 'AND_I', 'OR_I', 'XOR_I', 'SHL_I', 'SHR_I', 'USHR_I',
  'ADD_J', 'SUB_J', 'MUL_J', 'DIV_J', 'REM_J', 'AND_J', 'OR_J', 'XOR_J', 'SHL_J', 'SHR_J', 'USHR_J',
  'ADD_F', 'SUB_F', 'MUL_F', 'DIV_F', 'ADD_D', 'SUB_D', 'MUL_D', 'DIV_D',
  'ADD_IL', 'RSUB_IL', 'MUL_IL', 'DIV_IL', 'REM_IL', 'AND_IL', 'OR_IL', 'XOR_IL', 'SHL_IL', 'SHR_IL', 'USHR_IL',
  'FILL_ARR', 'MOVE_EXC', 'MON_ENTER', 'MON_EXIT'
]
const OPI = Object.fromEntries(OPS.map((o, i) => [o, i]))

const UNOPS = { 'neg-int': 'NEG_I', 'not-int': 'NOT_I', 'neg-long': 'NEG_J', 'not-long': 'NOT_J', 'neg-float': 'NEG_F', 'neg-double': 'NEG_D', 'int-to-long': 'I2J', 'int-to-float': 'I2F', 'int-to-double': 'I2D', 'long-to-int': 'J2I', 'long-to-float': 'J2F', 'long-to-double': 'J2D', 'float-to-int': 'F2I', 'float-to-long': 'F2J', 'float-to-double': 'F2D', 'double-to-int': 'D2I', 'double-to-long': 'D2J', 'double-to-float': 'D2F', 'int-to-byte': 'I2B', 'int-to-char': 'I2C', 'int-to-short': 'I2S' }
const BIN = { add: 'ADD', sub: 'SUB', mul: 'MUL', div: 'DIV', rem: 'REM', and: 'AND', or: 'OR', xor: 'XOR', shl: 'SHL', shr: 'SHR', ushr: 'USHR' }
const TSUF = { int: 'I', long: 'J', float: 'F', double: 'D' }
const FTYPE = (t) => ({ I: 'I', F: 'F', J: 'J', D: 'D', Z: 'Z', B: 'B', C: 'C', S: 'S' })[t] || 'L'

function unescape(s) {
  return s.replace(/\\(u[0-9a-fA-F]{4}|.)/g, (m, e) => (e[0] === 'u' && e.length === 5 ? String.fromCharCode(parseInt(e.slice(1), 16)) : { n: '\n', t: '\t', r: '\r', b: '\b', f: '\f', '"': '"', "'": "'", '\\': '\\', 0: '\0' }[e] ?? e))
}
function lit(s) {
  s = s.replace(/\s*#.*$/, '').trim().replace(/[LtsS]$/, '')
  const neg = s.startsWith('-')
  if (neg) s = s.slice(1)
  const v = s.startsWith('0x') ? BigInt(s) : BigInt(s)
  return neg ? -v : v
}
/** 方法描述符 → 参数类型列表 / 返回类型 */
export function parseSig(sig) {
  const m = /^\((.*)\)(.+)$/.exec(sig)
  const ps = []
  let s = m[1]
  while (s) {
    let i = 0
    while (s[i] === '[') i++
    if (s[i] === 'L') i = s.indexOf(';', i)
    ps.push(s.slice(0, i + 1))
    s = s.slice(i + 1)
  }
  return { params: ps, ret: m[2] }
}
const wide = (t) => t === 'J' || t === 'D'

/** 全局常量池（字符串 / 类 / 字段 / 方法 / 参数寄存器列表 / switch 表），按内容去重 */
export class Pool {
  constructor() {
    this.strings = []
    this.classes = []
    this.fields = []
    this.methods = []
    this.arglists = []
    this.tables = []
    this.arrays = []
    this.idx = new Map()
  }
  add(kind, key, val) {
    const k = `${kind}|${key}`
    if (this.idx.has(k)) return this.idx.get(k)
    const i = this[kind].push(val) - 1
    this.idx.set(k, i)
    return i
  }
}

const SUPPORTED_SKIP = /^\s*(\.line|\.local|\.end local|\.restart local|\.prologue|\.epilogue|\.param|\.end param|\.source|\.annotation|\.end annotation|#)/

/**
 * 把一个 smali 方法编码成虚拟化字节码。不支持则返回 { reason }。
 * m = { decl, body, cls, name, sig, isStatic }
 */
export function encodeMethod(m, pool, perm) {
  // synchronized / declared-synchronized：DEX 里加锁靠方法体内的 monitor 指令（已支持虚拟化），桩保留原修饰
  if (/\b(abstract|native|bridge)\b/.test(m.decl)) return { reason: 'modifier' }
  if (m.name === '<init>' || m.name === '<clinit>') return { reason: 'ctor' }
  const { params, ret } = parseSig(m.sig)
  if (params.length > 40) return { reason: 'params' }
  // 注解块（@Throws、参数注解等）不是指令，整段跳过
  const lines = m.body.replace(/^\s*\.annotation[\s\S]*?^\s*\.end annotation\s*$/gm, '').replace(/^\s*\.param[^\n]*\n(?:(?!\s*\.end param)[^\n]*\n)*?\s*\.end param\s*$/gm, '').split('\n')
  let locals = -1
  let registers = -1
  for (const l of lines) {
    const a = /^\s*\.locals (\d+)/.exec(l)
    const b = /^\s*\.registers (\d+)/.exec(l)
    if (a) locals = +a[1]
    if (b) registers = +b[1]
  }
  const ins = (m.isStatic ? 0 : 1) + params.reduce((s, t) => s + (wide(t) ? 2 : 1), 0)
  if (registers < 0) registers = locals + ins
  if (locals < 0) locals = registers - ins
  if (registers > 200) return { reason: 'regs' }
  const reg = (r) => {
    r = r.trim()
    const n = +r.slice(1)
    if (r[0] === 'v') return n
    if (r[0] === 'p') return locals + n
    throw new Error(`寄存器 ${r}`)
  }
  // 第一遍：标签 → 指令序号；收集 switch 数据块
  const labels = {}
  const insns = []
  const pending = []
  const datas = {}
  const catches = [] // { cls|null, start, end, handler }（标签名，最后换算成指令号）
  let i = 0
  for (let li = 0; li < lines.length; li++) {
    const l = lines[li].trim()
    if (!l || SUPPORTED_SKIP.test(l) || /^\.(locals|registers)/.test(l)) continue
    if (l.startsWith(':')) {
      // switch 数据块紧跟在标签后
      const next = (lines[li + 1] || '').trim()
      if (next.startsWith('.array-data')) {
        const w = +next.split(/\s+/)[1]
        const vals = []
        li += 2
        while (!/^\s*\.end array-data/.test(lines[li])) {
          const t = lines[li].trim()
          if (t) vals.push(lit(t))
          li++
        }
        const b = Buffer.alloc(vals.length * w)
        vals.forEach((v, k) => {
          if (w === 1) b.writeUInt8(Number(BigInt.asUintN(8, v)), k)
          else if (w === 2) b.writeUInt16LE(Number(BigInt.asUintN(16, v)), k * 2)
          else if (w === 4) b.writeUInt32LE(Number(BigInt.asUintN(32, v)), k * 4)
          else b.writeBigUInt64LE(BigInt.asUintN(64, v), k * 8)
        })
        datas[l] = { w, n: vals.length, b }
        continue
      }
      if (next.startsWith('.packed-switch') || next.startsWith('.sparse-switch')) {
        const kind = next.startsWith('.packed') ? 'p' : 's'
        const first = kind === 'p' ? lit(next.split(/\s+/)[1]) : 0n
        const ents = []
        li += 2
        while (!/^\s*\.end (packed|sparse)-switch/.test(lines[li])) {
          const t = lines[li].trim()
          if (kind === 'p') ents.push({ key: first + BigInt(ents.length), label: t })
          else {
            const [k, lab] = t.split('->').map((x) => x.trim())
            ents.push({ key: lit(k), label: lab })
          }
          li++
        }
        datas[l] = ents
        continue
      }
      labels[l] = insns.length
      continue
    }
    let cm
    if ((cm = /^\.catch (\S+) \{(\S+) \.\. (\S+)\} (\S+)$/.exec(l))) {
      catches.push({ cls: cm[1], start: cm[2], end: cm[3], handler: cm[4] })
      continue
    }
    if ((cm = /^\.catchall \{(\S+) \.\. (\S+)\} (\S+)$/.exec(l))) {
      catches.push({ cls: null, start: cm[1], end: cm[2], handler: cm[3] })
      continue
    }
    if (l.startsWith('.')) return { reason: `directive ${l.split(/\s/)[0]}` }
    insns.push(l)
    i++
  }
  const out = []
  const emit = (op, a = 0, b = 0, c = 0, lv = 0n) => out.push({ op: OPI[op], a, b, c, lit: BigInt(lv) })
  const target = (lab) => {
    if (!(lab in labels)) throw new Error(`标签 ${lab}`)
    return labels[lab]
  }
  const fieldRef = (ref, isStatic) => {
    const m2 = /^(L[^;]+;|\[[^-]+)->([^:]+):(.+)$/.exec(ref)
    return { idx: pool.add('fields', ref + (isStatic ? '#s' : ''), { cls: m2[1], name: m2[2], sig: m2[3], isStatic }), type: FTYPE(m2[3][0]) }
  }
  try {
    for (const l of insns) {
      const sp = l.indexOf(' ')
      const opn = sp < 0 ? l : l.slice(0, sp)
      const rest = sp < 0 ? '' : l.slice(sp + 1)
      const args = rest.split(/,\s*(?![^{]*})/).map((x) => x.trim())
      let mm
      if (opn === 'nop') emit('NOP')
      else if (/^move(\/from16|\/16)?$/.test(opn)) emit('MOVE', reg(args[0]), reg(args[1]))
      else if (/^move-wide(\/from16|\/16)?$/.test(opn)) emit('MOVE_WIDE', reg(args[0]), reg(args[1]))
      else if (/^move-object(\/from16|\/16)?$/.test(opn)) emit('MOVE_OBJ', reg(args[0]), reg(args[1]))
      else if (opn === 'move-result') emit('MOVE_RESULT', reg(args[0]))
      else if (opn === 'move-result-wide') emit('MOVE_RESULT_WIDE', reg(args[0]))
      else if (opn === 'move-result-object') emit('MOVE_RESULT_OBJ', reg(args[0]))
      else if (opn === 'move-exception') emit('MOVE_EXC', reg(args[0]))
      else if (opn === 'monitor-enter') emit('MON_ENTER', reg(args[0]))
      else if (opn === 'monitor-exit') emit('MON_EXIT', reg(args[0]))
      else if (opn === 'return-void') emit('RET_VOID')
      else if (opn === 'return') emit('RET', reg(args[0]))
      else if (opn === 'return-wide') emit('RET_WIDE', reg(args[0]))
      else if (opn === 'return-object') emit('RET_OBJ', reg(args[0]))
      else if (/^const(\/4|\/16|\/high16)?$/.test(opn)) {
        // apktool 对 const/high16 显示的是移位后的完整值（如 0x3f800000），直接使用
        emit('CONST', reg(args[0]), 0, 0, BigInt.asIntN(32, lit(args[1])))
      } else if (/^const-wide(\/16|\/32|\/high16)?$/.test(opn)) {
        emit('CONST_WIDE', reg(args[0]), 0, 0, BigInt.asIntN(64, lit(args[1])))
      } else if (/^const-string(\/jumbo)?$/.test(opn)) {
        const sv = unescape(rest.slice(rest.indexOf('"') + 1, rest.lastIndexOf('"')))
        emit('CONST_STR', reg(args[0]), 0, 0, pool.add('strings', sv, sv))
      } else if (opn === 'const-class') emit('CONST_CLASS', reg(args[0]), 0, 0, pool.add('classes', args[1], args[1]))
      else if (opn === 'check-cast') emit('CHECK_CAST', reg(args[0]), 0, 0, pool.add('classes', args[1], args[1]))
      else if (opn === 'instance-of') emit('INSTANCE_OF', reg(args[0]), reg(args[1]), 0, pool.add('classes', args[2], args[2]))
      else if (opn === 'array-length') emit('ARRAY_LEN', reg(args[0]), reg(args[1]))
      else if (opn === 'new-instance') emit('NEW_INST', reg(args[0]), 0, 0, pool.add('classes', args[1], args[1]))
      else if (opn === 'new-array') emit('NEW_ARR', reg(args[0]), reg(args[1]), 0, pool.add('classes', args[2], args[2]))
      else if (opn === 'throw') emit('THROW', reg(args[0]))
      else if (/^goto(\/16|\/32)?$/.test(opn)) emit('GOTO', 0, 0, 0, target(args[0]))
      else if (opn === 'packed-switch' || opn === 'sparse-switch') {
        const ents = datas[args[1]]
        if (!ents) throw new Error('switch 数据')
        const t = pool.tables.push(ents.map((e) => ({ key: BigInt.asIntN(32, e.key), target: target(e.label) }))) - 1
        emit('SSWITCH', reg(args[0]), 0, 0, t)
      } else if (opn === 'fill-array-data') {
        const d = datas[args[1]]
        if (!d || !d.b) throw new Error('数组数据')
        emit('FILL_ARR', reg(args[0]), 0, 0, pool.arrays.push(d) - 1)
      } else if ((mm = /^cmp(l|g)-(float|double)$/.exec(opn))) emit(`CMP${mm[1].toUpperCase()}_${mm[2] === 'float' ? 'F' : 'D'}`, reg(args[0]), reg(args[1]), reg(args[2]))
      else if (opn === 'cmp-long') emit('CMP_L', reg(args[0]), reg(args[1]), reg(args[2]))
      else if ((mm = /^if-(eq|ne|lt|ge|gt|le)$/.exec(opn))) emit(`IF_${mm[1].toUpperCase()}`, reg(args[0]), reg(args[1]), 0, target(args[2]))
      else if ((mm = /^if-(eq|ne|lt|ge|gt|le)z$/.exec(opn))) emit(`IF_${mm[1].toUpperCase()}Z`, reg(args[0]), 0, 0, target(args[1]))
      else if ((mm = /^aget(-wide|-object|-boolean|-byte|-char|-short)?$/.exec(opn))) emit(`AGET${{ '-wide': '_WIDE', '-object': '_OBJ', '-boolean': '_Z', '-byte': '_B', '-char': '_C', '-short': '_S' }[mm[1] || ''] || ''}`, reg(args[0]), reg(args[1]), reg(args[2]))
      else if ((mm = /^aput(-wide|-object|-boolean|-byte|-char|-short)?$/.exec(opn))) emit(`APUT${{ '-wide': '_WIDE', '-object': '_OBJ', '-boolean': '_Z', '-byte': '_B', '-char': '_C', '-short': '_S' }[mm[1] || ''] || ''}`, reg(args[0]), reg(args[1]), reg(args[2]))
      else if ((mm = /^(i|s)(get|put)(-wide|-object|-boolean|-byte|-char|-short)?$/.exec(opn))) {
        const st = mm[1] === 's'
        const f = fieldRef(st ? args[1] : args[2], st)
        const op = `${mm[1].toUpperCase()}${mm[2].toUpperCase()}_${f.type}`
        if (st) emit(op, reg(args[0]), 0, 0, f.idx)
        else emit(op, reg(args[0]), reg(args[1]), 0, f.idx)
      } else if ((mm = /^invoke-(virtual|super|direct|static|interface)(\/range)?$/.exec(opn))) {
        const regsTxt = rest.slice(rest.indexOf('{') + 1, rest.indexOf('}')).trim()
        let regs = []
        if (mm[2]) {
          const [a, b] = regsTxt.split('..').map((x) => reg(x))
          for (let r = a; r <= b; r++) regs.push(r)
        } else if (regsTxt) regs = regsTxt.split(',').map((x) => reg(x))
        const ref = rest.slice(rest.indexOf('}') + 1).replace(/^\s*,\s*/, '')
        const m2 = /^(L[^;]+;|\[[^-]+)->([^(]+)(\(.*)$/.exec(ref)
        if (!m2) throw new Error(`方法引用 ${ref}`)
        // 宽类型参数只取首寄存器
        const sig = parseSig(m2[3])
        const real = []
        let k = 0
        if (mm[1] !== 'static') real.push(regs[k++])
        for (const t of sig.params) {
          real.push(regs[k])
          k += wide(t) ? 2 : 1
        }
        const mi = pool.add('methods', `${mm[1]}|${ref}`, { cls: m2[1], name: m2[2], sig: m2[3], kind: mm[1] })
        const al = pool.add('arglists', real.join(','), real)
        emit(`INV_${mm[1].toUpperCase()}`, 0, al, 0, mi)
      } else if (UNOPS[opn]) emit(UNOPS[opn], reg(args[0]), reg(args[1]))
      else if ((mm = /^(add|sub|mul|div|rem|and|or|xor|shl|shr|ushr)-(int|long|float|double)(\/2addr)?$/.exec(opn))) {
        if (mm[1] === 'rem' && (mm[2] === 'float' || mm[2] === 'double')) throw new Error('浮点取余')
        const op = `${BIN[mm[1]]}_${TSUF[mm[2]]}`
        if (!(op in OPI)) throw new Error(op)
        if (mm[3]) emit(op, reg(args[0]), reg(args[0]), reg(args[1]))
        else emit(op, reg(args[0]), reg(args[1]), reg(args[2]))
      } else if ((mm = /^(add|rsub|mul|div|rem|and|or|xor|shl|shr|ushr)-int\/lit(8|16)$/.exec(opn))) emit(`${mm[1] === 'rsub' ? 'RSUB' : BIN[mm[1]]}_IL`, reg(args[0]), reg(args[1]), 0, BigInt.asIntN(32, lit(args[2])))
      else throw new Error(`不支持的指令 ${opn}`)
    }
  } catch (e) {
    return { reason: e.message }
  }
  // 异常表：标签 → 指令号（smali 的 try 区间是 [起, 止)）
  let handlers
  try {
    handlers = catches.map((c) => ({ start: target(c.start), end: target(c.end), handler: target(c.handler), cls: c.cls ? pool.add('classes', c.cls, c.cls) + 1 : 0 }))
  } catch (e) {
    return { reason: e.message }
  }
  // 编码：随机排列的操作码 + 16 字节定长
  const code = Buffer.alloc(out.length * 16)
  out.forEach((x, k) => {
    code.writeUInt16LE(perm[x.op], k * 16)
    code.writeUInt16LE(x.a, k * 16 + 2)
    code.writeUInt16LE(x.b, k * 16 + 4)
    code.writeUInt16LE(x.c, k * 16 + 6)
    code.writeBigInt64LE(x.lit, k * 16 + 8)
  })
  return { code, registers, ins, params, ret, n: out.length, insns: out, handlers }
}

/** 生成替换后的方法体（桩）：参数装箱 → V.i(id, this, Object[]) → 返回值拆箱 */
export function stubBody(decl, sig, isStatic, id, vCls) {
  const { params, ret } = parseSig(sig)
  const ins = (isStatic ? 0 : 1) + params.reduce((s, t) => s + (wide(t) ? 2 : 1), 0)
  const L = []
  L.push(decl)
  L.push('    .locals 4')
  L.push(`    const v0, ${id}`)
  L.push(`    const v1, ${params.length}`)
  L.push('    new-array v1, v1, [Ljava/lang/Object;')
  let p = isStatic ? 0 : 1
  const box = { I: ['Integer', 'I'], J: ['Long', 'J'], F: ['Float', 'F'], D: ['Double', 'D'], Z: ['Boolean', 'Z'], B: ['Byte', 'B'], C: ['Character', 'C'], S: ['Short', 'S'] }
  params.forEach((t, k) => {
    const reg = `p${p}`
    if (box[t]) {
      const [cls, d] = box[t]
      L.push(`    invoke-static/range {${reg} .. ${wide(t) ? `p${p + 1}` : reg}}, Ljava/lang/${cls};->valueOf(${d})Ljava/lang/${cls};`)
      L.push('    move-result-object v3')
    } else L.push(`    move-object/from16 v3, ${reg}`)
    L.push(`    const v2, ${k}`)
    L.push('    aput-object v3, v1, v2')
    p += wide(t) ? 2 : 1
  })
  if (isStatic) L.push('    const/4 v2, 0x0')
  else L.push('    move-object/from16 v2, p0')
  L.push(`    invoke-static {v0, v2, v1}, ${vCls}->i(ILjava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;`)
  if (ret === 'V') L.push('    return-void')
  else {
    L.push('    move-result-object v0')
    const unbox = { I: ['Integer', 'intValue', 'I', 'return'], J: ['Long', 'longValue', 'J', 'return-wide'], F: ['Float', 'floatValue', 'F', 'return'], D: ['Double', 'doubleValue', 'D', 'return-wide'], Z: ['Boolean', 'booleanValue', 'Z', 'return'], B: ['Byte', 'byteValue', 'B', 'return'], C: ['Character', 'charValue', 'C', 'return'], S: ['Short', 'shortValue', 'S', 'return'] }
    if (unbox[ret]) {
      const [cls, mth, d, r] = unbox[ret]
      L.push(`    check-cast v0, Ljava/lang/${cls};`)
      L.push(`    invoke-virtual {v0}, Ljava/lang/${cls};->${mth}()${d}`)
      L.push(d === 'J' || d === 'D' ? '    move-result-wide v0' : '    move-result v0')
      L.push(`    ${r} v0`)
    } else {
      L.push(`    check-cast v0, ${ret}`)
      L.push('    return-object v0')
    }
  }
  L.push('.end method')
  void ins
  return L.join('\n')
}

/** 序列化：方法表 + 常量池 → 二进制（小端；字符串为 UTF-16） */
export function serialize(methods, pool) {
  const parts = []
  const u32 = (n) => {
    const b = Buffer.alloc(4)
    b.writeUInt32LE(n >>> 0)
    parts.push(b)
  }
  const str = (s) => {
    const b = Buffer.from(s, 'utf16le')
    u32(s.length)
    parts.push(b)
  }
  const utf = (s) => {
    const b = Buffer.from(s, 'utf8')
    u32(b.length)
    parts.push(b)
  }
  u32(0x564d5031) // 'VMP1'
  u32(pool.strings.length)
  for (const s of pool.strings) str(s)
  u32(pool.classes.length)
  for (const c of pool.classes) utf(c)
  u32(pool.fields.length)
  for (const f of pool.fields) {
    utf(f.cls)
    utf(f.name)
    utf(f.sig)
    u32(f.isStatic ? 1 : 0)
  }
  u32(pool.methods.length)
  for (const m of pool.methods) {
    utf(m.cls)
    utf(m.name)
    utf(m.sig)
    u32(['virtual', 'super', 'direct', 'static', 'interface'].indexOf(m.kind))
  }
  u32(pool.arglists.length)
  for (const a of pool.arglists) {
    u32(a.length)
    for (const r of a) u32(r)
  }
  u32(pool.tables.length)
  for (const t of pool.tables) {
    u32(t.length)
    for (const e of t) {
      u32(Number(BigInt.asUintN(32, e.key)))
      u32(e.target)
    }
  }
  u32(pool.arrays.length)
  for (const a of pool.arrays) {
    u32(a.w)
    u32(a.n)
    parts.push(a.b)
    if (a.b.length % 4) parts.push(Buffer.alloc(4 - (a.b.length % 4)))
  }
  u32(methods.length)
  for (const m of methods) {
    u32(m.registers)
    u32(m.ins)
    u32(m.isStatic ? 1 : 0)
    utf(m.cls)
    utf(m.sigFull)
    // Java2C 方法：代码已编进原生核心，数据里不放字节码
    u32(m.j2c ? 0 : m.n)
    if (!m.j2c) parts.push(m.code)
    // 异常表（Java2C 方法同样按它跳转）
    u32((m.handlers || []).length)
    for (const h of m.handlers || []) {
      u32(h.start)
      u32(h.end)
      u32(h.handler)
      u32(h.cls)
    }
  }
  return Buffer.concat(parts)
}

/** 每次加固随机的操作码排列（规范序号 → 编码值），以及给原生核心的逆表 */
export function makePerm() {
  const vals = [...Array(OPS.length).keys()].map((i) => i)
  const enc = new Array(OPS.length)
  const used = new Set()
  for (let i = 0; i < OPS.length; i++) {
    let v
    do v = randomBytes(2).readUInt16LE(0) & 0x3ff
    while (used.has(v))
    used.add(v)
    enc[i] = v
  }
  void vals
  return enc
}

/** 选中方法的匹配器：include 项为「类全名」「类全名#方法名」「包名.*」，可用 * 通配 */
export function vmpMatcher(include = []) {
  const rx = include.map((p) => {
    const [c, mth] = String(p).split('#')
    const esc = (x) => x.replace(/[.+?^${}()|[\]\\$]/g, '\\$&').replace(/\*/g, '.*')
    return new RegExp(`^${esc(c)}#${mth ? esc(mth) : '.*'}$`)
  })
  return (cls, name) => rx.some((r) => r.test(`${cls}#${name}`))
}
const AUTO = /(encrypt|decrypt|crypt|sign|verify|token|secret|passw|pwd|license|licence|auth|hash|digest|cipher|checksum|key)/i

/**
 * 虚拟化一个 smali 文件里选中的方法（原地替换为桩），返回新源码与计数
 * st = { pool, perm, methods: [], vCls, match, auto, max, reasons }
 */
export function virtualizeSmali(src, st) {
  const cm = /^\.class[^\n]*? (L[^;\s]+;)\s*$/m.exec(src)
  if (!cm) return { src, n: 0 }
  const cls = cm[1]
  const dotted = cls.slice(1, -1).replace(/\//g, '.')
  let n = 0
  const out = src.replace(/^(\.method ([^\n]*))\n([\s\S]*?)^\.end method$/gm, (whole, decl, mods, body) => {
    if (st.methods.length >= st.max) return whole
    const mm = /(\S+?)(\([^)]*\)\S+)$/.exec(mods)
    if (!mm) return whole
    const [, name, sig] = mm
    const j2c = !!st.j2cMatch && (st.j2cMatch(dotted, name) || (st.j2cAuto && AUTO.test(name)))
    const picked = j2c || st.match(dotted, name) || (st.auto && AUTO.test(name))
    if (!picked) return whole
    const isStatic = /\bstatic\b/.test(mods)
    const r = encodeMethod({ decl, body, cls, name, sig, isStatic }, st.pool, st.perm)
    if (!r.code) {
      if (st.match(dotted, name) || j2c) st.reasons.push(`${dotted}#${name}: ${r.reason}`)
      return whole
    }
    const id = st.methods.length
    st.methods.push({ ...r, isStatic, cls, sigFull: sig, name, j2c })
    n++
    return stubBody(decl, sig, isStatic, id, st.vCls)
  })
  return { src: out, n }
}

/**
 * Java2C（BK-005）：把选中方法的虚拟指令直接生成 C 代码，编进原生核心（每条指令一段、操作数是编译期常量、跳转为 goto），
 * 安装包里不再有这些方法的任何字节码。每种指令的 C 语义直接取自解释器 vm.inc 的同一段代码，保证与解释执行逐条一致。
 * methods = [{ id, insns: [{op, a, b, c, lit}] }]；返回 j2c.inc 源码
 */
export function java2cSource(vmInc, methods) {
  const start = vmInc.indexOf('    pc++;\n    switch (op) {\n')
  const end = vmInc.indexOf('      default: vthrow(env, "java/lang/IllegalStateException", "vmp-op"); goto done;')
  if (start < 0 || end < 0) throw new Error('vm.inc 结构变化，无法生成 Java2C')
  const body = vmInc.slice(start + '    pc++;\n    switch (op) {\n'.length, end)
  // 按顶层（6 格缩进）的 case / 宏调用切段，记录每段覆盖的操作码
  const segs = []
  let cur = null
  for (const line of body.split('\n')) {
    if (/^      (case OP_|B[IJL]\(OP_)/.test(line)) {
      cur = { text: [], ops: new Set() }
      segs.push(cur)
    }
    if (!cur || /^#define B[IJL]\(/.test(line)) continue
    cur.text.push(line)
    if (cur.text.length === 1) {
      for (const m of line.matchAll(/case (OP_\w+):/g)) cur.ops.add(m[1])
      const mm = /^      B[IJL]\((OP_\w+),/.exec(line)
      if (mm) cur.ops.add(mm[1])
      // 同一行之后还有 case 标签（多标签共用一段）
    }
  }
  const segOf = new Map()
  for (const sg of segs) for (const op of sg.ops) segOf.set(op, sg.text.join('\n'))
  const pro = vmInc.slice(vmInc.indexOf('  if ((*env)->PushLocalFrame(env, 64) != 0) return 0;', vmInc.indexOf('static jobject JNICALL n_vm(')), vmInc.indexOf('  size_t clen = (size_t)rec->n * 16;'))
  const unbox = vmInc.slice(vmInc.indexOf('  {\n    jsize na = args ?'), vmInc.indexOf('  uint32_t pc = 0, last = 0, steps = 0;'))
  // 整理局部引用的代码块（vm.inc 里 if 条件那一行之后、last = pc 之前）；条件由这里按 Java2C 的执行方式重写
  const cStart = vmInc.indexOf('\n', vmInc.indexOf('    if (g_lowref ? ++steps >= 32 : (pc <= last && ++steps >= 128)) {')) + 1
  if (cStart <= 0) throw new Error('vm.inc 里找不到局部引用整理代码')
  const compact = '    if (g_lowref ? steps >= 32 : (pc <= last && ++steps >= 128)) {\n' + vmInc.slice(cStart, vmInc.indexOf('    last = pc;\n', cStart))
  const macros = [...vmInc.matchAll(/^#define (B[IJL])\(OPN, expr\).*$/gm)]
  const L = ['/* 自动生成：Java2C 方法（每条虚拟指令一段 C 代码） */', ...macros.map((m) => m[0])]
  const lit = (v) => `(int64_t)${BigInt.asUintN(64, BigInt(v))}ULL`
  for (const m of methods) {
    L.push(`static jobject j2c_${m.id}(JNIEnv *env, jint id, jobject self, jobjectArray args) {`)
    L.push('  vm_boxinit(env);\n  vrec_t *rec = &g_vr[id];')
    L.push(pro)
    L.push(unbox)
    L.push('  uint32_t pc = 0, last = 0, steps = 0;\n  inloop = 1;\ndispatch:')
    L.push(compact)
    L.push('    last = pc;')
    L.push(`  switch (pc) {\n${m.insns.map((_, i) => `    case ${i}: goto L${i};`).join('\n')}\n    default: goto done;\n  }`)
    m.insns.forEach((x, i) => {
      const name = OPS[x.op]
      const seg = segOf.get(`OP_${name}`)
      if (!seg) throw new Error(`Java2C 不支持指令 ${name}`)
      L.push(`L${i}: {\n  const uint32_t op = OP_${name}, a = ${x.a}, b = ${x.b}, c = ${x.c};\n  const int64_t lv = ${lit(x.lit)};\n  (void)op; (void)a; (void)b; (void)c; (void)lv;\n  pc = ${i + 1};\n  switch (op) {\n${seg}\n    default: break;\n  }\n  if (pc != ${i + 1}) goto dispatch;\n  if (g_lowref && ++steps >= 32) goto dispatch;\n}`)
    })
    L.push('  goto done;\ndone:\n  VM_CATCH(dispatch)\n  return (*env)->PopLocalFrame(env, result);\n}\n')
  }
  const n = methods.length ? Math.max(...methods.map((m) => m.id)) + 1 : 0
  for (const m of macros) L.push(`#undef ${m[1]}`)
  L.push(`#define J2C_N ${n}`)
  L.push(`static jobject (*const g_j2c[${Math.max(1, n)}])(JNIEnv *, jint, jobject, jobjectArray) = {${Array.from({ length: Math.max(1, n) }, (_, i) => (methods.some((m) => m.id === i) ? `j2c_${i}` : '0')).join(', ')}};`)
  return L.join('\n')
}
