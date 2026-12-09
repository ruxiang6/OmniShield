// 安卓 DEX 控制流平坦化（BK-007，smali 层）：把方法切成若干代码块打乱顺序，块与块之间经「状态寄存器 + sparse-switch 分发」跳转。
// 能通过 ART 校验器的关键：只在「没有任何局部寄存器存活」的位置切块（存活的只能是方法内从不被改写的参数寄存器），
// 这样分发块合并各前驱的寄存器类型时，冲突的都是之后不会再读的死寄存器；状态寄存器复用一个在切点处必然已死的局部寄存器。
// 跳过：构造函数（未初始化 this 的类型变化）、含 try / catch、含 monitor、过大（分支偏移上限）或含未识别指令的方法。
import { randomBytes } from 'crypto'

const NOFALL = /^(goto|return|throw)/
const WIDE_DEF = /^(move-wide|move-result-wide|const-wide|aget-wide|iget-wide|sget-wide)/
const r32 = () => randomBytes(4).readInt32LE(0)

function regsOf(s) {
  const out = []
  const m = /\{([^}]*)\}/.exec(s)
  if (m) {
    const t = m[1].trim()
    if (t.includes('..')) {
      const [a, b] = t.split('..').map((x) => x.trim())
      out.push({ range: [a, b] })
    } else if (t) for (const x of t.split(',')) out.push(x.trim())
  }
  return out
}

/** 每条指令的定义 / 使用寄存器（寄存器名 vN / pN 已换成编号），无法识别返回 null */
function defUse(op, args, reg) {
  const R = (x) => reg(x)
  const W = (x) => [reg(x), reg(x) + 1]
  const a = args
  const wideOp = (o) => /-(long|double)(\/|$)/.test(o) || /-wide/.test(o)
  if (op === 'nop' || op === 'return-void' || /^goto/.test(op)) return { d: [], u: [] }
  if (/^move-result(-wide|-object)?$/.test(op) || op === 'move-exception') return { d: op === 'move-result-wide' ? W(a[0]) : [R(a[0])], u: [] }
  if (/^move(-wide|-object)?(\/from16|\/16)?$/.test(op)) return op.startsWith('move-wide') ? { d: W(a[0]), u: W(a[1]) } : { d: [R(a[0])], u: [R(a[1])] }
  if (op === 'return' || op === 'return-object' || op === 'throw' || /^(packed|sparse)-switch$/.test(op) || op === 'fill-array-data') return { d: [], u: [R(a[0])] }
  if (op === 'return-wide') return { d: [], u: W(a[0]) }
  if (/^const(-wide)?(\/4|\/16|\/32|\/high16)?$/.test(op)) return { d: op.startsWith('const-wide') ? W(a[0]) : [R(a[0])], u: [] }
  if (/^const-(string|class|method-handle|method-type)/.test(op) || op === 'new-instance' || /^sget/.test(op)) return { d: WIDE_DEF.test(op) ? W(a[0]) : [R(a[0])], u: [] }
  if (op === 'check-cast') return { d: [R(a[0])], u: [R(a[0])] }
  if (op === 'instance-of' || op === 'array-length' || op === 'new-array') return { d: [R(a[0])], u: [R(a[1])] }
  if (/^if-[a-z]+z$/.test(op)) return { d: [], u: [R(a[0])] }
  if (/^if-/.test(op)) return { d: [], u: [R(a[0]), R(a[1])] }
  if (/^cmp/.test(op)) return { d: [R(a[0])], u: op === 'cmp-long' || op === 'cmpl-double' || op === 'cmpg-double' ? [...W(a[1]), ...W(a[2])] : [R(a[1]), R(a[2])] }
  if (/^aget/.test(op)) return { d: op === 'aget-wide' ? W(a[0]) : [R(a[0])], u: [R(a[1]), R(a[2])] }
  if (/^aput/.test(op)) return { d: [], u: [...(op === 'aput-wide' ? W(a[0]) : [R(a[0])]), R(a[1]), R(a[2])] }
  if (/^iget/.test(op)) return { d: op === 'iget-wide' ? W(a[0]) : [R(a[0])], u: [R(a[1])] }
  if (/^iput/.test(op)) return { d: [], u: [...(op === 'iput-wide' ? W(a[0]) : [R(a[0])]), R(a[1])] }
  if (/^sput/.test(op)) return { d: [], u: op === 'sput-wide' ? W(a[0]) : [R(a[0])] }
  if (/^(invoke-|filled-new-array)/.test(op)) return 'list'
  const un = /^(neg|not)-(int|long|float|double)$|^(int|long|float|double)-to-(int|long|float|double|byte|char|short)$/.exec(op)
  if (un) {
    const srcW = un[2] ? un[2] === 'long' || un[2] === 'double' : un[3] === 'long' || un[3] === 'double'
    const dstW = un[2] ? srcW : un[4] === 'long' || un[4] === 'double'
    return { d: dstW ? W(a[0]) : [R(a[0])], u: srcW ? W(a[1]) : [R(a[1])] }
  }
  const bin = /^(add|sub|mul|div|rem|and|or|xor|shl|shr|ushr|rsub)-(int|long|float|double)(\/2addr|\/lit8|\/lit16)?$/.exec(op)
  if (bin) {
    const w = bin[2] === 'long' || bin[2] === 'double'
    const shift = /^(shl|shr|ushr)$/.test(bin[1])
    if (bin[3] === '/lit8' || bin[3] === '/lit16') return { d: [R(a[0])], u: [R(a[1])] }
    if (bin[3] === '/2addr') return { d: w ? W(a[0]) : [R(a[0])], u: [...(w ? W(a[0]) : [R(a[0])]), ...(w && !shift ? W(a[1]) : [R(a[1])])] }
    return { d: w ? W(a[0]) : [R(a[0])], u: [...(w ? W(a[1]) : [R(a[1])]), ...(w && !shift ? W(a[2]) : [R(a[2])])] }
  }
  void wideOp
  return null
}

/** 指令定义的寄存器类型（描述符）；'0' 零常量，'*b/*B/*C/*S/*I' 按取值分档的非零常量，'*W' 宽常量，'X' = 无法确定 */
function defType(op, rest, prevIns) {
  if (/^const(\/4|\/16|\/high16)?$/.test(op) || op === 'const') {
    // 非零常量按取值范围分档：合并后的常量区间要对之后的用法（boolean / byte / char / short / int）仍合法
    const m = /,\s*(-?)(0x[0-9a-fA-F]+|\d+)\s*$/.exec(rest)
    if (!m) return 'X'
    const v = Number(BigInt.asIntN(32, BigInt(m[2]) * (m[1] ? -1n : 1n)))
    if (v === 0) return '0'
    if (v === 1) return '*b'
    if (v >= -128 && v <= 127) return '*B'
    if (v >= 0 && v <= 0xffff) return '*C'
    if (v >= -32768 && v <= 32767) return '*S'
    return '*I'
  }
  if (/^const-wide/.test(op)) return '*W'
  if (/^const-string/.test(op)) return 'Ljava/lang/String;'
  if (op === 'const-class') return 'Ljava/lang/Class;'
  if (op === 'new-array' || op === 'check-cast') return rest.split(',').pop().trim()
  if (op === 'instance-of') return 'Z'
  if (op === 'array-length' || /^cmp/.test(op)) return 'I'
  if (/^move-result/.test(op)) {
    if (!prevIns) return 'X'
    if (/^filled-new-array/.test(prevIns.op)) return prevIns.rest.split(',').pop().trim()
    const m = /\)(\S+)\s*$/.exec(prevIns.rest)
    return m ? m[1] : 'X'
  }
  if (/^[is]get/.test(op)) {
    const m = /:(\S+)\s*$/.exec(rest)
    return m ? m[1] : 'X'
  }
  const ag = { 'aget-boolean': 'Z', 'aget-byte': 'B', 'aget-char': 'C', 'aget-short': 'S' }
  if (ag[op]) return ag[op]
  const un = /^(neg|not)-(int|long|float|double)$|^(int|long|float|double)-to-(int|long|float|double|byte|char|short)$/.exec(op)
  const T = { int: 'I', long: 'J', float: 'F', double: 'D', byte: 'B', char: 'C', short: 'S' }
  if (un) return T[un[2] || un[4]]
  const bin = /^(add|sub|mul|div|rem|and|or|xor|shl|shr|ushr|rsub)-(int|long|float|double)(\/2addr|\/lit8|\/lit16)?$/.exec(op)
  if (bin) return T[bin[2]]
  return 'X'
}

/** 平坦化一个方法体（.method 行之后到 .end method 之前的文本）。返回 { body, chunks } 或 { skip } */
export function flattenMethod(decl, body, opts = {}) {
  const res = flattenMethod0(decl, body, opts)
  if (opts.stats && res.skip) opts.stats[res.skip.split(' ')[0]] = (opts.stats[res.skip.split(' ')[0]] || 0) + 1
  return res
}
function flattenMethod0(decl, body, opts = {}) {
  if (/\b(abstract|native)\b/.test(decl) || /\s<init>\(/.test(decl) || /\s<clinit>\(/.test(decl)) return { skip: 'ctor' }
  if (/^\s*\.catch/m.test(body) || /\bmonitor-(enter|exit)\b/.test(body)) return { skip: 'try/monitor' }
  const lm = /^\s*\.locals (\d+)/m.exec(body)
  if (!lm) return { skip: 'registers' }
  const locals = +lm[1]
  if (locals < 1) return { skip: 'no-local' }
  const sig = /\(([^)]*)\)/.exec(decl)[1]
  let ins = /\bstatic\b/.test(decl) ? 0 : 1
  for (let s = sig, i = 0; i < s.length; i++) {
    let c = s[i]
    while (c === '[') c = s[++i]
    if (c === 'L') i = s.indexOf(';', i)
    ins += (s[i] === 'J' || s[i] === 'D') && s[i - 1] !== '[' ? 2 : 1
  }
  const reg = (x) => {
    x = x.trim()
    if (x[0] === 'v') return +x.slice(1)
    if (x[0] === 'p') return locals + +x.slice(1)
    throw new Error('reg ' + x)
  }
  // 拆行：指令 / 标签 / 伪指令数据块（switch 表、数组数据，原样保留到方法末尾）
  const lines = body.split('\n')
  const items = [] // { kind: 'ins'|'label'|'dir', text, op, args }
  const payloads = []
  const header = []
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim()
    if (!t || t.startsWith('#')) continue
    if (/^\.(locals|param|end param|annotation|end annotation)/.test(t) || (/^\s*(value|name|accessFlags)\s*=/.test(lines[i]) && items.length === 0)) {
      // 方法头部的注解 / 参数注解块：原样放在前面
      if (t.startsWith('.annotation') || t.startsWith('.param')) {
        const endTag = t.startsWith('.annotation') ? '.end annotation' : '.end param'
        const blk = [lines[i]]
        if (!(t.startsWith('.param') && !lines[i + 1]?.trim().startsWith('.annotation'))) {
          while (i + 1 < lines.length && lines[i].trim() !== endTag) blk.push(lines[++i])
        }
        header.push(blk.join('\n'))
      } else if (t.startsWith('.locals')) header.push(lines[i])
      continue
    }
    if (/^\.(local|end local|restart local|prologue|epilogue|source)\b/.test(t)) continue
    if (t.startsWith(':')) {
      const nx = (lines[i + 1] || '').trim()
      if (/^\.(packed-switch|sparse-switch|array-data)/.test(nx)) {
        const blk = [lines[i]]
        const endRe = /^\.end (packed-switch|sparse-switch|array-data)/
        i++
        while (i < lines.length && !endRe.test(lines[i].trim())) blk.push(lines[i++])
        blk.push(lines[i])
        payloads.push(blk.join('\n'))
        continue
      }
      items.push({ kind: 'label', text: t })
      continue
    }
    if (t.startsWith('.line')) {
      items.push({ kind: 'dir', text: t })
      continue
    }
    if (t.startsWith('.')) return { skip: `directive ${t.split(' ')[0]}` }
    const sp = t.indexOf(' ')
    const op = sp < 0 ? t : t.slice(0, sp)
    const rest = sp < 0 ? '' : t.slice(sp + 1)
    items.push({ kind: 'ins', text: t, op, rest, args: rest.replace(/\{[^}]*\}/, '').split(',').map((x) => x.trim()).filter((x) => /^[vp]\d+$/.test(x)), list: regsOf(rest) })
  }
  const insIdx = items.map((x, i) => (x.kind === 'ins' ? i : -1)).filter((i) => i >= 0)
  if (insIdx.length < (opts.minIns || 8) || insIdx.length > (opts.maxIns || 1500)) return { skip: 'size' }
  // 定义 / 使用
  const nregs = locals + ins
  for (const i of insIdx) {
    const it = items[i]
    let du
    try {
      du = defUse(it.op, it.args, reg)
      if (du === 'list') {
        const u = []
        for (const x of it.list) {
          if (typeof x === 'string') u.push(reg(x))
          else for (let r = reg(x.range[0]); r <= reg(x.range[1]); r++) u.push(r)
        }
        du = { d: [], u }
      }
    } catch {
      du = null
    }
    if (!du) return { skip: `op ${it.op}` }
    it.d = du.d
    it.u = du.u
  }
  // 方法内被改写过的参数寄存器（不能算「只读参数」）
  const written = new Set()
  for (const i of insIdx) for (const r of items[i].d) written.add(r)
  // 控制流：标签位置、payload 里的跳转目标
  const labelAt = new Map()
  items.forEach((x, i) => x.kind === 'label' && labelAt.set(x.text, i))
  const payloadTargets = new Map()
  for (const p of payloads) {
    const name = p.split('\n')[0].trim()
    payloadTargets.set(name, [...p.matchAll(/(:[\w$]+)\s*$/gm)].map((m) => m[1]).filter((l) => l !== name))
  }
  const nextIns = (i) => {
    for (let k = i + 1; k < items.length; k++) if (items[k].kind === 'ins') return k
    return -1
  }
  const succ = (i) => {
    const it = items[i]
    const out = []
    if (!NOFALL.test(it.op)) {
      const n = nextIns(i)
      if (n >= 0) out.push(n)
    }
    const lab = /(:[\w$]+)\s*$/.exec(it.rest || '')
    if (lab && (/^(goto|if-)/.test(it.op))) {
      const n = labelAt.has(lab[1]) ? nextIns(labelAt.get(lab[1])) : -1
      if (n >= 0) out.push(n)
    }
    if (/^(packed|sparse)-switch$/.test(it.op) && lab) for (const t of payloadTargets.get(lab[1]) || []) if (labelAt.has(t)) out.push(nextIns(labelAt.get(t)))
    return out
  }
  // 逆向数据流求每条指令入口处的存活寄存器
  const liveIn = new Map(insIdx.map((i) => [i, new Set()]))
  let changed = true
  for (let iter = 0; changed && iter < 200; iter++) {
    changed = false
    for (let k = insIdx.length - 1; k >= 0; k--) {
      const i = insIdx[k]
      const it = items[i]
      const out = new Set()
      for (const s of succ(i)) for (const r of liveIn.get(s) || []) out.add(r)
      for (const r of it.d) out.delete(r)
      for (const r of it.u) out.add(r)
      const cur = liveIn.get(i)
      if (out.size !== cur.size || [...out].some((r) => !cur.has(r))) {
        liveIn.set(i, out)
        changed = true
      }
    }
  }
  // 流敏感类型推导：每条指令入口处各寄存器的类型（描述符；'*' 常量通配；'U…' 未初始化对象；'H' 宽类型高半；'X' 冲突 / 未知）
  const sigTypes = []
  {
    let s0 = sig
    while (s0) {
      let i2 = 0
      while (s0[i2] === '[') i2++
      if (s0[i2] === 'L') i2 = s0.indexOf(';', i2)
      sigTypes.push(s0.slice(0, i2 + 1))
      s0 = s0.slice(i2 + 1)
    }
  }
  const entry = new Map()
  {
    let r = locals
    if (!/\bstatic\b/.test(decl)) entry.set(r++, opts.cls ? `L${opts.cls.replace(/\./g, '/')};` : 'X')
    for (const t of sigTypes) {
      entry.set(r, t)
      if (t === 'J' || t === 'D') entry.set(r + 1, 'H')
      r += t === 'J' || t === 'D' ? 2 : 1
    }
  }
  const isW = (t) => t === 'J' || t === 'D' || t === '*W'
  const nc = (t) => typeof t === 'string' && t[0] === '*' && t !== '*W'
  const join = (a, b) => {
    const out = new Map()
    for (const [r, t] of a) {
      if (!b.has(r)) continue
      const u = b.get(r)
      if (t === u) out.set(r, t)
      else if (t === '0' && !isW(u) && u !== 'H') out.set(r, u)
      else if (u === '0' && !isW(t) && t !== 'H') out.set(r, t)
      else if (nc(t) && /^[IZBCSF]$/.test(u)) out.set(r, u)
      else if (nc(u) && /^[IZBCSF]$/.test(t)) out.set(r, t)
      else if (nc(t) && nc(u)) out.set(r, '*I')
      else if (t === '*W' && isW(u)) out.set(r, u)
      else if (u === '*W' && isW(t)) out.set(r, t)
      else out.set(r, 'X')
    }
    return out
  }
  const transfer = (k, m) => {
    const it = items[insIdx[k]]
    const o = new Map(m)
    if (!it.d.length) {
      if (it.op === 'invoke-direct' && /-><init>\(/.test(it.rest) && it.u.length) {
        const t = o.get(it.u[0])
        // 只初始化同一分配点的对象（两个同类型的 new-instance 不能混为一谈）
        if (t && t[0] === 'U') for (const [r, x] of o) if (x === t) o.set(r, t.slice(1, t.lastIndexOf('@')))
      }
      return o
    }
    let t
    if (/^move(-object|-wide)?(\/from16|\/16)?$/.test(it.op)) t = m.get(it.u[0]) ?? 'X'
    else if (/^aget/.test(it.op)) {
      const at = m.get(it.u[0]) || ''
      t = at[0] === '[' ? at.slice(1) : 'X'
      if (it.op === 'aget' && !/^[IF]$/.test(t)) t = 'X'
    } else if (it.op === 'new-instance') t = 'U' + it.rest.split(',').pop().trim() + '@' + k
    else t = defType(it.op, it.rest, k > 0 ? items[insIdx[k - 1]] : null)
    // 覆盖一个宽寄存器的高 / 低半：另一半失效
    for (const r of it.d) {
      if (o.get(r - 1) && isW(o.get(r - 1)) && !it.d.includes(r - 1)) o.set(r - 1, 'X')
      if (o.get(r) && isW(o.get(r)) && !it.d.includes(r + 1)) o.set(r + 1, 'X')
    }
    o.set(it.d[0], t)
    if (it.d.length === 2) o.set(it.d[1], 'H')
    return o
  }
  const tin = new Map()
  const kOf = new Map(insIdx.map((i, k) => [i, k]))
  tin.set(0, entry)
  const work = [0]
  let guard = 0
  while (work.length && guard++ < 200000) {
    const k = work.pop()
    const out = transfer(k, tin.get(k))
    for (const si of succ(insIdx[k])) {
      const sk = kOf.get(si)
      if (sk === undefined) continue
      const prev = tin.get(sk)
      const nx = prev ? join(prev, out) : out
      if (!prev || nx.size !== prev.size || [...nx].some(([r, t]) => prev.get(r) !== t)) {
        tin.set(sk, nx)
        work.push(sk)
      }
    }
  }
  const goodT = (t) => t !== undefined && t !== 'X' && t[0] !== 'U'
  // 切点：入口处存活的寄存器类型都确定，且与已选切点一致（参数寄存器还须与签名类型一致：方法入口这条边带的是签名类型）
  const G = new Map()
  const cuts = []
  for (let k = 1; k < insIdx.length; k++) {
    const i = insIdx[k]
    const prev = items[insIdx[k - 1]]
    if (/^(invoke-|filled-new-array)/.test(prev.op) || /^move-(result|exception)/.test(items[i].op)) continue
    const tm = tin.get(k)
    if (!tm) continue
    const live = [...liveIn.get(i)]
    let ok = true
    for (const r of live) {
      let t = tm.get(r)
      if (t === 'H' && !isW(tm.get(r - 1))) t = 'X'
      const g = G.get(r)
      const prim = (x) => /^[IZBCSF]$/.test(x)
      // 分发块汇合所有块尾：同一寄存器在各切点的类型合并后必须对每处后续使用都合法。
      // 常量（0 / 非零）与具体类型合并会变成那个具体类型（如 0 + CharSequence = CharSequence，之后当 boolean 用即校验失败），所以窄类型只接受完全相同
      const compat = (x, y) => x === y
      if (!goodT(t) || (g !== undefined && !compat(g, t)) || (r >= locals && !compat(entry.get(r), t))) ok = false
      if (!ok) break
    }
    if (!ok) continue
    cuts.push(k)
    for (const r of live) {
      const t = tm.get(r)
      if (!G.has(r)) G.set(r, t)
    }
  }
  const types = G
  // 每块至少 minChunk 条指令，最多 maxChunks 块
  const chosen = []
  let lastK = 0
  for (const k of cuts) if (k - lastK >= (opts.minChunk || 3) && insIdx.length - k >= 2) chosen.push((lastK = k))
  const pick = chosen.slice(0, (opts.maxChunks || 16) - 1)
  if (opts.debug) opts.debug.push({ cuts: cuts.length, ins: insIdx.length })
  if (pick.length < 2) return { skip: 'no-cut' }
  // 按切点把 items 切块（块从切点指令前的标签 / .line 开始）
  const startAt = pick.map((k) => {
    let s = insIdx[k]
    while (s > 0 && items[s - 1].kind !== 'ins') s--
    return s
  })
  const bounds = [0, ...startAt, items.length]
  const chunks = []
  for (let c = 0; c + 1 < bounds.length; c++) chunks.push(items.slice(bounds[c], bounds[c + 1]))
  // 在任一选中切点存活的局部寄存器：方法入口先置 0（零常量与任何同宽类型兼容，分发块合并类型时一致）
  const liveAtCuts = new Set()
  for (const k of pick) for (const r of liveIn.get(insIdx[k])) liveAtCuts.add(r)
  // 状态寄存器：任何切点都不存活的局部寄存器
  let sReg = -1
  const wideAt = (r) => { const t = types.get(r); return t === 'J' || t === 'D' || t === '*W' }
  for (let r = 0; r < Math.min(locals, 256); r++) {
    if (liveAtCuts.has(r) || (r > 0 && liveAtCuts.has(r - 1) && wideAt(r - 1))) continue
    sReg = r
    break
  }
  // 没有空闲局部寄存器：寄存器总数 < 16 时加一个局部寄存器做状态寄存器（参数仍按 pN 引用，不受影响；全部寄存器仍在 4 位编号内）
  let bump = false
  if (sReg < 0) {
    if (locals + ins + 1 > 16) return { skip: 'no-state-reg' }
    bump = true
  }
  const nm = (r) => (r < locals ? `v${r}` : `p${r - locals}`)
  const init = []
  for (const r of [...liveAtCuts].filter((x) => x < locals).sort((x, y) => x - y)) {
    const t = types.get(r)
    if (t === 'H') continue
    if (r > 255) return { skip: 'reg>255' }
    if (t === 'J' || t === 'D' || t === '*W') init.push(`    const-wide/16 ${nm(r)}, 0x0`)
    else init.push(`    const/16 ${nm(r)}, 0x0`)
  }
  const tag = randomBytes(3).toString('hex')
  const ids = chunks.map(() => r32())
  const S = bump ? `v${locals}` : `v${sReg}`
  const disp = `:slb_d_${tag}`
  const sw = `:slb_s_${tag}`
  const hdr = bump ? header.map((h) => h.replace(/^(\s*\.locals )(\d+)/, (m, a2, b2) => a2 + (+b2 + 1))) : header
  // 方法入口直接跳到第一块（不经分发：入口状态是参数类型，不参与分发块的类型合并）
  const out = [...hdr, ...init, `    goto/32 :slb_c0_${tag}`]
  const emit = chunks.map((ch, c) => {
    const L = [`    :slb_c${c}_${tag}`]
    for (const it of ch) L.push(`    ${it.text}`)
    const lastIns = [...ch].reverse().find((x) => x.kind === 'ins')
    if (c + 1 < chunks.length && lastIns && !NOFALL.test(lastIns.op)) {
      // 这条边上不存活、但别的切点会用到的寄存器置 0：分发块合并类型时只剩一致的类型或零常量
      const liveHere = liveIn.get(insIdx[pick[c]])
      for (const r of [...liveAtCuts].sort((x, y) => x - y)) {
        if (liveHere.has(r) || types.get(r) === 'H') continue
        L.push(isW(types.get(r)) ? `    const-wide/16 ${nm(r)}, 0x0` : `    const/16 ${nm(r)}, 0x0`)
      }
      L.push(`    const ${S}, ${ids[c + 1]}`, `    goto/32 ${disp}`)
    }
    return L.join('\n')
  })
  // 打乱块顺序
  for (let i = emit.length - 1; i > 0; i--) {
    const j = randomBytes(1)[0] % (i + 1)
    ;[emit[i], emit[j]] = [emit[j], emit[i]]
  }
  out.push(`    ${disp}`, `    sparse-switch ${S}, ${sw}`, `    goto/32 :slb_c1_${tag}`, ...emit)
  const pairs = ids.map((id, c) => [id, c]).filter(([, c]) => c > 0).sort((x, y) => x[0] - y[0])
  out.push(`    ${sw}`, '    .sparse-switch', ...pairs.map(([id, c]) => `        ${id} -> :slb_c${c}_${tag}`), '    .end sparse-switch', ...payloads)
  void nregs
  return { body: '\n' + out.join('\n') + '\n', chunks: chunks.length }
}

/** 平坦化 smali 文件里选中的方法；match(类名, 方法名) 为 null 时处理全部方法 */
export function flattenSmali(src, opts = {}) {
  let n = 0
  let blocks = 0
  const cm = /^\.class[^\n]*? L([^;\s]+);\s*$/m.exec(src)
  const cls = cm ? cm[1].replace(/\//g, '.') : ''
  const out = src.replace(/^(\.method ([^\n]*))\n([\s\S]*?)^\.end method$/gm, (whole, decl, mods, body) => {
    const name = (/(\S+?)\(/.exec(mods) || [])[1] || ''
    if (opts.match && !opts.match(cls, name)) return whole
    if (opts.budget && opts.budget.left <= 0) return whole
    let r
    try {
      r = flattenMethod(decl, body, { ...opts, cls })
    } catch {
      return whole
    }
    if (r.skip) return whole
    n++
    blocks += r.chunks
    if (opts.budget) opts.budget.left--
    return `${decl}${r.body}.end method`
  })
  return { src: out, methods: n, blocks }
}
