// 编译器级混淆（BK-041 / 046 / 047 / 048）：改写 clang 生成的 LLVM IR 文本，不需要自建 LLVM、不需要编译器插件，
// 苹果 clang（Xcode）与 NDK clang 都能用（由 omni-clang 包装：源码 → IR → 改写 → 同一个 clang 只做代码生成）
//   sub：指令替换（整数 add / sub / xor / and / or 换成混合布尔-算术恒等式）
//   split：基本块分裂
//   bcf：虚假控制流（不透明谓词：volatile 全局 x，x·(x+1) 恒为偶数；假分支是永远不走的垃圾块）
//   ind：控制流间接化（无条件跳转改成经函数私有跳转表的 indirectbr）
// 只处理普通函数体；含异常处理块（landingpad / catchpad / cleanuppad）、musttail、naked 的块或函数跳过
import { randomBytes } from 'crypto'

const rnd = (n) => randomBytes(4).readUInt32LE(0) % n
const coin = (p) => randomBytes(1)[0] < p * 256
const TERM = /^\s+(br|switch|ret|unreachable|indirectbr|invoke|resume|callbr|catchswitch|catchret|cleanupret)\b/
const EH = /\b(landingpad|catchpad|cleanuppad|catchswitch|musttail)\b/
/** C++ 改编名（Itanium：_ZN3Pay9SignOrderEv）里的标识符：[Pay, SignOrder] 与限定名 Pay::SignOrder；C 函数就是原名 */
function namesOf(fname) {
  const out = [fname]
  // Swift 改编名（$s6XcDemo6SignerO4signySSSS_SdtFZ）：开头连续的「长度+标识符」（模块 / 类型 / 函数），之间可夹类型种类字母（O 枚举 / C 类 / V 结构体 / P 协议）
  const sw = /^_?\$s(.*)$/.exec(fname)
  if (sw) {
    let rest = sw[1]
    const ids = []
    for (;;) {
      const t = /^(\d+)/.exec(rest)
      if (!t) {
        if (ids.length && /^[OCVP]\d/.test(rest)) {
          rest = rest.slice(1)
          continue
        }
        break
      }
      const id = rest.substr(t[1].length, +t[1])
      if (id.length !== +t[1]) break
      ids.push(id)
      rest = rest.slice(t[1].length + id.length)
    }
    const name = ids.slice(1) // 去掉模块名
    out.push(...name)
    for (let k = 2; k <= name.length; k++) out.push(name.slice(0, k).join('.'), name.slice(0, k).join('::'))
    return out
  }
  const m = /^_Z(L?)(N?)([rVK]*)(.*)$/.exec(fname)
  if (!m) return out
  // 只取函数自身的名字部分：嵌套名 N…E 里连续的「长度+标识符」（命名空间 / 类 / 函数），非嵌套名只有一个；参数类型不算
  let rest = m[4]
  const ids = []
  if (m[2] && rest.startsWith('St')) rest = rest.slice(2)
  for (;;) {
    const t = /^(\d+)/.exec(rest)
    if (!t) break
    const n = +t[1]
    const id = rest.substr(t[1].length, n)
    if (id.length !== n) break
    ids.push(id)
    rest = rest.slice(t[1].length + n)
    if (!m[2]) break
  }
  out.push(...ids)
  for (let k = 2; k <= ids.length; k++) out.push(ids.slice(0, k).join('::'))
  return out
}

const glob = (p) => new RegExp('^' + String(p).replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$')

/**
 * 混淆一段 IR 文本。opts：passes（Set：sub / split / bcf / ind）、include（函数名通配，默认全部）、ratio（每处概率）
 * 返回 { ir, stats }
 */
export { namesOf }
export function obfuscateIR(ir, opts = {}) {
  const passes = opts.passes || new Set(['sub', 'split', 'bcf', 'ind'])
  const ratio = opts.ratio ?? 0.6
  const pats = (opts.include || []).map(glob)
  const lines = ir.split('\n')
  const out = []
  const globals = []
  const stats = { funcs: 0, sub: 0, split: 0, bcf: 0, ind: 0, str: 0 }
  let uid = 0
  const N = () => `__o${(uid++).toString(36)}`
  let needG = false
  for (let i = 0; i < lines.length; i++) {
    const L = lines[i]
    const m = /^define\b.*?@("[^"]+"|[\w.$-]+)\((.*)\).*\{\s*$/.exec(L)
    if (!m) {
      out.push(L)
      continue
    }
    // 收集函数体
    const body = []
    let j = i + 1
    for (; j < lines.length && lines[j] !== '}'; j++) body.push(lines[j])
    const fname = m[1].replace(/^"|"$/g, '')
    const skipFn = /\bnaked\b/.test(L) || (pats.length && !namesOf(fname).some((n) => pats.some((g) => g.test(n))))
    if (skipFn) {
      out.push(L, ...body, '}')
      i = j
      continue
    }
    stats.funcs++
    // 入口块编号：形参里出现的最大编号 + 1（clang 去掉值名时）
    const argNums = [...m[2].matchAll(/%(\d+)\b/g)].map((x) => +x[1])
    const entryLabel = argNums.length ? String(Math.max(...argNums) + 1) : '0'
    // 切块
    const blocks = []
    let cur = { label: entryLabel, lines: [], head: null }
    for (const l of body) {
      const lm = /^("[^"]+"|[\w.$-]+):(\s*;.*)?$/.exec(l)
      if (lm) {
        blocks.push(cur)
        cur = { label: lm[1].replace(/^"|"$/g, ''), lines: [], head: l }
      } else cur.lines.push(l)
    }
    blocks.push(cur)
    const ref = (lab) => (/^\d+$/.test(lab) ? `%${lab}` : /^[\w.$-]+$/.test(lab) ? `%${lab}` : `%"${lab}"`)
    // 1. 指令替换
    if (passes.has('sub')) {
      for (const b of blocks) {
        const nl = []
        for (const l of b.lines) {
          const s = /^(\s+)(%[\w.$-]+) = (add|sub|xor|and|or)((?: nuw| nsw| disjoint)*) (i8|i16|i32|i64) ([%\w.$-]+), ([%\w.$-]+)$/.exec(l)
          if (!s || !coin(ratio)) {
            nl.push(l)
            continue
          }
          const [, ind, r, op, , t, a, c] = s
          const x = () => `%${N()}`
          const v1 = x()
          const v2 = x()
          const v3 = x()
          if (op === 'add') {
            // a + b = (a ^ b) + 2(a & b)   或   (a | b) + (a & b)
            if (coin(0.5)) nl.push(`${ind}${v1} = xor ${t} ${a}, ${c}`, `${ind}${v2} = and ${t} ${a}, ${c}`, `${ind}${v3} = shl ${t} ${v2}, 1`, `${ind}${r} = add ${t} ${v1}, ${v3}`)
            else nl.push(`${ind}${v1} = or ${t} ${a}, ${c}`, `${ind}${v2} = and ${t} ${a}, ${c}`, `${ind}${r} = add ${t} ${v1}, ${v2}`)
          } else if (op === 'sub') {
            // a - b = (a ^ ~b) + 2(a & ~b) + 1
            const v4 = x()
            const v5 = x()
            nl.push(`${ind}${v1} = xor ${t} ${c}, -1`, `${ind}${v2} = xor ${t} ${a}, ${v1}`, `${ind}${v3} = and ${t} ${a}, ${v1}`, `${ind}${v4} = shl ${t} ${v3}, 1`, `${ind}${v5} = add ${t} ${v2}, ${v4}`, `${ind}${r} = add ${t} ${v5}, 1`)
          } else if (op === 'xor') nl.push(`${ind}${v1} = or ${t} ${a}, ${c}`, `${ind}${v2} = and ${t} ${a}, ${c}`, `${ind}${r} = sub ${t} ${v1}, ${v2}`)
          else if (op === 'and') nl.push(`${ind}${v1} = or ${t} ${a}, ${c}`, `${ind}${v2} = xor ${t} ${a}, ${c}`, `${ind}${r} = sub ${t} ${v1}, ${v2}`)
          else nl.push(`${ind}${v1} = xor ${t} ${a}, ${c}`, `${ind}${v2} = and ${t} ${a}, ${c}`, `${ind}${r} = add ${t} ${v1}, ${v2}`)
          stats.sub++
        }
        b.lines = nl
      }
    }
    // 2. 控制流间接化（先于分裂：间接跳转只指向原有的块，分裂出来的新边保持直接跳转——实测间接跳到新分裂块时 Apple 后端会算错块地址）
    if (passes.has('ind')) {
      const tname = `@__obf_t${(uid++).toString(36)}`
      const isEH = new Set(blocks.filter((b) => b.lines.some((l) => EH.test(l))).map((b) => b.label))
      // 目标块开头有 phi 的不做（indirectbr 的边无法拆分，phi 复制放在前驱块末尾，实测代码生成会出错）
      // 只有 ret 的小块不做目标（后端会把它尾复制进前驱，被取地址的副本实测会算错地址）
      const retOnly = new Set(blocks.filter((b) => b.lines.filter((l) => l.trim() && !/^\s*;/.test(l)).length <= 2 && b.lines.some((l) => /^\s+ret\b/.test(l))).map((b) => b.label))
      const hasPhi = new Set(blocks.filter((b) => b.lines.some((l) => /^\s+%[\w.$-]+ = phi\b/.test(l))).map((b) => b.label))
      const ok = (t) => !(isEH.has(t) || hasPhi.has(t) || retOnly.has(t) || t === entryLabel)
      const BR = /^(\s+)br label %("[^"]+"|[\w.$-]+)(.*)$/
      // 先选出要改的跳转
      const picks = []
      blocks.forEach((b, bi) => b.lines.forEach((l, li) => {
        const bm = BR.exec(l)
        if (bm && ok(bm[2].replace(/^"|"$/g, '')) && coin(ratio)) picks.push({ bi, li, t: bm[2].replace(/^"|"$/g, '') })
      }))
      // 同一函数的表里只放同一类标签：表在函数定义之前，blockaddress 走 IR 解析器的前向引用表，
      // 它比较「编号标签」（%74）与「具名标签」（%.loopexit）时会当成同一键，混用时具名目标被解析成编号目标（Swift 优化后的 IR 必现）
      const isNum = (t) => /^\d+$/.test(t)
      const kindNum = picks.some((p) => isNum(p.t))
      const use = picks.filter((p) => isNum(p.t) === kindNum)
      const table = [...new Set(use.map((p) => p.t))]
      // 每个间接跳转要有第二个可能目标（只有一个目标时代码生成会还原成直接跳转）：借用表里的另一个真实块；
      // 表里只有一个目标时，再借一个同类、无 phi 的块（只取地址、作为候选，读表永远取到正确项）
      if (table.length === 1) {
        const extra = blocks.find((b) => b.label !== table[0] && isNum(b.label) === kindNum && ok(b.label))
        if (extra) table.push(extra.label)
      }
      if (table.length >= 2) {
        const fn = /^[\w.$-]+$/.test(fname) ? `@${fname}` : `@"${fname}"`
        for (const p of use) {
          const bm = BR.exec(blocks[p.bi].lines[p.li])
          const idx = table.indexOf(p.t)
          const decoy = table[(idx + 1) % table.length]
          const a = N()
          stats.ind++
          blocks[p.bi].lines[p.li] = `${bm[1]}%${a} = load volatile ptr, ptr getelementptr inbounds ([${table.length} x ptr], ptr ${tname}, i64 0, i64 ${idx}), align 8\n${bm[1]}indirectbr ptr %${a}, [label ${ref(p.t)}, label ${ref(decoy)}]`
        }
        globals.push(`${tname} = internal global [${table.length} x ptr] [${table.map((t) => `ptr blockaddress(${fn}, ${ref(t)})`).join(', ')}], align 8`)
      }
    }
    // 3. 基本块分裂 + 虚假控制流
    if (passes.has('split') || passes.has('bcf')) {
      const after = new Map() // 原块 → 紧跟其后的新块（保持编号值的文本顺序）
      for (const b of [...blocks]) {
        const extra = []
        after.set(b, extra)
        if (b.lines.some((l) => EH.test(l)) || !coin(ratio)) continue
        const ti = b.lines.findIndex((l) => TERM.test(l))
        if (ti < 0) continue
        let start = 0
        while (start < ti && (/^\s+%[\w.$-]+ = phi\b/.test(b.lines[start]) || /^\s*$/.test(b.lines[start]) || /^\s*;/.test(b.lines[start]))) start++
        // 入口块：alloca 留在入口块
        if (b === blocks[0]) for (let k = start; k < ti; k++) if (/= alloca\b/.test(b.lines[k])) start = k + 1
        const cand = []
        for (let k = start + 1; k <= ti; k++) if (!/^\s*;/.test(b.lines[k]) && !/^\s*$/.test(b.lines[k])) cand.push(k)
        if (!cand.length || ti - start < 1) continue
        const at = cand[rnd(cand.length)]
        const nlab = N()
        // 原终结指令移到新块：后继块（可能就是自己，循环）phi 里的来源块改成新块——先改再切
        const succ = new Set()
        for (const l of b.lines.slice(at)) for (const x of l.matchAll(/label %("[^"]+"|[\w.$-]+)/g)) succ.add(x[1].replace(/^"|"$/g, ''))
        for (const sb of [...blocks, ...[...after.values()].flat()])
          if (succ.has(sb.label))
            sb.lines = sb.lines.map((l) => (/^\s+%[\w.$-]+ = phi\b/.test(l) ? l.replace(new RegExp(`(\\[[^\\[\\]]*?,\\s*)${ref(b.label).replace(/[.$"]/g, '\\$&')}(\\s*\\])`, 'g'), `$1%${nlab}$2`) : l))
        const head = b.lines.slice(0, at)
        const tail = b.lines.slice(at)
        if (passes.has('bcf') && coin(0.7)) {
          needG = true
          const p = N()
          const q = N()
          const r = N()
          const t = N()
          const c = N()
          const jl = N()
          head.push(`  %${p} = load volatile i32, ptr @__obf_g, align 4`, `  %${q} = add i32 %${p}, 1`, `  %${r} = mul i32 %${p}, %${q}`, `  %${t} = and i32 %${r}, 1`, `  %${c} = icmp eq i32 %${t}, 0`, `  br i1 %${c}, label %${nlab}, label %${jl}`)
          const z1 = N()
          const z2 = N()
          extra.push({ label: jl, head: `${jl}:`, lines: [`  %${z1} = load volatile i32, ptr @__obf_g, align 4`, `  %${z2} = xor i32 %${z1}, ${rnd(1 << 30)}`, `  store volatile i32 %${z2}, ptr @__obf_g, align 4`, `  br label %${nlab}`] })
          stats.bcf++
        } else {
          head.push(`  br label %${nlab}`)
          stats.split++
        }
        b.lines = head
        extra.unshift({ label: nlab, head: `${nlab}:`, lines: tail })
      }
      const merged = []
      for (const b of blocks) merged.push(b, ...(after.get(b) || []))
      blocks.splice(0, blocks.length, ...merged)
    }
    out.push(L)
    blocks.forEach((b, k) => {
      if (k > 0 || b.head) out.push(b.head || `${b.label}:`)
      out.push(...b.lines)
    })
    out.push('}')
    i = j
  }
  if (needG) globals.push('@__obf_g = internal global i32 0, align 4')
  // 新全局放在第一个函数定义之前（IR 不允许在函数定义之后用编号引用它的标签）
  const at = out.findIndex((l) => /^define\b/.test(l))
  out.splice(at < 0 ? out.length : at, 0, ...globals, '')
  let res = out.join('\n')
  if (passes.has('str')) {
    const r = encryptStrings(res)
    res = r.ir
    stats.str = r.count
  }
  return { ir: res, stats }
}

/**
 * IR 层字符串加密（str）：只在函数代码里被引用的字符串常量（C 字符串、Swift 字符串字面量、ObjC @"…" 的字节）改为加密存放，
 * 模块加载时由优先级 0 的构造函数（早于 C++ 静态初始化与 Swift 全局初始化）原地解密。
 * 不处理：带专用段的（__objc_methname / __objc_classname / __objc_methtype 等运行库直接读）、被其它全局数据引用的
 * （类名、方法列表、Swift 元数据；__cfstring 除外——CFString 字节在使用时才读）、被 llvm.used 引用的、短于 4 字节的
 */
function encryptStrings(ir) {
  const lines = ir.split('\n')
  const NAME = '@(?:"(?:[^"\\\\]|\\\\.)*"|[\\w.$-]+)'
  const re = new RegExp(`^(${NAME}) = (private|internal) (unnamed_addr )?constant \\[(\\d+) x i8\\] c"((?:[^"\\\\]|\\\\[0-9A-Fa-f]{2}|\\\\\\\\)*)"(, section "([^"]+)")?(, align \\d+)?\\s*$`)
  const cand = []
  lines.forEach((l, i) => {
    const m = re.exec(l)
    if (!m) return
    const sec = m[7]
    if (sec && !/^__TEXT,__cstring/.test(sec) && sec !== '.rodata.str1.1') return
    const bytes = []
    for (let k = 0; k < m[5].length; k++) {
      if (m[5][k] === '\\') {
        bytes.push(parseInt(m[5].substr(k + 1, 2), 16))
        k += 2
      } else bytes.push(m[5].charCodeAt(k))
    }
    if (bytes.length !== +m[4] || bytes.length < 5) return
    cand.push({ i, name: m[1], linkage: m[2], n: +m[4], bytes, align: m[8] || '' })
  })
  if (!cand.length) return { ir, count: 0 }
  // 被其它全局（初始化器）引用的不处理，除非引用方在 __cfstring 段
  const byName = new Map(cand.map((c) => [c.name, c]))
  const bad = new Set()
  const tok = new RegExp(NAME, 'g')
  lines.forEach((l, i) => {
    if (!l.startsWith('@')) return
    const self = (new RegExp(`^${NAME}`).exec(l) || [''])[0]
    const cfstr = /section "__DATA,__cfstring"/.test(l)
    for (const t of l.slice(self.length).match(tok) || []) if (byName.has(t) && (!cfstr || /^@llvm\.(compiler\.)?used/.test(self))) bad.add(t)
  })
  const enc = cand.filter((c) => !bad.has(c.name))
  if (!enc.length) return { ir, count: 0 }
  const key = [...randomBytes(32)]
  const hex = (b) => b.map((x) => '\\' + x.toString(16).padStart(2, '0').toUpperCase()).join('')
  enc.forEach((c, id) => {
    const e = c.bytes.map((b, i) => b ^ key[(i + id * 7) % 32] ^ ((i * 13 + id) & 255))
    lines[c.i] = `${c.name} = ${c.linkage} global [${c.n} x i8] c"${hex(e)}"${c.align}`
  })
  const ctor = '@__omni_sinit'
  const fns = [
    `@__omni_k = private global [32 x i8] c"${hex(key)}", align 1`,
    '',
    'define private void @__omni_sdec(ptr %p, i64 %n, i64 %id) {',
    'entry:', '  %z = icmp eq i64 %n, 0', '  br i1 %z, label %done, label %loop',
    'loop:', '  %i = phi i64 [ 0, %entry ], [ %i1, %loop ]', '  %a = getelementptr inbounds i8, ptr %p, i64 %i', '  %b = load volatile i8, ptr %a, align 1',
    '  %t = mul i64 %id, 7', '  %u = add i64 %i, %t', '  %m = urem i64 %u, 32', '  %ka = getelementptr inbounds [32 x i8], ptr @__omni_k, i64 0, i64 %m', '  %k = load volatile i8, ptr %ka, align 1',
    '  %s1 = mul i64 %i, 13', '  %s2 = add i64 %s1, %id', '  %s3 = trunc i64 %s2 to i8', '  %x1 = xor i8 %b, %k', '  %x2 = xor i8 %x1, %s3', '  store volatile i8 %x2, ptr %a, align 1',
    '  %i1 = add i64 %i, 1', '  %c = icmp ult i64 %i1, %n', '  br i1 %c, label %loop, label %done',
    'done:', '  ret void', '}',
    '',
    `define private void ${ctor}() {`,
    'entry:',
    ...enc.map((c, id) => `  call void @__omni_sdec(ptr ${c.name}, i64 ${c.n}, i64 ${id})`),
    '  ret void',
    '}'
  ]
  let text = lines.join('\n')
  const gc = /^@llvm\.global_ctors = appending global \[(\d+) x \{ i32, ptr, ptr \}\] \[(.*)\]\s*$/m.exec(text)
  const entry = `{ i32, ptr, ptr } { i32 0, ptr ${ctor}, ptr null }`
  if (gc) text = text.replace(gc[0], `@llvm.global_ctors = appending global [${+gc[1] + 1} x { i32, ptr, ptr }] [${entry}, ${gc[2]}]`)
  else fns.unshift(`@llvm.global_ctors = appending global [1 x { i32, ptr, ptr }] [${entry}]`)
  return { ir: text + '\n' + fns.join('\n') + '\n', count: enc.length }
}
