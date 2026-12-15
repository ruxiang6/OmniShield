// Objective-C / Swift 源到源加固：字符串加密、控制流平坦化、虚假控制流（不透明谓词）。
// 所有变换都在原文件内完成（不新增文件、不改 Xcode 工程），每次随机（状态值、异或密钥、名字）。
// exclude：{ strings: Set<原始偏移>, noCff: Set<函数签名>, noAll: Set<函数签名> } —— 编译回滚时逐步收紧。
import { randomBytes } from 'crypto'
import { lex, matchClose, unescape } from './lex.mjs'

const rnd = (n) => randomBytes(n)
const r32 = () => rnd(4).readUInt32LE(0) >>> 0
const rid = () => rnd(4).toString('hex')
const norm = (s) => s.replace(/\s+/g, ' ').trim()

// ── 函数体定位 ─────────────────────────────────────────
function objcBodies(src, m) {
  const out = []
  let depth = 0
  let boundary = 0
  let containers = 0
  for (let i = 0; i < m.length; i++) {
    const ch = m[i]
    if (ch === '{') {
      if (depth === 0) {
        let header = m.slice(boundary, i)
        const mm = [...header.matchAll(/(^|\n)[ \t]*[-+][ \t]*\(/g)].pop()
        let kind = null
        let hs = boundary
        if (mm) {
          kind = 'method'
          hs = boundary + mm.index + mm[1].length
          header = m.slice(hs, i)
        } else {
          const lines = header.split('\n')
          // 去掉前面的 @implementation / @synthesize 等行，以及 C++ 的 public: / private: / protected:
          while (lines.length && (/^\s*(@|$)/.test(lines[0]) || /^\s*(public|private|protected)\s*:\s*$/.test(lines[0]))) {
            hs += lines[0].length + 1
            lines.shift()
          }
          header = lines.join('\n').replace(/^\s*(public|private|protected)\s*:(?!:)/, (x) => ((hs += x.length), ''))
          // C++ 容器（namespace / class / struct / union / extern "C"）：进入内部继续找函数定义
          const raw = src.slice(hs, i)
          if (!/@(implementation|interface|protocol)/.test(header) && !/[()=;]/.test(header) && (/\b(namespace|class|struct|union)\b/.test(header) || /^\s*extern\s+"C"\s*$/.test(raw))) {
            boundary = i + 1
            containers++
            continue
          }
          const tail = /\)\s*((const|volatile|noexcept(\s*\([^()]*\))?|override|final|mutable|&&?|->\s*[\w:<>,\s*&]+)\s*)*$/
          if (tail.test(header) && !/^\s*(if|for|while|switch|do|else|typedef|struct|enum|union|static\s+\w+\s+\w+\s*\[)/.test(header) && !/[=;]/.test(header.replace(/->\s*[\w:<>,\s*&]+$/, '')) && /\w\s*\(/.test(header)) kind = 'func'
        }
        const close = matchClose(m, i)
        if (close < 0) return out
        if (kind && !/@(implementation|interface)/.test(header)) out.push({ open: i, close, kind, key: norm(src.slice(hs, i)), isInit: /^\s*-\s*\(\s*(instancetype|id)\s*\)\s*init/.test(header) })
        depth = 0
        i = close
        boundary = close + 1
        continue
      }
      depth++
    } else if (ch === '}') {
      if (depth === 0 && containers > 0) {
        containers-- // C++ 容器结束
        boundary = i + 1
      } else depth--
    } else if (ch === ';' && depth === 0) boundary = i + 1
    else if (ch === '@' && m.startsWith('@end', i) && depth === 0) boundary = i + 4
  }
  return out
}

function swiftBodies(src, m) {
  const out = []
  const re = /\b(func\s+[^\s(<]+|init[?!]?(?=\s*[(<])|deinit\b)/g
  let mt
  while ((mt = re.exec(m))) {
    let k = mt.index + mt[0].length
    let paren = 0
    let open = -1
    for (; k < m.length; k++) {
      const ch = m[k]
      if (ch === '(' || ch === '[') paren++
      else if (ch === ')' || ch === ']') paren--
      else if (ch === '{' && paren === 0) {
        open = k
        break
      } else if (ch === '}' && paren === 0) break
      else if (ch === '\n' && paren === 0 && /^\s*(func|var|let|case|@|init|deinit|subscript|static|class|struct|enum|protocol|extension|public|private|internal|fileprivate|open|override)\b/.test(m.slice(k + 1, k + 40))) break
    }
    if (open < 0) continue
    const close = matchClose(m, open)
    if (close < 0) continue
    const lineStart = m.lastIndexOf('\n', mt.index) + 1
    const attrs = m.slice(Math.max(0, lineStart - 200), open)
    const builder = /@\w*Builder\b|some\s+(View|Scene|Commands)\b/.test(attrs)
    out.push({ open, close, kind: mt[0].startsWith('func') ? 'func' : 'init', key: norm(src.slice(mt.index, open)), isInit: !mt[0].startsWith('func'), builder })
  }
  return out
}

// ── 语句切分（只切函数体最外层） ─────────────────────────────
const ws = (m, p) => {
  while (p < m.length && /\s/.test(m[p])) p++
  return p
}
const wordAt = (m, p) => (/^[@A-Za-z_]\w*/.exec(m.slice(p, p + 40)) || [''])[0]

function objcStatements(m, a, b) {
  const list = []
  const stmt = (p) => {
    p = ws(m, p)
    if (p >= b) return b
    const w = wordAt(m, p)
    const paren = (q) => {
      q = ws(m, q)
      return m[q] === '(' ? matchClose(m, q) + 1 : q
    }
    const sub = (q) => stmt(ws(m, q))
    if (w === 'if') {
      let q = sub(paren(p + 2))
      const r = ws(m, q)
      if (wordAt(m, r) === 'else') q = sub(r + 4)
      return q
    }
    if (w === 'for' || w === 'while' || w === 'switch' || w === '@synchronized') return sub(paren(p + w.length))
    if (w === '@autoreleasepool') return sub(p + w.length)
    if (w === 'do') {
      let q = ws(m, sub(p + 2))
      if (wordAt(m, q) === 'while') q = paren(q + 5)
      q = ws(m, q)
      return m[q] === ';' ? q + 1 : q
    }
    if (w === '@try') {
      let q = sub(p + 4)
      for (;;) {
        const r = ws(m, q)
        const ww = wordAt(m, r)
        if (ww === '@catch') q = sub(paren(r + 6))
        else if (ww === '@finally') q = sub(r + 8)
        else break
      }
      return q
    }
    if (m[p] === '{') return matchClose(m, p) + 1
    let depth = 0
    for (let k = p; k < b; k++) {
      const ch = m[k]
      if (ch === '(' || ch === '[' || ch === '{') depth++
      else if (ch === ')' || ch === ']' || ch === '}') depth--
      else if (ch === ';' && depth === 0) return k + 1
    }
    return b
  }
  let p = a
  while (p < b) {
    const s = ws(m, p)
    if (s >= b) break
    const e = stmt(s)
    if (e <= s) break
    list.push([s, e])
    p = e
  }
  return list
}

function swiftStatements(m, a, b) {
  const list = []
  const toBrace = (q) => {
    let paren = 0
    for (; q < b; q++) {
      const ch = m[q]
      if (ch === '(' || ch === '[') paren++
      else if (ch === ')' || ch === ']') paren--
      else if (ch === '{' && paren === 0) return q
    }
    return -1
  }
  const lineEnd = (p) => {
    let depth = 0
    for (let k = p; k < b; k++) {
      const ch = m[k]
      if (ch === '(' || ch === '[' || ch === '{') depth++
      else if (ch === ')' || ch === ']' || ch === '}') {
        if (depth === 0) return k
        depth--
      } else if (ch === ';' && depth === 0) return k + 1
      else if (ch === '\n' && depth === 0) {
        const prev = m.slice(p, k).replace(/\s+$/, '')
        const next = m.slice(k + 1, b).replace(/^\s+/, '')
        if (/[=+\-*/%&|^<>,(\[.:]$/.test(prev) && !/->$/.test(prev)) continue
        if (/^([.+\-*/%&|^=<>?:,)\]{]|else\b|where\b|catch\b|in\b)/.test(next) && !/^(->)/.test(next)) continue
        return k
      }
    }
    return b
  }
  const stmt = (p) => {
    const w = wordAt(m, p)
    if (['if', 'guard', 'for', 'while', 'switch', 'do', 'defer', 'repeat'].includes(w)) {
      const o = toBrace(p + w.length)
      if (o < 0) return lineEnd(p)
      let q = matchClose(m, o) + 1
      for (;;) {
        const r = ws(m, q)
        const ww = wordAt(m, r)
        if (ww === 'else' && (w === 'if' || w === 'guard')) {
          const r2 = ws(m, r + 4)
          if (wordAt(m, r2) === 'if') q = stmt(r2)
          else if (m[r2] === '{') q = matchClose(m, r2) + 1
          else break
        } else if (ww === 'catch' && w === 'do') {
          const o2 = toBrace(r + 5)
          if (o2 < 0) break
          q = matchClose(m, o2) + 1
        } else if (ww === 'while' && w === 'repeat') {
          q = lineEnd(r)
          break
        } else break
      }
      return q
    }
    return lineEnd(p)
  }
  let p = a
  while (p < b) {
    let s = p
    while (s < b && (/\s/.test(m[s]) || m[s] === ';')) s++
    if (s >= b) break
    const e = stmt(s)
    if (e <= s) break
    list.push([s, e])
    p = e
  }
  return list
}

// ── 能否参与平坦化 ─────────────────────────────────────
const OBJC_DECL = /^(?:(?:const|static|__block|__weak|__strong|__unsafe_unretained|__autoreleasing|volatile|unsigned|signed|struct|enum|union|register|extern)\s+)*[A-Za-z_]\w*(?:\s*<[^;=]*?>)?[\s*]+(?:const\s+)?[A-Za-z_]\w*\s*(?:=|;|\[|,)|^[A-Za-z_]\w*\s*\(\s*\^/
function objcFlattenable(t) {
  t = t.trim()
  if (!t || OBJC_DECL.test(t)) return false
  if (/^(return|case|default|goto|typedef|asm|__asm)\b/.test(t) || /^\w+\s*:(?!:)/.test(t)) return false
  if (/^(int|float|double|char|long|short|BOOL|bool|id|void|NSInteger|NSUInteger|CGFloat|auto|__auto_type)\b/.test(t)) return false
  if (/\b(break|continue)\b/.test(t) && !/^(for|while|do|switch)\b/.test(t)) return false
  if (/\b(throw|@throw)\b/.test(t) && !/^@try\b/.test(t)) return false
  // C / C++ 声明：类型（可带 :: 限定、模板参数、const / 指针 / 引用）后跟变量名再接 = ; ( { [ ，或结构化绑定
  if (/^(const\s+|volatile\s+|unsigned\s+|signed\s+|struct\s+|enum\s+|union\s+|class\s+|typename\s+)*(::)?[A-Za-z_]\w*(\s*::\s*[A-Za-z_]\w*)*\s*(<[^;]*?>)?(\s*::\s*[A-Za-z_]\w*)*[\s*&]+(const\s+)?[A-Za-z_]\w*\s*(=|;|\(|\{|\[|,)/.test(t)) return false
  if (/^(auto|const\s+auto|static|thread_local|constexpr|using|namespace|template|decltype|register|extern)\b/.test(t)) return false
  if (/^(try|catch)\b/.test(t)) return false
  return true
}
function swiftFlattenable(t) {
  t = t.trim()
  if (!t) return false
  if (/^(let|var|guard|defer|func|class|struct|enum|protocol|extension|typealias|import|return|throw|case|default|fallthrough|lazy|static|private|fileprivate|public|internal|open|weak|unowned|nonisolated|isolated|consume|borrowing|discard)\b/.test(t)) return false
  if (/^[#@]/.test(t)) return false
  if (/\b(break|continue)\b/.test(t) && !/^(for|while|repeat|switch)\b/.test(t)) return false
  if (/\byield\b/.test(t)) return false
  return true
}

// ── 单文件变换 ─────────────────────────────────────────
export function transformFile(src, lang, ex, opts = {}) {
  const tag = rid()
  const stats = { strings: 0, cff: 0, cffStmts: 0, op: 0, subst: 0 }
  const L = lex(src, lang)
  const bodies = lang === 'objc' ? objcBodies(src, L.masked) : swiftBodies(src, L.masked)
  const inBody = (off) => bodies.find((b) => off > b.open && off < b.close)

  // 1. 字符串加密
  const table = []
  const ctable = [] // C 字符串（"…"，返回 const char *）
  const edits = [] // {start,end,text}
  const strKey = rnd(23)
  const okFoundation = lang === 'swift' ? /^\s*import\s+(Foundation|UIKit|AppKit|SpriteKit|SwiftUI|Cocoa|SceneKit|GameplayKit|MetalKit)\b/m.test(src) : true
  // 构造函数（__attribute__((constructor))）函数体文本：用于判断文件作用域常量是否在动态初始化之前被读
  let ctorCache = null
  const ctorText = () => {
    if (ctorCache !== null) return ctorCache
    ctorCache = ''
    for (const m of L.masked.matchAll(/__attribute__\s*\(\(\s*constructor/g)) {
      const open = L.masked.indexOf('{', m.index)
      if (open < 0) continue
      let d = 0
      for (let i = open; i < L.masked.length; i++) {
        if (L.masked[i] === '{') d++
        else if (L.masked[i] === '}' && --d === 0) {
          ctorCache += L.masked.slice(open, i + 1) + '\n'
          break
        }
      }
    }
    return ctorCache
  }
  if (opts.strings !== false)
    for (const s of L.strings) {
      if (ex.strings.has(s.start)) continue
      const body = lang === 'objc' ? inBody(s.start) : inBody(s.start) || { key: '<file>' }
      if (ex.noAll.has(body?.key)) continue
      if (lang === 'objc' && s.kind === 'c') {
        // C 字符串：只处理函数体内、不带前缀（L / u / U / u8 / R）、不带用户字面量后缀、没有 \x / 八进制转义的
        if (opts.cStrings === false) continue
        const before = L.masked.slice(Math.max(0, s.start - 160), s.start)
        if (!inBody(s.start)) {
          // C++ 文件作用域的字符串常量（const char *X = "…" / std::string X = "…"）：C++ 允许动态初始化，改为加载时解密；
          // 解密表是常量初始化，不受静态初始化顺序影响。C 文件要求常量初始化，不处理
          const st = before.slice(Math.max(before.lastIndexOf(';'), before.lastIndexOf('{'), before.lastIndexOf('}')) + 1)
          const after0 = L.masked.slice(s.end, s.end + 4)
          // 只处理内部链接的（static，或 const 限定的命名空间作用域对象）：别的文件在静态初始化期间读不到它；
          // 被 __attribute__((constructor)) 函数用到的不处理（它可能早于 C++ 动态初始化执行）
          const vname = (/([A-Za-z_]\w*)\s*=\s*$/.exec(st) || [])[1]
          const internal = /^\s*static\b/.test(st) || /^\s*(?:const\s+std::string|(?:const\s+)?char\s*\*\s*const)\s/.test(st)
          if (!opts.cpp || !internal || ctorText().includes(vname) || /\\(x|[0-7])/.test(s.body) || !/^\s*;/.test(after0) || !/^\s*(?:static\s+)?(?:const\s+)?(?:char\s*\*\s*(?:const\s+)?|std::string\s+)[A-Za-z_]\w*\s*=\s*$/.test(st)) continue
          const idx = ctable.length
          ctable.push({ val: unescape(s.body, lang), off: s.start })
          edits.push({ start: s.start, end: s.end, text: `__slb_cs_${tag}(${idx})` })
          stats.strings++
          continue
        }
        const after = L.masked.slice(s.end, s.end + 4)
        if (/[A-Za-z0-9_]$/.test(before) || /^[A-Za-z_]/.test(after) || /\\(x|[0-7])/.test(s.body)) continue
        if (/"\s*$/.test(before) || /^\s*@?"/.test(after)) continue // 相邻字面量拼接
        const ls = L.masked.lastIndexOf('\n', s.start) + 1
        if (/^\s*#/.test(L.masked.slice(ls, s.start))) continue // 预处理行
        const stmtStart = Math.max(before.lastIndexOf(';'), before.lastIndexOf('{'), before.lastIndexOf('}'))
        const stmt = before.slice(stmtStart + 1)
        if (/\bstatic\b|\bconstexpr\b|\bthread_local\b/.test(stmt)) continue
        if (/\[[^\]]*\]\s*=\s*\{?[^;]*$/.test(stmt) && /\bchar\b|\bunsigned\b|\buint8_t\b|\bint8_t\b/.test(stmt)) continue // char 数组初始化
        if (/(sizeof|_Static_assert|static_assert|__attribute__|__asm__|asm|_Pragma|__builtin_\w+|@selector|NSLocalizedString)\s*\(\s*([^()]*,\s*)?$/.test(before)) continue
        const val = unescape(s.body, lang)
        const idx = ctable.length
        ctable.push({ val, off: s.start })
        edits.push({ start: s.start, end: s.end, text: `__slb_cs_${tag}(${idx})` })
        stats.strings++
        continue
      }
      if (lang === 'objc') {
        if (s.kind !== 'objc' || !inBody(s.start)) continue
        // 相邻字面量拼接、static 局部变量初始化：保留原样
        const before = L.masked.slice(Math.max(0, s.start - 120), s.start)
        const after = L.masked.slice(s.end, s.end + 4)
        if (/"\s*$/.test(before) || /^\s*@?"/.test(after)) continue
        const stmtStart = Math.max(before.lastIndexOf(';'), before.lastIndexOf('{'), before.lastIndexOf('}'))
        if (/\bstatic\b/.test(before.slice(stmtStart + 1))) continue
        if (/@selector\s*\($|__attribute__/.test(before)) continue
      } else {
        if (s.kind !== 'swift' || !okFoundation) continue
        const ls = L.masked.lastIndexOf('\n', s.start) + 1
        const line = L.masked.slice(ls, s.start)
        if (/^\s*[@#]/.test(line) || /^\s*(import|case\s[^:]*=)/.test(line)) continue
        if (/(#selector|@objc|@available|os_log|Logger|\.log|\.debug|\.info|\.notice|\.error|\.fault|\.warning|\.trace|Text|LocalizedStringKey|StaticString|#\w+)\s*\($/.test(line.replace(/\s+$/, '')) || /:\s*(StaticString|Character|Unicode\.Scalar)\s*=\s*$/.test(line)) continue
        if (/(^|[^\w])(fatalError|precondition|preconditionFailure|assert|assertionFailure)\s*\(\s*$/.test(line)) continue
      }
      const val = unescape(s.body, lang)
      const idx = table.length
      table.push({ val, off: s.start })
      edits.push({ start: s.start, end: s.end, text: lang === 'objc' ? `__slb_s_${tag}(${idx})` : `_SLB_${tag}.t[${idx}]` })
      stats.strings++
    }

  // 1b. 指令替换（B-06 / BK-046，C / C++）：位运算 ^ | &（C 文件）改写为依赖运行时 volatile 密钥对的等价式，编译器无法折回原指令。
  //     位运算只作用于整数（不会碰到浮点 / 指针）；密钥为 int，常规算术转换后结果类型不变；只在优先级安全的「X op Y」上下文改写，
  //     操作数限于无副作用的标识符 / 成员 / 下标 / 数字（会出现两次）；static / case / 常量上下文跳过
  if (lang === 'objc' && opts.subst !== false) {
    const isCpp = opts.cpp === true
    const OPND = String.raw`(?:0[xX][0-9a-fA-F]+[uUlL]*|\d+[uUlL]*|[A-Za-z_]\w*(?:\s*(?:\.|->)\s*[A-Za-z_]\w*|\s*\[[^\[\]();+\-]*\])*)`
    const KW = /^(return|sizeof|case|default|if|while|for|switch|do|else|goto|break|continue|const|static|volatile|auto|int|char|short|long|unsigned|signed|float|double|void|bool|struct|union|enum|typedef|new|delete|this|true|false|nullptr|NULL)\b/
    const re = new RegExp(String.raw`(^|[=(,;{}?:]|&&|\|\||\breturn\b)(\s*)(${OPND})(\s*)(\^|\|(?![|=])|&(?![&=]))(\s*)(${OPND})(?=\s*(?:[;),?:]|&&|\|\|))`, 'g')
    const cre = new RegExp(String.raw`(^|[;{}])(\s*)(${OPND})(\s*)(\^=|\|=|&=)(\s*)(${OPND})(?=\s*;)`, 'g')
    const K = (n) => `__slb_x_${tag}[${n}]`
    const pair = () => {
      const i = r32() % 4
      return [K(i * 2), K(i * 2 + 1)]
    }
    const expr = (op, x, y) => {
      const [a, b] = pair()
      if (op === '^') return `(((${x}) ^ ${a}) ^ ((${y}) ^ ${b}))`
      if (op === '&') return `(((${x}) | (${y})) ^ (((${x}) ^ ${a}) ^ ((${y}) ^ ${b})))`
      return `(((${x}) & (${y})) ^ (((${x}) ^ ${a}) ^ ((${y}) ^ ${b})))`
    }
    const okOp = (op) => op === '^' || op === '|' || (op === '&' && !isCpp)
    const sideFx = (t) => /\+\+|--|\(/.test(t)
    for (const b of bodies) {
      if (ex.noAll.has(b.key)) continue
      const seg = L.masked.slice(b.open + 1, b.close)
      if (/^[ \t]*#/m.test(seg)) continue
      const claimed = []
      const free = (st, en) => !claimed.some(([x, y]) => st < y && en > x) && !edits.some((e) => st < e.end && en > e.start)
      const stmtOf = (off) => {
        const t = L.masked.slice(b.open + 1, off)
        return t.slice(Math.max(t.lastIndexOf(';'), t.lastIndexOf('{'), t.lastIndexOf('}')) + 1)
      }
      for (const m of seg.matchAll(re)) {
        const [, pre, , x, , op, , y] = m
        // C++ 里 & 还可能是引用声明符：只在 return / 赋值右侧（不可能是声明）时改写
        if (!(okOp(op) || (op === '&' && (pre === 'return' || pre === '='))) || KW.test(x) || KW.test(y) || sideFx(x) || sideFx(y)) continue
        if (pre === '=' && /[=!<>+\-*/%&|^]$/.test(seg.slice(0, m.index).replace(/\s+$/, ''))) continue // ==、<= 等比较 / 复合赋值之后
        const st = b.open + 1 + m.index + m[1].length + m[2].length
        const en = b.open + 1 + m.index + m[0].length
        const stmt = stmtOf(st)
        if (/\b(static|constexpr|case|enum|template|_Static_assert|static_assert|typedef)\b/.test(stmt)) continue
        if (pre === '(' && /\b(sizeof|alignof|_Alignof|decltype|typeof|__typeof__)\s*\($/.test(L.masked.slice(b.open + 1, st).replace(/\s+$/, ''))) continue
        if (!free(st, en)) continue
        claimed.push([st, en])
        edits.push({ start: st, end: en, text: expr(op, src.slice(st, st + x.length), src.slice(en - y.length, en)) })
        stats.subst = (stats.subst || 0) + 1
      }
      for (const m of seg.matchAll(cre)) {
        const [, , , x, , op, , y] = m
        if (!okOp(op[0]) || KW.test(x) || KW.test(y) || sideFx(x) || sideFx(y)) continue
        const st = b.open + 1 + m.index + m[1].length + m[2].length
        const en = b.open + 1 + m.index + m[0].length
        if (/\b(static|constexpr|case)\b/.test(stmtOf(st)) || !free(st, en)) continue
        claimed.push([st, en])
        const xs = src.slice(st, st + x.length)
        edits.push({ start: st, end: en, text: `${xs} = ${expr(op[0], xs, src.slice(en - y.length, en))}` })
        stats.subst = (stats.subst || 0) + 1
      }
    }
  }

  // 2. 平坦化 + 虚假控制流（在函数体内，按语句插入；与字符串替换不重叠时合并）
  const cffEdits = []
  for (const b of bodies) {
    if (ex.noAll.has(b.key) || ex.noCff.has(b.key) || b.builder) continue
    // 函数体内有条件编译 / 预处理指令：语句可能跨指令，不做平坦化（虚假控制流照做）
    const hasPP = lang === 'swift' ? /#if\b/.test(L.masked.slice(b.open, b.close)) : /^[ \t]*#/m.test(src.slice(b.open, b.close))
    // 虚假控制流：函数入口插入恒假分支
    if (opts.op !== false && (lang === 'objc' || okFoundation)) {
      const k = r32()
      cffEdits.push({ start: b.open + 1, end: b.open + 1, text: lang === 'objc' ? ` if (__slb_op_${tag}(${k}u)) { __slb_junk_${tag}(${k}u); }` : `\n if _SLB_${tag}.op(${k}) { _SLB_${tag}.junk(${k}) }` })
      stats.op++
    }
    if (opts.cff === false || hasPP || (lang === 'swift' && b.isInit)) continue
    const st = lang === 'objc' ? objcStatements(L.masked, b.open + 1, b.close) : swiftStatements(L.masked, b.open + 1, b.close)
    const can = (s) => (lang === 'objc' ? objcFlattenable(L.masked.slice(s[0], s[1])) : swiftFlattenable(L.masked.slice(s[0], s[1])))
    let run = []
    const flush = () => {
      if (run.length >= (opts.minRun || 3)) {
        cffEdits.push({ start: run[0][0], end: run.at(-1)[1], run: run.slice(), lang })
        stats.cff++
        stats.cffStmts += run.length
      }
      run = []
    }
    for (const s of st) {
      if (can(s)) run.push(s)
      else flush()
    }
    flush()
  }

  // 合并：平坦化块内部的字符串替换要在块内部先应用
  const applyEdits = (text, base, list) => {
    let out = ''
    let pos = base
    for (const e of list.sort((x, y) => x.start - y.start)) {
      out += text.slice(pos - base, e.start - base) + e.text
      pos = e.end
    }
    return out + text.slice(pos - base)
  }
  const final = []
  for (const c of cffEdits) {
    if (!c.run) {
      final.push(c)
      continue
    }
    const inner = edits.filter((e) => e.start >= c.start && e.end <= c.end)
    const piece = (s) => applyEdits(src.slice(s[0], s[1]), s[0], inner.filter((e) => e.start >= s[0] && e.end <= s[1]))
    c.text = emitCff(c.run.map(piece), lang)
    c.consumed = inner
    final.push(c)
  }
  const consumed = new Set(final.flatMap((c) => c.consumed || []))
  for (const e of edits) if (!consumed.has(e)) final.push(e)
  let code = applyEdits(src, 0, final)

  // 3. 支撑代码
  if (opts.c) code = stats.op || ctable.length || stats.subst ? injectCSupport(code, tag, ctable, strKey, stats.subst) : code
  else if (table.length || ctable.length || stats.op || stats.subst || opts.stripLogs) code = lang === 'objc' ? injectObjcSupport(code, tag, table, strKey, opts.stripLogs, ctable, stats.subst) : code + swiftSupport(tag, table, strKey, okFoundation) + (opts.stripLogs && /\b(print|debugPrint|NSLog)\s*\(/.test(src) ? swiftLogShadow() : '')
  return { code, stats, table, ctable, tag }
}

function emitCff(stmts, lang) {
  const K = r32()
  const states = stmts.map(() => r32())
  let END = r32()
  while (states.includes(END)) END = r32()
  const v = `_slbS_${rid()}`
  const cases = stmts.map((s, i) => ({ v: (states[i] ^ K) >>> 0, s, next: i + 1 < stmts.length ? states[i + 1] : END }))
  for (let i = cases.length - 1; i > 0; i--) {
    const j = rnd(1)[0] % (i + 1)
    ;[cases[i], cases[j]] = [cases[j], cases[i]]
  }
  if (lang === 'objc')
    return `{ unsigned ${v} = ${states[0]}u; while (${v} != ${END}u) { switch (${v} ^ ${K}u) { ${cases.map((c) => `case ${c.v}u: { ${c.s} } ${v} = ${c.next}u; break;`).join(' ')} default: ${v} = ${END}u; break; } } }`
  return `do {\n var ${v}: UInt32 = ${states[0]}\n while ${v} != ${END} {\n switch ${v} ^ ${K} {\n${cases.map((c) => ` case ${c.v}:\n ${c.s}\n ${v} = ${c.next}`).join('\n')}\n default:\n ${v} = ${END}\n }\n }\n }`
}

function encTable(table, key) {
  const data = []
  const off = []
  const len = []
  table.forEach((t, i) => {
    const b = Buffer.from(t.val, 'utf8')
    off.push(data.length)
    len.push(b.length)
    for (let j = 0; j < b.length; j++) data.push(b[j] ^ key[(j * 13 + i) % key.length])
  })
  return { data: Buffer.from(data), off, len }
}

/** 纯 C 模式（原生核心等）：只放不透明谓词与伪代码，不依赖 Foundation；放在第一个函数定义之前 */
/** C 字符串表：首次使用时解密，原子写入缓存（线程安全、只解一次），返回的指针一直有效（与字面量生命周期一致） */
function cStringSupport(tag, ctable, key) {
  if (!ctable.length) return ''
  const { data, off, len } = encTable(ctable, key)
  return `
static const unsigned char __slb_cd_${tag}[] = {${[...data].join(',') || '0'}};
static const unsigned char __slb_ck_${tag}[] = {${[...key].join(',')}};
static const int __slb_co_${tag}[] = {${off.join(',')}};
static const int __slb_cl_${tag}[] = {${len.join(',')}};
__attribute__((unused)) static const char *__slb_cs_${tag}(int i) {
  static char *cache[${ctable.length}];
  char *v = __atomic_load_n(&cache[i], __ATOMIC_ACQUIRE);
  if (v) return v;
  int l = __slb_cl_${tag}[i];
  char *b = (char *)malloc((size_t)l + 1);
  /* volatile 读密文与密钥：防止编译器在编译期把解密做完、把明文当常量写进二进制 */
  const volatile unsigned char *vd = __slb_cd_${tag}, *vk = __slb_ck_${tag};
  for (int j = 0; j < l; j++) b[j] = (char)(vd[__slb_co_${tag}[i] + j] ^ vk[(j * 13 + i) % sizeof(__slb_ck_${tag})]);
  b[l] = 0;
  char *expect = 0;
  if (!__atomic_compare_exchange_n(&cache[i], &expect, b, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { free(b); return expect; }
  return b;
}
`
}

/** 指令替换用的 volatile 密钥对（[2i] 与 [2i+1] 运行时相等，编译器看不出来） */
function substKeys(tag) {
  const v = [0, 1, 2, 3].map(() => r32() & 0x7fffffff)
  return `\nstatic volatile int __slb_x_${tag}[8] = {${v.flatMap((x) => [x, x]).join(', ')}};`
}

function injectCSupport(code, tag, ctable = [], key = Buffer.alloc(1), subst = 0) {
  const sup = `
#include <stdlib.h>${cStringSupport(tag, ctable, key)}${subst ? substKeys(tag) : ''}
static volatile unsigned __slb_seed_${tag} = 0u;
static int __slb_op_${tag}(unsigned k) { unsigned x = __slb_seed_${tag} ^ k; return ((x * (x + 1u)) & 1u) != 0; }
static void __slb_junk_${tag}(unsigned k) { volatile unsigned a = k; for (unsigned i = 0; i < (a & 7u); i++) a = a * 2654435761u + i; if (a == 0x5a5a5a5au) { volatile int *p = 0; *p = 1; } }
`
  // 源码里有 /*@@SHIELD_SUPPORT@@*/ 标记就放在标记处（避免落进 #if 条件块），否则放文件开头
  const mk = code.indexOf('/*@@SHIELD_SUPPORT@@*/')
  return mk >= 0 ? code.slice(0, mk) + sup + code.slice(mk) : sup + code
}

/** Swift 日志防泄漏：本文件内的 print / debugPrint / NSLog 变为空操作（文件私有，不影响其他文件） */
function swiftLogShadow() {
  return `
// SLB-Shield：日志防泄漏（本文件的 print / debugPrint / NSLog 不输出）
fileprivate func print(_ items: Any..., separator: String = " ", terminator: String = "\\n") {}
fileprivate func debugPrint(_ items: Any..., separator: String = " ", terminator: String = "\\n") {}
fileprivate func NSLog(_ format: String, _ args: CVarArg...) {}
`
}

function injectObjcSupport(code, tag, table, key, stripLogs, ctable = [], subst = 0) {
  const { data, off, len } = encTable(table, key)
  const n = Math.max(1, table.length)
  const sup = `
/* SLB-Shield：字符串加密 + 不透明谓词（自动生成） */
#include <unistd.h>
#include <stdlib.h>
#include <dispatch/dispatch.h>
static const unsigned char __slb_d_${tag}[] = {${[...data].join(',') || '0'}};
static const unsigned char __slb_k_${tag}[] = {${[...key].join(',')}};
static const int __slb_o_${tag}[] = {${off.join(',') || '0'}};
static const int __slb_l_${tag}[] = {${len.join(',') || '0'}};
__attribute__((unused)) static NSString *__slb_s_${tag}(int i) {
  static dispatch_once_t once[${n}];
  static __strong NSString *cache[${n}];
  dispatch_once(&once[i], ^{
    int l = __slb_l_${tag}[i];
    char *b = (char *)malloc((size_t)l + 1);
    const volatile unsigned char *vd = __slb_d_${tag}, *vk = __slb_k_${tag};
    for (int j = 0; j < l; j++) b[j] = (char)(vd[__slb_o_${tag}[i] + j] ^ vk[(j * 13 + i) % sizeof(__slb_k_${tag})]);
    b[l] = 0;
    cache[i] = [[NSString alloc] initWithBytes:b length:(NSUInteger)l encoding:NSUTF8StringEncoding];
    free(b);
  });
  return cache[i];
}
static volatile unsigned __slb_seed_${tag} = 0u;
__attribute__((constructor)) static void __slb_seed_init_${tag}(void) { __slb_seed_${tag} = (unsigned)getpid() * 2654435761u; }
/* 不透明谓词：种子在运行时才确定（编译器无法常量折叠），只读一次内存，开销极低 */
__attribute__((unused)) static inline int __slb_op_${tag}(unsigned k) { unsigned x = __slb_seed_${tag} ^ k; return ((x * (x + 1u)) & 1u) != 0; }
__attribute__((unused)) static void __slb_junk_${tag}(unsigned k) { volatile unsigned a = k; for (unsigned i = 0; i < (a & 7u); i++) a = a * 2654435761u + i; if (a == 0x5a5a5a5au) abort(); }${cStringSupport(tag, ctable, key)}${subst ? substKeys(tag) : ''}
${stripLogs ? '/* 日志防泄漏：本文件的 NSLog 不输出 */\n#ifdef NSLog\n#undef NSLog\n#endif\n#define NSLog(...) ((void)0)\n' : ''}`
  // 放在文件开头连续的导入区之后（只认开头一段：导入 / 空行 / 注释；遇到其他内容即停）
  let last = 0
  let pos = 0
  let inBlock = false
  for (const line of code.split('\n')) {
    const end = pos + line.length + 1
    if (inBlock) {
      if (line.includes('*/')) inBlock = false
    } else if (/^\s*(#\s*(import|include)\b|@import\b)/.test(line)) last = end
    else if (/^\s*\/\*/.test(line)) inBlock = !line.includes('*/')
    else if (!/^\s*(\/\/.*)?$/.test(line)) break
    pos = end
  }
  last = Math.min(last, code.length)
  return code.slice(0, last) + '\n' + sup + code.slice(last)
}

function swiftSupport(tag, table, key, foundation) {
  const { data, off, len } = encTable(table, key)
  const dataExpr = foundation && data.length ? `Array(Data(base64Encoded: "${data.toString('base64')}")!)` : `[${[...data].join(', ')}] as [UInt8]`
  return `

// SLB-Shield：字符串加密 + 不透明谓词（自动生成）
fileprivate enum _SLB_${tag} {
    static let t: [String] = {
        let d: [UInt8] = ${dataExpr}
        let k: [UInt8] = [${[...key].join(', ')}]
        let o: [Int] = [${off.join(', ')}]
        let l: [Int] = [${len.join(', ')}]
        var r: [String] = []
        r.reserveCapacity(o.count)
        for i in 0..<o.count {
            var b = [UInt8](repeating: 0, count: l[i])
            for j in 0..<l[i] { b[j] = d[o[i] + j] ^ k[(j &* 13 &+ i) % k.count] }
            r.append(String(decoding: b, as: UTF8.self))
        }
        return r
    }()
    // 不透明谓词：种子在运行时才确定（编译器无法常量折叠），只计算一次
    static let seed: UInt32 = UInt32(truncatingIfNeeded: getpid()) &* 2654435761
    @inline(__always) static func op(_ k: UInt32) -> Bool {
        let x = seed ^ k
        return (x &* (x &+ 1)) & 1 == 1
    }
    @inline(never) static func junk(_ k: UInt32) {
        var a = k
        for i in 0..<(a & 7) { a = a &* 2654435761 &+ i }
        if a == 0x5a5a5a5a { abort() }
    }
}
`
}

export const _internal = { objcBodies, swiftBodies, objcStatements, swiftStatements }
