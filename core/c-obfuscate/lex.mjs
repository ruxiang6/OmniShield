// Objective-C / Swift 词法：找出字符串、字符、注释、预处理行的位置，并生成“遮罩文本”
// （这些片段被替换成等长的占位符，括号匹配与语句切分在遮罩文本上进行，不会被字符串里的符号干扰）。

/** 返回 { masked, strings:[{start,end,kind,body}] }。kind: objc（@"…"）| c（"…"）| swift | swift-interp | swift-multi | swift-raw */
export function lex(src, lang) {
  const out = src.split('')
  const strings = []
  const n = src.length
  let i = 0
  const blank = (a, b, keepNl = true) => {
    for (let k = a; k < b; k++) if (!(keepNl && out[k] === '\n')) out[k] = ' '
  }
  const fillStr = (a, b) => {
    // 保留引号，内容换成 x，长度不变（换行保留，行列号不变）
    for (let k = a + 1; k < b - 1; k++) if (out[k] !== '\n') out[k] = 'x'
  }
  while (i < n) {
    const c = src[i]
    const d = src[i + 1]
    // 注释
    if (c === '/' && d === '/') {
      const e = src.indexOf('\n', i)
      const end = e === -1 ? n : e
      blank(i, end)
      i = end
      continue
    }
    if (c === '/' && d === '*') {
      // Swift 支持嵌套块注释
      let depth = 1
      let k = i + 2
      while (k < n && depth > 0) {
        if (lang === 'swift' && src[k] === '/' && src[k + 1] === '*') (depth++, (k += 2))
        else if (src[k] === '*' && src[k + 1] === '/') (depth--, (k += 2))
        else k++
      }
      blank(i, k)
      i = k
      continue
    }
    if (lang === 'objc') {
      // 预处理行（含续行）
      if (c === '#' && /(^|\n)[ \t]*$/.test(src.slice(Math.max(0, i - 200), i))) {
        let k = i
        while (k < n) {
          const e = src.indexOf('\n', k)
          if (e === -1) {
            k = n
            break
          }
          if (src[e - 1] === '\\') k = e + 1
          else {
            k = e
            break
          }
        }
        blank(i, k)
        i = k
        continue
      }
      if (c === "'") {
        let k = i + 1
        while (k < n && src[k] !== "'") k += src[k] === '\\' ? 2 : 1
        fillStr(i, k + 1)
        i = k + 1
        continue
      }
      if (c === '"' || (c === '@' && d === '"')) {
        const s = c === '@' ? i + 1 : i
        let k = s + 1
        while (k < n && src[k] !== '"' && src[k] !== '\n') k += src[k] === '\\' ? 2 : 1
        strings.push({ start: i, end: k + 1, kind: c === '@' ? 'objc' : 'c', body: src.slice(s + 1, k) })
        fillStr(s, k + 1)
        i = k + 1
        continue
      }
    } else {
      // Swift：原始字符串 #"…"#、多行 """…"""、普通字符串（含插值 \( … ) 内可嵌套字符串）
      if (c === '#' && (d === '"' || d === '#')) {
        let h = 0
        while (src[i + h] === '#') h++
        if (src[i + h] === '"') {
          const multi = src.startsWith('"""', i + h)
          const close = (multi ? '"""' : '"') + '#'.repeat(h)
          const e = src.indexOf(close, i + h + (multi ? 3 : 1))
          const end = e === -1 ? n : e + close.length
          strings.push({ start: i, end, kind: 'swift-raw', body: '' })
          fillStr(i + h, end - h)
          i = end
          continue
        }
      }
      if (c === '"') {
        if (src.startsWith('"""', i)) {
          const e = src.indexOf('"""', i + 3)
          const end = e === -1 ? n : e + 3
          strings.push({ start: i, end, kind: 'swift-multi', body: '' })
          fillStr(i + 2, end - 2)
          i = end
          continue
        }
        let k = i + 1
        let interp = false
        while (k < n && src[k] !== '"' && src[k] !== '\n') {
          if (src[k] === '\\' && src[k + 1] === '(') {
            interp = true
            let depth = 1
            k += 2
            while (k < n && depth > 0) {
              if (src[k] === '(') depth++
              else if (src[k] === ')') depth--
              else if (src[k] === '"') {
                k++
                while (k < n && src[k] !== '"') k += src[k] === '\\' ? 2 : 1
              }
              k++
            }
            continue
          }
          k += src[k] === '\\' ? 2 : 1
        }
        strings.push({ start: i, end: k + 1, kind: interp ? 'swift-interp' : 'swift', body: src.slice(i + 1, k) })
        fillStr(i, k + 1)
        i = k + 1
        continue
      }
    }
    i++
  }
  return { masked: out.join(''), strings }
}

/** 在遮罩文本里从 open（指向 ( [ {）找到匹配的闭合位置 */
export function matchClose(m, open) {
  const pairs = { '(': ')', '[': ']', '{': '}' }
  const stack = [pairs[m[open]]]
  for (let k = open + 1; k < m.length; k++) {
    const ch = m[k]
    if (pairs[ch]) stack.push(pairs[ch])
    else if (ch === ')' || ch === ']' || ch === '}') {
      if (stack.pop() !== ch) return -1
      if (!stack.length) return k
    }
  }
  return -1
}

/** 字符串转义还原（C / Swift 常见转义），用于取得字面量的真实内容 */
export function unescape(body, lang) {
  return body.replace(/\\(u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|[0-7]{1,3}|.)/g, (m, e) => {
    if (e[0] === 'u' && e[1] === '{') return String.fromCodePoint(parseInt(e.slice(2, -1), 16))
    if (lang === 'objc' && e[0] === 'x') return String.fromCharCode(parseInt(e.slice(1), 16))
    if (lang === 'objc' && /^[0-7]+$/.test(e)) return String.fromCharCode(parseInt(e, 8))
    return { n: '\n', t: '\t', r: '\r', '"': '"', "'": "'", '\\': '\\', 0: '\0', a: '\x07', b: '\b', f: '\f', v: '\v', '?': '?' }[e] ?? m
  })
}

/** 偏移 → 行列（1 起） */
export function lineCol(src, off) {
  let line = 1
  let last = -1
  for (let k = 0; k < off; k++) if (src.charCodeAt(k) === 10) (line++, (last = k))
  return { line, col: off - last }
}
