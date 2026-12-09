// iOS Objective-C 符号混淆（BK-051）：类名 / 协议名 / 方法名片段在全工程范围一致替换成随机名。
// 只改「确定没有任何地方按名字引用」的符号：
//   × 系统 SDK 头文件里出现过的标识符（系统回调、重写的系统方法不受影响）
//   × 出现在任何字符串字面量、Storyboard / XIB / plist / strings / json 里的（NSClassFromString、界面连线、KVC）
//   × 属性名（KVC / KVO / JSON 映射按属性名取值）、IBAction / IBOutlet、main、以下划线开头的
//   × 含 Swift 的混合工程（Swift 按 ObjC 名字桥接）整体不做
// 产出映射表（原名 → 新名），用于还原崩溃堆栈。
import { execFileSync } from 'child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'fs'
import { join, relative } from 'path'
import { randomBytes, createHash } from 'crypto'
import { SHIELD_DIR, CACHE_DIR } from '../../core/util.mjs'
import { lex } from '../../core/c-obfuscate/lex.mjs'

/** SDK 头文件里的全部标识符（按 SDK 路径缓存） */
export function sdkIdentifiers() {
  const sdks = ['iphonesimulator', 'iphoneos', 'macosx'].map((s) => {
    try {
      return execFileSync('xcrun', ['--sdk', s, '--show-sdk-path'], { encoding: 'utf8' }).trim()
    } catch {
      return null
    }
  }).filter(Boolean)
  const key = createHash('sha256').update(sdks.join('|')).digest('hex').slice(0, 12)
  const cache = join(CACHE_DIR, `sdk-idents-${key}.txt`)
  if (existsSync(cache)) return new Set(readFileSync(cache, 'utf8').split('\n'))
  const set = new Set()
  const scan = (d) => {
    let ents
    try {
      ents = readdirSync(d, { withFileTypes: true })
    } catch {
      return
    }
    for (const e of ents) {
      const p = join(d, e.name)
      if (e.isDirectory() || (e.isSymbolicLink() && !e.name.endsWith('.h'))) {
        if (e.isDirectory()) scan(p)
      } else if (e.name.endsWith('.h') || e.name.endsWith('.modulemap') || e.name.endsWith('.apinotes')) {
        for (const m of readFileSync(p, 'latin1').matchAll(/[A-Za-z_][A-Za-z0-9_]*/g)) set.add(m[0])
      }
    }
  }
  for (const s of sdks) {
    scan(join(s, 'System', 'Library', 'Frameworks'))
    scan(join(s, 'usr', 'include'))
  }
  mkdirSync(CACHE_DIR, { recursive: true })
  writeFileSync(cache, [...set].join('\n'))
  return set
}

const RESOURCE = /\.(storyboard|xib|plist|strings|stringsdict|json|xcdatamodel|xcdatamodeld|contents|entitlements|intentdefinition)$/i
function walkAll(dir, out = []) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name)
    if (e.isDirectory()) {
      if (!/^(\.git|build|DerivedData|\.shield-.*)$/.test(e.name)) walkAll(p, out)
    } else out.push(p)
  }
  return out
}

/**
 * files：[{ rel, lang, src }]（会就地改 src）；root：工程目录。返回 { map, stats } 或 { skipped: 原因 }
 */
export function obfuscateSymbols(files, root, opts = {}) {
  if (files.some((f) => f.lang === 'swift')) return { skipped: '工程含 Swift（Swift 按 Objective-C 名字桥接），符号混淆跳过' }
  const objc = files.filter((f) => f.lang === 'objc')
  if (!objc.length) return { skipped: '没有 Objective-C 源文件' }
  const sdk = sdkIdentifiers()
  // 头文件也要一起改（声明与实现保持一致）
  const all = walkAll(root)
  const EXT = /(^|\/)(Pods|Carthage|vendor|Vendor|ThirdParty|third_party|External|\w+\.framework|\w+\.xcframework)\//
  const headers = all.filter((p) => /\.(h|hpp)$/.test(p) && !EXT.test(relative(root, p)))
  // 第三方库（不改）的头文件：里面的名字一律保留，避免项目调用的第三方方法被改名（编译只报警告，运行时才崩）
  const external = new Set()
  for (const p of all.filter((x) => /\.(h|hpp|swiftinterface)$/.test(x) && EXT.test(relative(root, x))))
    for (const w of readFileSync(p, 'latin1').matchAll(/[A-Za-z_]\w*/g)) external.add(w[0])
  const units = [...objc.map((f) => ({ f, src: f.src })), ...headers.map((p) => ({ path: p, src: readFileSync(p, 'utf8') }))]
  const masked = units.map((u) => ({ u, L: lex(u.src, 'objc') }))

  // 1. 候选：工程里声明的类 / 协议 / 方法名片段
  const cand = new Set()
  const props = new Set()
  for (const { L } of masked) {
    const m = L.masked
    for (const x of m.matchAll(/@(?:interface|implementation|protocol|class)\s+([A-Za-z_]\w*)/g)) cand.add(x[1])
    for (const x of m.matchAll(/@class\s+([^;]+);/g)) for (const n of x[1].split(',')) cand.add(n.trim())
    // 方法声明 / 实现：- (type)part1:(T)a part2:(T)b
    for (const x of m.matchAll(/^[ \t]*[-+][ \t]*\([^)]*\)\s*([^{;]+)/gm)) {
      const sig = x[1]
      const parts = [...sig.matchAll(/([A-Za-z_]\w*)\s*:/g)].map((y) => y[1])
      if (!parts.length) {
        const u = /^([A-Za-z_]\w*)/.exec(sig.trim())
        if (u) cand.add(u[1])
      } else parts.forEach((p) => cand.add(p))
    }
    for (const x of m.matchAll(/@property\s*(\([^)]*\))?[^;]*?([A-Za-z_]\w*)\s*(;|__attribute__|NS_|API_)/g)) {
      props.add(x[2])
      const attrs = x[1] || ''
      for (const y of attrs.matchAll(/(getter|setter)\s*=\s*([A-Za-z_]\w*)/g)) props.add(y[2])
    }
  }
  // 2. 排除
  const words = new Set()
  for (const { L } of masked) for (const s of L.strings) for (const w of String(s.body).matchAll(/[A-Za-z_]\w*/g)) words.add(w[0])
  for (const p of all.filter((x) => RESOURCE.test(x) || /\.xcdatamodeld?\//.test(x))) {
    try {
      for (const w of readFileSync(p, 'latin1').matchAll(/[A-Za-z_]\w*/g)) words.add(w[0])
    } catch {}
  }
  const ib = new Set()
  for (const { L } of masked) for (const x of L.masked.matchAll(/IBAction\s*\)\s*([A-Za-z_]\w*)/g)) ib.add(x[1])
  const reasons = { sdk: 0, string: 0, property: 0, short: 0 }
  const keep = (n) => {
    if (n.length < 3 || n.startsWith('_') || n === 'main') return (reasons.short++, true)
    if (sdk.has(n) || external.has(n)) return (reasons.sdk++, true)
    if (props.has(n) || ib.has(n) || props.has(n.replace(/^set([A-Z])/, (a, c) => c.toLowerCase()))) return (reasons.property++, true)
    if (words.has(n)) return (reasons.string++, true)
    if (/^(init|copy|mutableCopy|new|alloc|dealloc|set[A-Z])/.test(n)) return (reasons.sdk++, true) // ARC 命名约定 / 属性存取
    return false
  }
  const names = [...cand].filter((n) => !keep(n))
  // 3. 随机名（字母开头，避免与已有标识符冲突）
  const used = new Set([...sdk])
  for (const { L } of masked) for (const x of L.masked.matchAll(/[A-Za-z_]\w*/g)) used.add(x[0])
  const map = {}
  for (const n of names) {
    let r
    do r = `${String.fromCharCode(97 + (randomBytes(1)[0] % 26))}${randomBytes(5).toString('hex')}`
    while (used.has(r))
    used.add(r)
    map[n] = r
  }
  // 4. 全工程一致替换（只改代码区，字符串与注释不动）
  const re = names.length ? new RegExp(`\\b(${names.sort((a, b) => b.length - a.length).join('|')})\\b`, 'g') : null
  let count = 0
  for (const { u, L } of masked) {
    if (!re) break
    let out = ''
    let last = 0
    for (const x of L.masked.matchAll(re)) {
      out += u.src.slice(last, x.index) + map[x[1]]
      last = x.index + x[1].length
      count++
    }
    const next = out + u.src.slice(last)
    if (u.f) u.f.src = next
    else if (next !== u.src) writeFileSync(u.path, next)
  }
  return { map, stats: { symbols: names.length, refs: count, kept: reasons, headers: headers.length } }
}
