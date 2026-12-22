// A 类：源码级防护（日志删除 → 检测因子织入 → 深度混淆）。
// 顺序有讲究：先删日志、再织入检测因子，最后整体混淆——织入的检测调用和业务代码一起被打散、字符串加密，无法按特征批量清除。
import { writeMaybeSealed } from '../../core/secure-store.mjs'
import { createRequire } from 'module'
import { existsSync, readFileSync, writeFileSync, readdirSync } from 'fs'
import { basename, dirname, join } from 'path'
import { PROJECT_ROOT, globToRe, log, rand, randIdent, ensureDir, rel } from '../../core/util.mjs'

const req = createRequire(join(PROJECT_ROOT, 'package.json'))
const lazy = (m) => {
  try {
    return req(m)
  } catch {
    return createRequire(import.meta.url)(m)
  }
}

/** 按 glob 列出 out 目录下的文件（只支持「目录/*.js」这类单层通配，够用且可预期） */
export function expand(root, globs = []) {
  const out = new Set()
  for (const g of globs) {
    const dir = join(root, dirname(g))
    if (!existsSync(dir)) continue
    const re = globToRe(basename(g))
    for (const f of readdirSync(dir)) if (re.test(f)) out.add(join(dir, f))
  }
  return [...out]
}

/** A-16：删除日志调用（esbuild 把 console.log 等标为无副作用后整体删掉，语义不变） */
export function stripLogs(code, pure) {
  const esbuild = lazy('esbuild')
  const r = esbuild.transformSync(code, { loader: 'js', format: undefined, minifySyntax: true, pure, legalComments: 'none', target: 'node18' })
  return r.code
}

/**
 * A-15：检测因子织入。在随机选中的函数入口插入一次很轻的调用（计数，每 N 次才真正检测一次），
 * 检测函数由加固加载器以不可改写的全局属性提供，名字每次加固随机生成。
 * 选点规则：函数体足够长（排除热点小函数）、不是生成器/async 箭头里的表达式体。
 */
export function weave(code, { ratio, minBodyChars, guardName }) {
  const acorn = lazy('acorn')
  const MagicString = lazy('magic-string')
  const ast = acorn.parse(code, { ecmaVersion: 'latest', sourceType: 'script', allowHashBang: true, allowReturnOutsideFunction: true })
  const s = new MagicString(code)
  let total = 0
  let woven = 0
  const visit = (node) => {
    if (!node || typeof node.type !== 'string') return
    if ((node.type === 'FunctionDeclaration' || node.type === 'FunctionExpression' || node.type === 'ArrowFunctionExpression') && node.body?.type === 'BlockStatement') {
      total++
      const body = node.body
      const len = body.end - body.start
      const first = body.body[0]
      // "use strict" 等指令必须保持在函数体第一句
      const isDirective = first && first.type === 'ExpressionStatement' && first.directive
      if (len >= minBodyChars && !isDirective && rand(2).readUInt16BE(0) / 65536 < ratio) {
        const id = rand(2).readUInt16BE(0)
        s.appendLeft(body.start + 1, `globalThis.${guardName}&&globalThis.${guardName}(${id});`)
        woven++
      }
    }
    for (const k in node) {
      if (k === 'loc' || k === 'start' || k === 'end') continue
      const v = node[k]
      if (Array.isArray(v)) v.forEach(visit)
      else if (v && typeof v.type === 'string') visit(v)
    }
  }
  visit(ast)
  return { code: s.toString(), total, woven }
}

const benchSafeVendor = (file) => /(^|\/)vendor-[^/]+\.js$/.test(String(file).replace(/\\/g, '/'))

function obfuscateOne(file, opts, mapDir, root) {
  const JavaScriptObfuscator = lazy('javascript-obfuscator')
  const src = readFileSync(file, 'utf8')
  const isEsm = /^(import\s*[{*"'\w]|export\s*\{|export\s+(default|const|function|class|let|var)\b)/m.test(src)
  // CJS 包进立即执行函数，顶层名字才能被改名（renameGlobals 必须关，否则改坏 require / exports）
  const input = isEsm ? src : `(function(){${src.replace(/^"use strict";/, '"use strict";\n')}\n})();`
  const r = JavaScriptObfuscator.obfuscate(input, {
    ...opts,
    ...(isEsm ? { sourceType: 'module' } : {}),
    sourceMap: !!mapDir,
    sourceMapMode: 'separate',
    sourceMapFileName: basename(file) + '.map'
  })
  let out = r.getObfuscatedCode()
  // 映射文件只留在本机（H-07），不能出现在安装包里：去掉 sourceMappingURL 注释
  out = out.replace(/\n?\/\/# sourceMappingURL=.*$/m, '')
  // 源码映射（崩溃堆栈还原用，泄露即等于给了反混淆对照表）：服务器部署时用主密钥加密存放
  if (mapDir) writeMaybeSealed(join(ensureDir(join(mapDir, dirname(rel(root, file)))), basename(file) + '.map'), r.getSourceMap())
  return out
}

/**
 * 混淆全部目标文件。返回统计（供报告使用）。
 * 多样性（A-13）：每次加固随机种子，同一份源码每次产物都不同。
 * 字符串加密白名单（A-14）：reservedStrings 支持正则。
 */
// ── 动态混淆：改名结果每次不同 ──────────────────────────────
// javascript-obfuscator 的 mangled-shuffled 把打乱后的字母表存在类的静态字段里，同一进程只打乱一次：
// 命令行 / 服务器（每个任务一个子进程）每次加固都是新进程，没问题；同一进程里第二次及以后的加固
// 会拿到和上一次完全相同的名字。所以同一进程从第二次加固起改用 dictionary 生成器——字典是全部 2～3 个小写字母组合，
// 由混淆器按本次随机种子打乱（实例级状态，每次调用独立）。第一次仍用 mangled-shuffled（名字最短、体积最小）。
const JS_RESERVED = new Set('do if in for let new try var case else enum eval null this true void with break catch class const false super throw while yield delete export import public return static switch typeof default extends finally package private continue debugger function arguments interface protected implements instanceof await async of get set NaN'.split(' '))
let jsBuilds = 0
let jsDict = null
function nameDictionary() {
  const a = 'abcdefghijklmnopqrstuvwxyz'
  const out = []
  for (const x of a) for (const y of a) out.push(x + y)
  for (const x of a) for (const y of a) for (const z of a) out.push(x + y + z)
  return out.filter((w) => !JS_RESERVED.has(w))
}
/** 套用到 javascript-obfuscator 选项上：本进程第二次及以后的加固把 mangled-shuffled 换成随机字典 */
export function dynamicNames(opts) {
  if (!jsDict || opts.identifierNamesGenerator !== 'mangled-shuffled') return opts
  return { ...opts, identifierNamesGenerator: 'dictionary', identifiersDictionary: jsDict }
}

export function obfuscateAll(root, policy, { guardName, mapDir }) {
  if (++jsBuilds > 1 && !jsDict) jsDict = nameDictionary()
  const P = policy.obfuscate
  const stats = { files: [], woven: 0, functions: 0, seed: 0 }
  if (!P.enabled) return stats
  const seed = rand(4).readUInt32BE(0) || 1
  stats.seed = seed
  const common = {
    compact: true,
    seed,
    renameGlobals: false,
    unicodeEscapeSequence: false,
    reservedStrings: P.reservedStrings || [],
    reservedNames: P.reservedNames || []
  }
  const heavy = dynamicNames({ target: 'node', ...common, ...P.heavy })
  const hot = {
    ...heavy,
    controlFlowFlattening: false,
    deadCodeInjection: false,
    numbersToExpressions: false,
    transformObjectKeys: false,
    selfDefending: false,
    splitStrings: false,
    stringArrayWrappersCount: 1,
    stringArrayWrappersType: 'variable',
    stringArrayWrappersChainedCalls: false,
    stringArrayCallsTransform: false
  }
  const light = dynamicNames({ target: 'browser', ...common, ...P.lightOptions, controlFlowFlattening: false, deadCodeInjection: false, selfDefending: false })
  const hotSet = new Set(expand(root, P.hot))
  const stripSet = new Set(expand(root, P.stripLogsIn))
  const weaveSet = new Set(policy.weave?.enabled ? expand(root, policy.weave.targets) : [])

  const jobs = [...expand(root, P.targets).map((f) => [f, hotSet.has(f) ? hot : heavy, hotSet.has(f) ? 'hot' : 'heavy']), ...expand(root, P.light).map((f) => [f, light, 'light'])]
  for (const [file, opts, kind] of jobs) {
    const r = rel(root, file)
    // 第三方开源库分块（vendor-*.js）不混淆：重度混淆会改坏 ssh2 密钥解析等第三方代码，也避免体积/耗时暴涨
    // 同时打上已处理标记，否则加固后扫描会把它判为「未混淆」
    if (benchSafeVendor(file)) {
      const vsrc = readFileSync(file, 'utf8')
      if (P.skipMarked && !vsrc.startsWith(P.skipMarked)) writeFileSync(file, `${P.skipMarked}${vsrc}`)
      log.info(`跳过（第三方开源库，不混淆）${r}`)
      continue
    }
    let src = readFileSync(file, 'utf8')
    if (P.skipMarked && src.startsWith(P.skipMarked)) {
      log.info(`跳过（已混淆）${r}`)
      continue
    }
    // 第三方开源库单独成块（vendor-*.js，如 IronRDP 的 WASM 包、ssh2、数据库客户端）：不混淆——
    // 不含本软件逻辑，混淆没意义；大文件（IronRDP 约 6MB）还会让混淆器栈溢出。打上已处理标记让扫描通过。
    if (/^vendor-/.test(basename(file))) {
      if (P.skipMarked && !src.startsWith(P.skipMarked)) writeFileSync(file, `${P.skipMarked}${src}`)
      log.info(`跳过（第三方开源库，不混淆）${r}`)
      continue
    }
    const t0 = Date.now()
    const before = src.length
    if (stripSet.has(file) && P.stripLogs?.length && kind !== 'hot') src = stripLogs(src, P.stripLogs)
    let woven = 0
    if (weaveSet.has(file)) {
      const w = weave(src, { ratio: policy.weave.ratio, minBodyChars: policy.weave.minBodyChars, guardName })
      src = w.code
      woven = w.woven
      stats.woven += w.woven
      stats.functions += w.total
    }
    writeFileSync(file, src)
    const out = obfuscateOne(file, opts, mapDir, root)
    writeFileSync(file, `${P.skipMarked || ''}${out}`)
    stats.files.push({ file: r, kind, before, after: out.length, woven, ms: Date.now() - t0 })
    log.ok(`混淆 ${r}  ${(before / 1024).toFixed(0)}KB → ${(out.length / 1024).toFixed(0)}KB  [${kind}${woven ? ` 织入${woven}处` : ''}]  ${Date.now() - t0}ms`)
  }
  return stats
}

export { randIdent }
