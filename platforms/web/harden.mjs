// H5 与微信小程序 JS 加固（征信中心 ★：H5 / 小程序 JS 控制流混淆 + 字符串加密；BK-070 / 071：多态、禁止控制台输出、防调试、域名绑定）
//   H5：发布目录（含 .html）里的 .js 与页面内联脚本 → 控制流平坦化 + 字符串 RC4 加密 + 伪代码 + 防格式化 + 防调试 + 禁止控制台 + 域名绑定
//   小程序：目录里有 app.json → .js 用「不动态执行代码」的配置混淆（微信禁止 eval / new Function）；不做防格式化（上传时微信可能再压缩）
// 第三方库（*.min.js、vendor、node_modules、miniprogram_npm 等）不处理。每次加固随机种子，产物各不相同（多态）。
import { createRequire } from 'module'
import { cpSync, existsSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
import { basename, join, relative, resolve } from 'path'
import { randomBytes } from 'crypto'
import { PROJECT_ROOT, log, posix } from '../../core/util.mjs'
import { writeReport } from '../../core/report.mjs'
import { virtualizeJs } from './jsvmp.mjs'
import { equivalentTransform, shellScript } from './equiv.mjs'

const req = createRequire(join(PROJECT_ROOT, 'package.json'))
// cordova.js / cordova_plugins.js / plugins/：混合应用运行时（cordova.js 靠自己的 <script src> 推算插件目录，不能改、不能内联）
const THIRD = /(^|\/)(node_modules|miniprogram_npm|vendor|vendors|lib|libs|third[-_]?party|plugins)(\/|$)|\.min\.js$|(^|\/)cordova(_plugins)?\.js$|(^|\/)(chunk-vendors|jquery|vue(\.runtime)?|react(-dom)?|lodash|echarts|axios|moment)[.\-]/i

function walk(dir, out = []) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name)
    if (e.isDirectory()) walk(p, out)
    else out.push(p)
  }
  return out
}

export function detectWeb(dir) {
  if (!existsSync(dir) || !statSync(dir).isDirectory()) return null
  if (existsSync(join(dir, 'app.json')) && (existsSync(join(dir, 'app.js')) || existsSync(join(dir, 'project.config.json')))) return 'miniprogram'
  if (walk(dir).some((f) => /\.html?$/i.test(f) && !THIRD.test(posix(relative(dir, f))))) return 'h5'
  return null
}

function options(kind, P, seed) {
  const common = {
    compact: true,
    seed,
    renameGlobals: false, // 多文件共享全局变量（H5 多个 <script>、小程序 getApp），不能改全局名
    identifierNamesGenerator: 'hexadecimal',
    controlFlowFlattening: true,
    controlFlowFlatteningThreshold: P.cffThreshold ?? 0.75,
    deadCodeInjection: true,
    deadCodeInjectionThreshold: P.deadCodeThreshold ?? 0.3,
    stringArray: true,
    stringArrayEncoding: ['rc4'],
    stringArrayThreshold: 1,
    stringArrayRotate: true,
    stringArrayShuffle: true,
    stringArrayIndexShift: true,
    stringArrayWrappersCount: 2,
    stringArrayWrappersType: 'function',
    splitStrings: true,
    splitStringsChunkLength: 6,
    numbersToExpressions: true,
    transformObjectKeys: true,
    simplify: true,
    unicodeEscapeSequence: false,
    disableConsoleOutput: P.disableConsole !== false,
    reservedStrings: P.reservedStrings || []
  }
  if (kind === 'miniprogram')
    return { ...common, target: 'browser-no-eval', selfDefending: false, debugProtection: P.debugProtection !== false, debugProtectionInterval: P.debugProtection !== false ? 4000 : 0 }
  return {
    ...common,
    target: 'browser',
    selfDefending: true,
    debugProtection: P.debugProtection !== false,
    debugProtectionInterval: P.debugProtection !== false ? 4000 : 0,
    ...(P.domains?.length ? { domainLock: P.domains, domainLockRedirectUrl: P.domainRedirect || 'about:blank' } : {})
  }
}

const isModule = (code) => /^\s*(import\s*[{*"'\w]|export\s)/m.test(code)

export async function hardenWeb(input, policy, opts = {}) {
  const t0 = Date.now()
  input = resolve(input)
  const kind = detectWeb(input)
  if (!kind) throw new Error('不是 H5 发布目录（含 .html）或微信小程序目录（含 app.json）')
  const out = resolve(opts.out || `${input}-shield`)
  const P = policy.web || {}
  const O = req('javascript-obfuscator')
  const seed = randomBytes(4).readUInt32LE(0) || 1
  log.step(`${kind === 'h5' ? 'H5' : '微信小程序'} JS 加固 ${basename(input)}`)
  rmSync(out, { recursive: true, force: true })
  cpSync(input, out, { recursive: true })
  const opt = options(kind, P, seed)
  const stats = { files: 0, inline: 0, skipped: 0, before: 0, after: 0, vmp: 0, vmpProtos: 0, vmpSkip: [] }
  // JS 代码虚拟化（BK-070）：web.vmp.include（函数名通配）/ web.vmp.all，或函数体首句 'use vmp'；先虚拟化再混淆（解释器一起混淆）
  const VP = P.vmp || {}
  const vmpOn = VP.enabled !== false && (VP.all || (VP.include || []).length > 0)
  // 资产识别（policy.assets）：apply 时每个文件的核心函数并入 JS 虚拟化（按文件给名字，不误选别的文件里的同名函数）
  const assetCore = new Map()
  const vmp = (code, module, rel = '') => {
    const extra = assetCore.get(rel) || []
    if (!vmpOn && !extra.length && !code.includes('use vmp')) return code
    const r = virtualizeJs(code, { include: [...(VP.include || []), ...extra], all: !!VP.all, module })
    stats.vmp += r.funcs.length
    stats.vmpProtos += r.protos || 0
    stats.vmpSkip.push(...r.skipped)
    return r.code
  }
  // 指令等效转换（默认开启）与加壳（H5 经典脚本，web.shell = true；需要页面 CSP 允许 unsafe-eval）
  stats.equiv = 0
  stats.shell = 0
  stats.shellSkip = 0
  const pre = (code, module, rel) => {
    let c = vmp(code, module, rel)
    if (P.equivalent !== false) {
      const r = equivalentTransform(c, { module, ratio: P.equivalentRatio ?? 0.5 })
      stats.equiv += r.n
      c = r.code
    }
    return c
  }
  const post = (code, module) => {
    if (kind !== 'h5' || !P.shell || module) return code
    const r = shellScript(code)
    if (!r) {
      stats.shellSkip++
      return code
    }
    stats.shell++
    return r
  }
  const skip = [THIRD, ...(P.exclude || []).map((x) => new RegExp(x))]
  const AS = policy.assets || {}
  const inlineScripts = (html) => [...html.matchAll(/<script(\s[^>]*)?>([\s\S]*?)<\/script>/gi)].filter((m) => !/\bsrc\s*=/i.test(m[1] || '') && m[2].trim() && (!(/\btype\s*=\s*["']?([^"'\s>]+)/i.exec(m[1] || '') || [])[1] || /^(text\/javascript|application\/javascript|module)$/i.test((/\btype\s*=\s*["']?([^"'\s>]+)/i.exec(m[1] || '') || [])[1])))
  if ((AS.mode || 'report') !== 'off' && !opts.embedded) {
    const { gradeJs, jsFunctions } = await import('../../core/assets-js.mjs')
    const files = []
    for (const f of walk(out)) {
      const rel = posix(relative(out, f))
      if (skip.some((r) => r.test(rel))) continue
      if (/\.js$/i.test(f)) {
        const code = readFileSync(f, 'utf8')
        files.push({ rel, code, funcs: jsFunctions(code) })
      } else if (kind === 'h5' && /\.html?$/i.test(f)) inlineScripts(readFileSync(f, 'utf8')).forEach((m, i) => files.push({ rel: `${rel}#script${i}`, code: m[2], funcs: jsFunctions(m[2]) }))
    }
    const g = gradeJs(files)
    const line = (x) => `${x.label}（${x.signals.join('、')}）`
    stats.assets = { mode: AS.mode === 'apply' ? 'apply' : 'report', counts: { core: g.byGrade.core.length, important: g.byGrade.important.length, basic: g.byGrade.basic.length }, core: g.byGrade.core.slice(0, 12).map(line), important: g.byGrade.important.slice(0, 12).map(line) }
    if (AS.mode === 'apply') for (const x of g.byGrade.core.slice(0, AS.maxCore || 60)) assetCore.set(x.file, [...(assetCore.get(x.file) || []), x.name])
  }
  const inlineIdx = new Map()
  for (const f of walk(out)) {
    const rel = posix(relative(out, f))
    if (/\.js$/i.test(f)) {
      if (skip.some((r) => r.test(rel))) {
        stats.skipped++
        continue
      }
      const src = readFileSync(f, 'utf8')
      const code = post(O.obfuscate(pre(src, isModule(src), rel), { ...opt, ...(isModule(src) ? { sourceType: 'module' } : {}) }).getObfuscatedCode(), isModule(src))
      writeFileSync(f, code)
      stats.files++
      stats.before += Buffer.byteLength(src)
      stats.after += Buffer.byteLength(code)
    } else if (kind === 'h5' && /\.html?$/i.test(f) && !skip.some((r) => r.test(rel))) {
      // 页面内联脚本（不含 src、类型为 JS 的 <script>）
      const html = readFileSync(f, 'utf8')
      const next = html.replace(/<script(\s[^>]*)?>([\s\S]*?)<\/script>/gi, (m, attrs = '', body) => {
        if (/\bsrc\s*=/i.test(attrs) || !body.trim()) return m
        const type = (/\btype\s*=\s*["']?([^"'\s>]+)/i.exec(attrs) || [])[1]
        if (type && !/^(text\/javascript|application\/javascript|module)$/i.test(type)) return m
        stats.inline++
        const ii = inlineIdx.get(rel) || 0
        inlineIdx.set(rel, ii + 1)
        const code = post(O.obfuscate(pre(body, type === 'module', `${rel}#script${ii}`), { ...opt, ...(type === 'module' ? { sourceType: 'module' } : {}) }).getObfuscatedCode(), type === 'module')
        return `<script${attrs}>${code.replace(/<\/script/gi, '<\\/script')}</script>`
      })
      if (next !== html) writeFileSync(f, next)
    }
  }
  // 资源加密（web.encrypt，缺失项 B10）：页面与静态引用的本地 JS / CSS 加密进加载页，磁盘上只有密文
  let enc = null
  // 媒体资源加密（web.media，GM-061）：在页面加密之前——注入的接管脚本随页面一起被加密
  let med = null
  if (kind === 'h5' && P.media?.enable) {
    const { encryptMedia, MEDIA_EXT } = await import('./media.mjs')
    med = encryptMedia(out, { exts: P.media.include?.length ? P.media.include : MEDIA_EXT, maxFileMB: P.media.maxFileMB || 20, skip, obfuscator: O, seed })
  }
  if (kind === 'h5' && P.encrypt) {
    const { encryptPages } = await import('./encrypt.mjs')
    enc = encryptPages(out, { skip, obfuscator: O, seed })
  }
  // 复检：语法、动态执行（小程序）、体积
  const acorn = req('acorn')
  const findings = []
  let bad = 0
  for (const f of walk(out).filter((x) => /\.js$/i.test(x) && !skip.some((r) => r.test(posix(relative(out, x)))))) {
    const code = readFileSync(f, 'utf8')
    try {
      // 混淆后代码在一行里，按「行首 import / export」判断不了是不是模块：先按脚本解析，不行再按模块解析，两种都不行才算错
      try {
        acorn.parse(code, { ecmaVersion: 'latest', sourceType: 'script', allowHashBang: true })
      } catch {
        acorn.parse(code, { ecmaVersion: 'latest', sourceType: 'module', allowHashBang: true })
      }
    } catch (e) {
      bad++
      findings.push({ level: 'error', id: 'syntax', msg: `${posix(relative(out, f))}：语法错误 ${e.message}` })
    }
  }
  if (stats.equiv) findings.unshift({ level: 'ok', id: 'equiv', msg: `指令等效转换：${stats.equiv} 处运算 / 分支改写成语义相同的形式（位运算恒等式、比较换向与取反、逻辑非、if 分支翻转，每次随机）` })
  if (P.shell && kind === 'h5') findings.unshift({ level: stats.shell ? 'ok' : 'warn', id: 'shell', msg: `加壳保护：${stats.shell} 段脚本整体加密，运行时解密后在全局作用域执行${stats.shellSkip ? `；${stats.shellSkip} 段（严格模式 / 顶层 let、const、class / 模块）不适用` : ''}；页面 CSP 需允许 unsafe-eval` })
  if (stats.vmpProtos) findings.unshift({ level: 'ok', id: 'vmp', msg: `JS 代码虚拟化（JSVMP）：${stats.vmpProtos} 个函数（含嵌套）编译成本次加固随机编码的字节码，由文件内的解释器执行${stats.vmpSkip.length ? `；${stats.vmpSkip.length} 个函数含不支持的结构保持原样（${[...new Set(stats.vmpSkip.map((x) => x.reason))].slice(0, 4).join('、')}）` : ''}` })
  else if (vmpOn) findings.unshift({ level: 'warn', id: 'vmp', msg: stats.vmpSkip.find((x) => /商业版能力/.test(x)) || 'JS 代码虚拟化：没有匹配或可虚拟化的函数' })
  findings.unshift({ level: 'ok', id: 'js', msg: `混淆 ${stats.files} 个 JS 文件${stats.inline ? `、${stats.inline} 段页面内联脚本` : ''}（第三方库 ${stats.skipped} 个未处理）：控制流平坦化 + 字符串 RC4 加密 + 伪代码 + 表达式改写 + 禁止控制台输出 + 防调试${kind === 'h5' ? ' + 防格式化' : ''}${opt.domainLock ? ` + 域名绑定（${opt.domainLock.join('、')}）` : ''}` })
  findings.push({ level: 'ok', id: 'poly', msg: `多态：本次随机种子 ${seed}，每次加固产物都不同` })
  if (enc?.commercial) {
    findings.push({ level: 'warn', id: 'encrypt', msg: enc.commercial })
    stats.encryptNote = enc.commercial
  }
  else if (enc) {
    findings.push({ level: enc.pages ? 'ok' : 'warn', id: 'encrypt', msg: `资源加密：${enc.pages} 个页面连同静态引用的 ${enc.scripts} 个 JS、${enc.styles} 个 CSS 加密进加载页（ChaCha20 + HMAC 校验，被改即不运行），已内联的原文件删除 ${enc.removed.length} 个；运行时解密后按原顺序执行${enc.csp ? `；${enc.csp} 个页面的 CSP 已补上内联脚本的 sha256` : ''}` })
    if (enc.kept.length && !opts.embedded) findings.push({ level: 'warn', id: 'encrypt-kept', msg: `这些文件已内联，但别处还按文件名引用（可能是动态加载），原文件保留（已混淆、未加密）：${enc.kept.slice(0, 10).join('、')}` })
    if (enc.modules) findings.push({ level: 'warn', id: 'encrypt-module', msg: `${enc.modules} 个 ES module 脚本（相互按相对路径 import）不加密，只做混淆` })
    if (!opts.embedded) findings.push({ level: 'warn', id: 'encrypt-csp', msg: `服务器下发 Content-Security-Policy 头的网站：script-src 要放行加载页（${(enc.loaderHashes || []).length} 个页面的哈希见报告 JSON）；运行时动态加载的脚本分块只做混淆` })
    stats.encrypt = { pages: enc.pages, scripts: enc.scripts, styles: enc.styles, removed: enc.removed, kept: enc.kept, loaderHashes: enc.loaderHashes || [] }
  }
  if (med?.commercial) findings.push({ level: 'warn', id: 'media', msg: med.commercial })
  else if (med) {
    findings.push({ level: med.files ? 'ok' : 'warn', id: 'media', msg: med.files ? `媒体资源加密：${med.files} 个图片 / 音频 / 视频（${(med.bytes / 1048576).toFixed(1)} MB）原地加密（ChaCha20 + HMAC，被改即加载失败），${med.pages} 个页面注入接管脚本——用到时在内存里解密成 Blob，<img> / <audio> / <video>、new Audio、fetch、XMLHttpRequest（Cocos / Laya 等引擎）都可用${med.inlinedCss ? `；${med.inlinedCss} 个引用了加密图片的样式表已内联` : ''}` : '媒体资源加密：没有匹配的媒体文件' })
    if (med.skipped.length) findings.push({ level: 'warn', id: 'media-skip', msg: `媒体资源未加密：${med.skipped.slice(0, 8).map((x) => `${x.file}（${x.reason}）`).join('、')}${med.skipped.length > 8 ? ' 等' : ''}` })
    if (med.files && !opts.embedded) findings.push({ level: 'warn', id: 'media-scope', msg: '媒体资源加密的范围：JS 直接改 element.style.backgroundImage、运行时动态加载的 CSS、srcset 响应式图片不经接管；服务器下发 CSP 头时 img-src / media-src / connect-src 要放行 blob:' })
    if (med.styleCsp) findings.push({ level: 'warn', id: 'media-csp', msg: `${med.styleCsp} 个页面的 CSP 给 style-src 加了 'unsafe-inline'：引用加密图片的样式表被内联、运行时要改写其中的 url(...)` })
    stats.media = { files: med.files, bytes: med.bytes, skipped: med.skipped }
  }
  if (kind === 'miniprogram') {
    const app = JSON.parse(readFileSync(join(out, 'app.json'), 'utf8'))
    const subRoots = (app.subPackages || app.subpackages || []).map((s) => s.root.replace(/\/$/, ''))
    const mainSize = walk(out)
      .filter((f) => !subRoots.some((r) => posix(relative(out, f)).startsWith(r + '/')) && !/project\.(private\.)?config\.json$/.test(f))
      .reduce((a, f) => a + statSync(f).size, 0)
    findings.push({ level: mainSize > 2 * 1048576 ? 'error' : 'ok', id: 'size', msg: `主包 ${(mainSize / 1048576).toFixed(2)} MB（微信上限 2 MB）${mainSize > 2 * 1048576 ? '：超限，请把页面拆进分包或调低 web.cffThreshold / deadCodeThreshold' : ''}` })
    findings.push({ level: 'warn', id: 'upload', msg: '上传时请保持开发者工具里的「代码压缩」「ES6 转 ES5」与加固前一致；加固产物已避开 eval / new Function' })
    if (mainSize > 2 * 1048576) bad++
  } else if (!opt.domainLock && !opts.embedded) findings.push({ level: 'warn', id: 'domain', msg: '没有配置域名绑定（policy.web.domains）：整站被拷到别的域名下仍能运行' })
  if (stats.assets) {
    const a = stats.assets
    findings.push({ level: 'ok', id: 'assets', msg: `资产识别（按代码行为分级）：核心 ${a.counts.core} 个函数、重要 ${a.counts.important} 个、基础 ${a.counts.basic} 个${a.core.length ? `；核心：${a.core.slice(0, 6).join('；')}` : ''}` })
    if (a.mode === 'apply') findings.push({ level: 'ok', id: 'assets', msg: `按资产分级加固：核心函数并入 JS 代码虚拟化（实际虚拟化 ${stats.vmp} 个；async / 生成器 / class 等不支持的保持混淆）` })
    else if (a.counts.core) findings.push({ level: 'warn', id: 'assets', msg: `发现 ${a.counts.core} 个核心资产函数（加解密 / 签名 / 密钥常量等）：策略 assets.mode = "apply" 自动并入 JS 代码虚拟化，或在 web.vmp.include 里列出` })
  }
  // 美术资源水印（GM-064）：输出目录里的 PNG 嵌入不可见水印（标识默认 web-<随机种子>，写进报告；shield watermark 提取）
  let wmLabel = ''
  if (policy.watermark?.enable && !opts.embedded) {
    const { wmKeyFor, wmId, watermarkDir } = await import('../../core/watermark.mjs')
    wmLabel = policy.watermark.id || `web-${seed}`
    const k = await wmKeyFor(policy.watermark.app || basename(input), policy.watermark.key || '')
    const r = await watermarkDir(out, wmId(wmLabel), k.key)
    findings.push({ level: 'ok', id: 'watermark', msg: `美术资源水印：${r.files} 张 PNG 嵌入不可见水印（标识 ${wmLabel} → ${wmId(wmLabel).toString('hex')}）${r.skipped ? `，${r.skipped} 张太小跳过` : ''}；资源被盗用时用 shield watermark <图片> --app ${policy.watermark.app || basename(input)} 提取${k.file ? `（水印密钥 ${k.file}，请备份）` : ''}` })
  }
  findings.push({ level: 'ok', id: 'size-js', msg: `JS 体积 ${(stats.before / 1024).toFixed(0)} KB → ${(stats.after / 1024).toFixed(0)} KB` })
  for (const x of findings) log[x.level === 'error' ? 'bad' : x.level === 'warn' ? 'warn' : 'ok'](x.msg)
  // 内嵌在安装包里时（安卓 assets 等）由安装包加固统一出报告
  if (!opts.embedded) log.info(`报告：${writeReport({ kind: `web-${kind}`, version: '1.0.0', buildId: `web-${seed}`, createdAt: new Date().toISOString(), target: basename(input), ...(wmLabel ? { watermark: { label: wmLabel } } : {}), ok: !bad, errors: bad, warns: findings.filter((x) => x.level === 'warn').length, ms: Date.now() - t0, findings, ...(stats.assets ? { assets: stats.assets } : {}) })}`)
  if (bad) throw new Error(`加固产物有 ${bad} 个问题`)
  log.ok(`输出 ${out}，用时 ${((Date.now() - t0) / 1000).toFixed(1)}s`)
  return { kind, out, stats }
}
