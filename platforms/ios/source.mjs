// iOS / macOS（Objective-C、Swift）源码工程加固：复制工程 → 逐文件变换 → 注入运行时防护 → 编译验证（失败自动回滚出错处再编）
import { writeMaybeSealed } from '../../core/secure-store.mjs'
import { execFileSync, spawnSync } from 'child_process'
import { cpSync, existsSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
import { basename, dirname, join, relative, resolve } from 'path'
import { log, rand } from '../../core/util.mjs'
import { writeReport } from '../../core/report.mjs'
import { buildDir, saveBuild, newBuildId } from '../../core/build-record.mjs'
import { obfuscateSymbols } from './symbols.mjs'
import { lex } from '../../core/c-obfuscate/lex.mjs'
import { transformFile, _internal } from '../../core/c-obfuscate/transform.mjs'
import { objcGuard, swiftGuard } from './guard.mjs'

const THIRD_PARTY = /(^|\/)(Pods|Carthage|ThirdParty|Third-Party|Vendor|vendor|External|SourcePackages|\.build|build|DerivedData)(\/|$)|\.framework\/|\.xcframework\//
const isTest = (p) => /(^|\/)[^/]*(Tests|UITests)(\/|$)/.test(p)

function walkHeaders(dir, out = []) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name)
    if (e.isDirectory()) {
      if (!/^(\.git|build|DerivedData|\.shield-.*)$/.test(e.name)) walkHeaders(p, out)
    } else if (/\.(h|hpp)$/.test(e.name)) out.push(p)
  }
  return out
}

function walk(dir, base = dir, out = []) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name)
    const r = relative(base, p)
    if (e.isDirectory()) {
      if (!THIRD_PARTY.test(r + '/') && !e.name.endsWith('.xcodeproj') && !e.name.endsWith('.xcworkspace')) walk(p, base, out)
    } else if (/\.(m|mm|swift|c|cc|cpp|cxx)$/.test(e.name) && !isTest(r)) out.push(r)
  }
  return out
}

/** 编译：自动识别 iOS / macOS，返回 { ok, errors:[{file,line,col,msg}] } */
function build(proj, work, opts) {
  const pbx = readFileSync(join(proj, 'project.pbxproj'), 'utf8')
  const ios = /SDKROOT = iphoneos/.test(pbx)
  const list = spawnSync('xcodebuild', ['-project', proj, '-list', '-json'], { encoding: 'utf8' })
  let info = {}
  try {
    info = JSON.parse(list.stdout.slice(list.stdout.indexOf('{'))).project || {}
  } catch {}
  const target = (opts.target || info.targets?.[0])
  const args = ['-project', proj, '-target', target, '-configuration', opts.configuration || 'Release', `SYMROOT=${join(work, 'sym')}`, `OBJROOT=${join(work, 'obj')}`, 'CODE_SIGNING_ALLOWED=NO', 'COMPILER_INDEX_STORE_ENABLE=NO']
  if (ios) args.push('-sdk', 'iphonesimulator', 'IPHONEOS_DEPLOYMENT_TARGET=' + (opts.iosMin || '12.0'), 'ARCHS=arm64', 'ONLY_ACTIVE_ARCH=NO')
  const r = spawnSync('xcodebuild', [...args, 'build'], { encoding: 'utf8', maxBuffer: 256 << 20 })
  const out = (r.stdout || '') + (r.stderr || '')
  const errors = []
  for (const mt of out.matchAll(/^(\/[^:\n]+\.(?:m|mm|swift|h)):(\d+):(\d+): error: (.*)$/gm)) errors.push({ file: mt[1], line: +mt[2], col: +mt[3], msg: mt[4] })
  const ok = /\*\* BUILD SUCCEEDED \*\*/.test(out)
  const prodDir = join(work, 'sym', `${opts.configuration || 'Release'}${ios ? '-iphonesimulator' : ''}`)
  const app = existsSync(prodDir) ? readdirSync(prodDir).find((f) => f.endsWith('.app')) : null
  const tail = ok ? '' : [...new Set(out.split('\n').filter((l) => /: error:|^error:/.test(l)))].slice(0, 10).join('\n') || out.split('\n').slice(-15).join('\n')
  return { ok, errors, ios, app: app && join(prodDir, app), tail, target }
}

/** 把编译错误映射回「哪条字符串 / 哪个函数」，加入排除集合 */
function learn(errors, outDir, files, ex) {
  let learned = 0
  for (const e of errors) {
    const rel = relative(outDir, e.file)
    const f = files.find((x) => x.rel === rel)
    if (!f) continue
    const lines = readFileSync(e.file, 'utf8').split('\n')
    const line = lines[e.line - 1] || ''
    // 1) 出错行里有字符串表引用 → 退回这些字面量
    const refs = [...line.matchAll(f.lang === 'swift' ? /_SLB_[0-9a-f]+\.t\[(\d+)\]/g : /__slb_(c?)s_[0-9a-f]+\((\d+)\)/g)].map((m) => (f.lang === 'swift' ? f.table?.[+m[1]] : (m[1] ? f.ctable : f.table)?.[+m[2]]))
    if (refs.some(Boolean)) {
      for (const t of refs) if (t) (f.ex.strings.add(t.off), learned++)
      continue
    }
    // 2) 否则找出错位置所在的函数：先关平坦化，再不行整个函数不处理
    const code = readFileSync(e.file, 'utf8')
    const lg = f.lang === 'swift' ? 'swift' : 'objc'
    const L = lex(code, lg)
    const bodies = lg === 'objc' ? _internal.objcBodies(code, L.masked) : _internal.swiftBodies(code, L.masked)
    let off = 0
    for (let k = 0; k < e.line - 1; k++) off += lines[k].length + 1
    off += e.col - 1
    const b = bodies.filter((x) => off > x.open && off < x.close).sort((x, y) => x.close - x.open - (y.close - y.open))[0]
    if (b) {
      if (!f.ex.noCff.has(b.key)) f.ex.noCff.add(b.key)
      else f.ex.noAll.add(b.key)
      learned++
    } else {
      // 文件级出错（多半是支撑代码）：整个文件不处理
      f.skip = true
      learned++
    }
  }
  return learned
}

export async function hardenIosSource(input, policy, opts = {}) {
  const t0 = Date.now()
  input = resolve(input)
  const outDir = resolve(opts.out || `${input}-shield`)
  const P = policy.ios || {}
  const buildId = newBuildId(rand(2).toString('hex'))
  log.step(`iOS / macOS 源码加固 ${basename(input)}  build=${buildId}`)
  rmSync(outDir, { recursive: true, force: true })
  cpSync(input, outDir, { recursive: true, filter: (s) => !/(^|\/)(build|DerivedData|\.git)(\/|$)/.test(relative(input, s)) })
  const proj = readdirSync(outDir).find((f) => f.endsWith('.xcodeproj'))
  if (!proj) throw new Error('目录里没有 .xcodeproj')
  const files = walk(outDir).map((rel) => ({ rel, lang: rel.endsWith('.swift') ? 'swift' : /\.(c|cc|cpp|cxx)$/.test(rel) ? 'c' : 'objc', src: readFileSync(join(outDir, rel), 'utf8'), ex: { strings: new Set(), noCff: new Set(), noAll: new Set() } }))
  if (opts.verify !== false) {
    // 先编译未改动的工程：原工程本身编不过时，回滚也救不了，直接报原有错误
    const base = build(join(outDir, proj), join(outDir, '.shield-base'), opts)
    rmSync(join(outDir, '.shield-base'), { recursive: true, force: true })
    if (!base.ok) throw new Error(`原工程本身编译失败（与加固无关），请先修复：\n${base.tail}`)
    log.ok('原工程编译通过（基线）')
  }
  log.ok(`源文件 ${files.length} 个（Objective-C ${files.filter((f) => f.lang === 'objc').length}，Swift ${files.filter((f) => f.lang === 'swift').length}，C / C++ ${files.filter((f) => f.lang === 'c').length}），第三方目录与测试目标已跳过`)
  const langs = new Set(files.map((f) => f.lang))
  // 符号混淆（BK-051）：类 / 协议 / 方法名全工程一致改名；先单独编译一次，编不过就整体退回
  let sym = null
  if (P.symbols !== false) {
    const before = files.map((f) => f.src)
    const hdrSnap = new Map()
    for (const p of walkHeaders(outDir)) hdrSnap.set(p, readFileSync(p, 'utf8'))
    sym = obfuscateSymbols(files, outDir)
    if (sym.skipped) log.warn(`符号混淆：${sym.skipped}`)
    else if (sym.stats.symbols) {
      for (const f of files) writeFileSync(join(outDir, f.rel), f.src)
      const chk = opts.verify === false ? { ok: true } : build(join(outDir, proj), join(outDir, '.shield-sym'), opts)
      rmSync(join(outDir, '.shield-sym'), { recursive: true, force: true })
      if (chk.ok) {
        writeMaybeSealed(join(buildDir(buildId), 'symbols.json'), JSON.stringify(Object.fromEntries(Object.entries(sym.map).map(([a, b]) => [b, a])), null, 1))
        log.ok(`符号混淆：${sym.stats.symbols} 个类 / 协议 / 方法名改为随机名（${sym.stats.refs} 处引用），系统 / 第三方 / 字符串与界面引用到的名字保留 ${Object.values(sym.stats.kept).reduce((a, b) => a + b, 0)} 个；映射表已存入构建记录`)
      } else {
        files.forEach((f, i) => (f.src = before[i]))
        for (const [p, t] of hdrSnap) writeFileSync(p, t)
        for (const f of files) writeFileSync(join(outDir, f.rel), f.src)
        log.warn(`符号混淆后编译未通过，已整体退回（其余加固照常）：${(chk.errors || [])[0]?.msg?.slice(0, 120) || ''}`)
        sym = { skipped: '编译未通过，已退回' }
      }
    }
  }
  const guardHost = pickGuardHost(files)
  // 防护代码先合并进宿主文件，再和业务代码一起变换（防护代码里的检测特征字符串同样被加密）
  if (guardHost && P.guard !== false) guardHost.src = guardHost.lang === 'objc' ? guardHost.src + objcGuard(policy, buildId) : injectSwiftGuard(guardHost.src, policy, buildId)

  let attempt = 0
  let result
  let totals
  for (;;) {
    attempt++
    totals = { strings: 0, cff: 0, cffStmts: 0, op: 0, files: 0 }
    for (const f of files) {
      if (f.skip) {
        writeFileSync(join(outDir, f.rel), f.src)
        continue
      }
      const r = transformFile(f.src, f.lang === 'c' ? 'objc' : f.lang, f.ex, { c: f.lang === 'c', cff: P.cff !== false, op: P.opaque !== false, strings: P.strings !== false, stripLogs: P.stripLogs !== false })
      f.table = r.table
      f.ctable = r.ctable
      writeFileSync(join(outDir, f.rel), r.code)
      totals.strings += r.stats.strings
      totals.cff += r.stats.cff
      totals.cffStmts += r.stats.cffStmts
      totals.op += r.stats.op
      totals.files++
    }
    if (opts.verify === false) break
    log.info(`第 ${attempt} 次编译验证…（字符串 ${totals.strings} 处，平坦化 ${totals.cff} 段 / ${totals.cffStmts} 条语句，虚假控制流 ${totals.op} 处）`)
    result = build(join(outDir, proj), join(outDir, '.shield-build'), opts)
    if (result.ok) break
    for (const e of result.errors.slice(0, 4)) log.info(`  ${relative(outDir, e.file)}:${e.line}: ${e.msg.slice(0, 140)}`)
    const n = learn(result.errors, outDir, files, null)
    log.warn(`编译未通过（${result.errors.length} 个错误），自动退回 ${n} 处变换后重试`)
    if (!n || attempt >= 12) throw new Error(`编译失败且无法自动回滚：\n${result.tail}`)
  }
  rmSync(join(outDir, '.shield-build'), { recursive: true, force: true })
  const excluded = files.reduce((a, f) => a + f.ex.strings.size + f.ex.noCff.size + f.ex.noAll.size + (f.skip ? 1 : 0), 0)
  log.ok(`加固完成：字符串加密 ${totals.strings} 处，控制流平坦化 ${totals.cff} 段（${totals.cffStmts} 条语句），虚假控制流 ${totals.op} 处，自动回滚 ${excluded} 处` + (guardHost && P.guard !== false ? `；运行时防护注入 ${guardHost.rel}` : ''))
  const rec = { buildId, platform: 'ios-source', createdAt: new Date().toISOString(), app: { name: basename(input) }, output: outDir, totals, langs: [...langs], expect: {}, secrets: {}, platforms: {}, detections: Object.fromEntries(Object.entries(policy.ios?.detections || {}).filter(([k, v]) => !k.startsWith('_') && v && v.action).map(([k, v]) => [k, v.action])) }
  saveBuild(rec)
  const rep = {
    kind: 'ios-source',
    version: '1.0.0',
    buildId,
    createdAt: rec.createdAt,
    target: basename(input),
    ok: true,
    errors: 0,
    warns: 0,
    ms: Date.now() - t0,
    findings: [
      { level: 'ok', id: 'strings', msg: `字符串加密 ${totals.strings} 处（每个文件自带随机密钥的字符串表，首次使用时解密并缓存）` },
      { level: 'ok', id: 'cff', msg: `控制流平坦化 ${totals.cff} 段 / ${totals.cffStmts} 条语句（随机状态值 + 异或分发）` },
      { level: 'ok', id: 'opaque', msg: `虚假控制流（不透明谓词）${totals.op} 处` },
      { level: excluded ? 'warn' : 'ok', id: 'rollback', msg: `编译验证 ${attempt} 次，自动回滚 ${excluded} 处` },
      { level: sym?.skipped ? 'warn' : 'ok', id: 'symbols', msg: sym?.skipped ? `符号混淆未做：${sym.skipped}` : sym ? `符号混淆 ${sym.stats.symbols} 个名字（${sym.stats.refs} 处引用），映射表 symbols.json 在构建记录里` : '符号混淆已关闭（ios.symbols=false）' },
      { level: 'ok', id: 'guard', msg: guardHost ? `运行时防护注入 ${guardHost.rel}` : '未找到可注入运行时防护的入口文件' }
    ]
  }
  log.info(`报告：${writeReport(rep)}`)
  return { rec, result, outDir }
}

/** 运行时防护放在哪个文件：Objective-C 选 main.m；Swift 选含 @main / main.swift / AppDelegate 的文件 */
function pickGuardHost(files) {
  return (
    files.find((f) => f.lang === 'objc' && /\bint\s+main\s*\(/.test(f.src)) ||
    files.find((f) => f.lang === 'swift' && (/(^|\n)\s*@main\b|@(UI|NS)ApplicationMain\b/.test(f.src) || basename(f.rel) === 'main.swift')) ||
    files.find((f) => f.lang === 'objc') ||
    files.find((f) => f.lang === 'swift')
  )
}

/** Swift：把防护代码追加到文件末尾，并在启动入口插入一次调用 */
function injectSwiftGuard(code, policy, buildId) {
  const g = swiftGuard(policy, buildId)
  const c = code + g.code
  // 1) 应用启动回调里调用
  const launch = /func\s+(applicationDidFinishLaunching\s*\(|application\s*\(\s*_\s+\w+\s*:\s*UIApplication\s*,\s*didFinishLaunchingWithOptions)[^{]*\{/.exec(c)
  if (launch) return c.slice(0, launch.index + launch[0].length) + `\n        ${g.start}` + c.slice(launch.index + launch[0].length)
  // 2) main.swift 顶层代码：在 import 之后、第一条语句之前调用
  if (!/(^|\n)\s*@main\b/.test(c)) {
    const m = c.match(/^(?:[ \t]*(?:\/\/.*)?\n|[ \t]*import\s+\w+.*\n)+/)
    const at = m ? m[0].length : 0
    return c.slice(0, at) + `${g.start}\n` + c.slice(at)
  }
  return c
}
