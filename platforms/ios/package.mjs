// iOS 安装包加固（IPA / .app，免源码）：
//   解包 → 把运行时防护（字符串加密 + 平坦化后的 Objective-C）编成动态库 → 在主程序 Mach-O 头部空隙里加一条 LC_LOAD_DYLIB
//   → 动态库放进 Frameworks → 重新签名（指定证书或 ad-hoc）→ 打回 IPA。
// App Store 下载的（FairPlay 加密）IPA 无法处理：需要开发 / 企业 / Ad Hoc 导出的未加密包。
import { execFileSync } from 'child_process'
import { closeSync, cpSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, readSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { basename, dirname, join, resolve } from 'path'
import { createHash, randomBytes } from 'crypto'
import { log } from '../../core/util.mjs'
import { writeReport } from '../../core/report.mjs'
import { saveBuild, newBuildId } from '../../core/build-record.mjs'
import { objcGuard } from './guard.mjs'
import { transformFile } from '../../core/c-obfuscate/transform.mjs'

import { slices, textHash, isMachO, integrityManifest, addLoadDylib, machoFunctions, keyFunctionCandidates } from '../../core/macho.mjs'
import { virtualizeMacho, globPattern } from '../../core/machovm.mjs'

const plist = (f) => JSON.parse(execFileSync('plutil', ['-convert', 'json', '-o', '-', f], { encoding: 'utf8' }))

export async function hardenIosPackage(input, policy, opts = {}) {
  const t0 = Date.now()
  input = resolve(input)
  const isIpa = /\.ipa$/i.test(input)
  const out = resolve(opts.out || input.replace(/(\.ipa|\.app)$/i, '-shield$1'))
  const work = mkdtempSync(join(tmpdir(), 'shield-ipa-'))
  const buildId = newBuildId(randomBytes(2).toString('hex'))
  const findings = []
  try {
    log.step(`iOS 安装包加固 ${basename(input)}  build=${buildId}`)
    let app
    if (isIpa) {
      execFileSync('ditto', ['-x', '-k', input, work])
      const payload = join(work, 'Payload')
      const name = existsSync(payload) && readdirSync(payload).find((f) => f.endsWith('.app'))
      if (!name) throw new Error('IPA 里没有 Payload/*.app')
      app = join(payload, name)
    } else {
      app = join(work, basename(input))
      cpSync(input, app, { recursive: true, verbatimSymlinks: true })
    }
    const info = plist(join(app, 'Info.plist'))
    const exe = join(app, info.CFBundleExecutable)
    let bin = readFileSync(exe)
    let sls = slices(bin)
    if (sls.some((s) => s.encrypted)) throw new Error('这是 App Store 加密过的 IPA（FairPlay），无法加固：请提供开发 / 企业 / Ad Hoc 导出的未加密包')
    log.ok(`${info.CFBundleIdentifier}  ${info.CFBundleShortVersionString || ''}  切片：${sls.map((s) => `${s.arch}/${s.platform}`).join('、')}`)

    // 隐私合规检测（加固前、对原包）：个人信息接口与用途说明、IDFA / ATT、第三方 SDK、隐私清单、ATS、隐私政策文案
    if (policy.privacy !== false) {
      const { iosPrivacyScan, collectIosApp } = await import('./privacy.mjs')
      try {
        for (const x of iosPrivacyScan({ name: basename(input), ...collectIosApp(app, plist) })) findings.push({ level: x.level === 'error' ? 'warn' : x.level, id: x.id, msg: `合规：${x.msg}` })
        findings.push({ level: 'ok', id: 'privacy-shield', msg: '合规：SLB-Shield 注入的运行时防护库不使用需声明原因的 API（文件存在性检查用 access，不读文件时间戳），不新增隐私清单申报项' })
      } catch (e) {
        findings.push({ level: 'warn', id: 'privacy', msg: `隐私合规检测未完成：${e.message}` })
      }
    }

    // 0. 业务代码保护（BK-042 / BK-050）：
    //   代码虚拟化：ios.vmp.include = 函数名通配（符号名、Swift 可读名、去掉符号的包里的「-[类 方法]」都能匹配）；
    //   ios.vmp.auto = true 时按名字特征自动挑选疑似关键函数（签名 / 加解密 / 令牌 / 口令 / 认证 / 支付等，排除编译器辅助函数与密码库）；
    //   arm64 切片里选中函数翻译成虚拟指令，解释器编进防护库
    let vmC = null
    const arm = sls.find((x) => x.arch === 'arm64')
    const funcs = arm ? machoFunctions(bin, arm) : new Map()
    const vpats = (policy.ios?.vmp?.include || []).map(globPattern)
    const autoPick = policy.ios?.vmp?.auto ? keyFunctionCandidates(funcs, { max: policy.ios.vmp.autoMax || 30 }) : []
    for (const c of autoPick) vpats.push(new RegExp(`^${c.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`))
    // 资产识别（按代码行为：调用了哪些密码学 / 钥匙串导入函数）：report 只列清单；apply 时核心函数并入代码虚拟化
    const AS = policy.assets || {}
    let assetsRep = null
    if ((AS.mode || 'report') !== 'off' && arm) {
      const { gradeMacho } = await import('../../core/assets-macho.mjs')
      const g = gradeMacho(bin, arm)
      const line = (x) => `${x.label}（${x.signals.join('、')}）`
      assetsRep = { mode: AS.mode === 'apply' ? 'apply' : 'report', counts: { core: g.byGrade.core.length, important: g.byGrade.important.length, basic: g.byGrade.basic.length }, core: g.byGrade.core.slice(0, 12).map(line), important: g.byGrade.important.slice(0, 12).map(line) }
      findings.push({ level: 'ok', id: 'assets', msg: `资产识别（按代码行为分级）：核心 ${g.byGrade.core.length} 个函数、重要 ${g.byGrade.important.length} 个、基础 ${g.byGrade.basic.length} 个${g.byGrade.core.length ? `；核心：${g.byGrade.core.slice(0, 6).map(line).join('；')}${g.byGrade.core.length > 6 ? ' 等' : ''}` : ''}` })
      if (AS.mode === 'apply') {
        const pick = g.byGrade.core.sort((a, b) => b.core.length - a.core.length || a.size - b.size).slice(0, AS.maxCore || 60)
        for (const x of pick) vpats.push(new RegExp(`^${x.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`))
        if (pick.length) findings.push({ level: 'ok', id: 'assets', msg: `按资产分级加固：核心 ${pick.length} 个函数并入代码虚拟化` })
      } else if (g.byGrade.core.length) findings.push({ level: 'warn', id: 'assets', msg: `发现 ${g.byGrade.core.length} 个核心资产函数（调用加解密 / 签名 / 摘要接口）：策略 assets.mode = "apply" 自动并入代码虚拟化，或在 ios.vmp.include 里列出` })
    }
    if (vpats.length) {
      if (!arm) findings.push({ level: 'warn', id: 'vmp', msg: '代码虚拟化只支持 arm64 切片' })
      else {
        const r = virtualizeMacho(bin, arm, vpats, policy.ios?.vmp?.maxFunctions)
        if (r.skip) findings.push({ level: 'warn', id: 'vmp', msg: `代码虚拟化未执行：${r.skip}` })
        else {
          vmC = r.c
          writeFileSync(exe, bin)
          const label = (n) => funcs.get(n)?.alias || n
          findings.push({ level: 'ok', id: 'vmp', msg: `代码虚拟化：${r.funcs.length} 个函数（${r.insns} 条 arm64 指令）转成随机编码的虚拟指令，原机器码抹掉，解释器编进防护库${autoPick.length ? `（自动挑选 ${autoPick.length} 个疑似关键函数）` : ''}：${r.funcs.slice(0, 12).map(label).join('、')}${r.funcs.length > 12 ? ' 等' : ''}` })
        }
        for (const x of (r.skipped || []).slice(0, 8)) findings.push({ level: 'warn', id: 'vmp', msg: `未虚拟化 ${x}` })
      }
    } else if (arm) {
      // 没配置：列出疑似关键函数，提示开启
      const cand = keyFunctionCandidates(funcs, { max: 12 })
      if (cand.length) findings.push({ level: 'warn', id: 'vmp', msg: `发现 ${cand.length} 个疑似关键函数未做代码虚拟化（${cand.map((c) => c.label).join('、')}）：在策略 ios.vmp.include 里列出，或设 ios.vmp.auto = true 自动挑选（虚拟化后这些函数会变慢，热点循环里的函数不要选）` })
    }
    // 0.5 去掉本地符号（ios.stripSymbols，默认开）：逆向工具里看不到函数名；在虚拟化之后做（挑选函数要用符号）
    if (policy.ios?.stripSymbols !== false) {
      const count = () => (execFileSync('nm', ['-U', exe], { encoding: 'utf8', maxBuffer: 64 << 20 }).match(/ [tT] /g) || []).length
      const before = count()
      if (before) {
        execFileSync('xcrun', ['strip', '-x', '-S', exe], { stdio: 'pipe' })
        bin = readFileSync(exe)
        sls = slices(bin)
        const after = count()
        findings.push({ level: 'ok', id: 'strip', msg: `去掉本地符号：函数符号 ${before} → ${after}（只保留动态链接需要的导出符号）` })
      }
    }

    // 1. 运行时防护 → 字符串加密 + 平坦化 → 按切片编译动态库
    const libName = `lib${randomBytes(4).toString('hex')}.dylib`
    // React Native 包加密：在生成完整性清单前处理（清单记录占位文件与密文资源）
    let rn = null
    if (policy.ios?.rn?.encrypt !== false) {
      const { encryptIosRnBundles } = await import('./rn.mjs')
      rn = encryptIosRnBundles(app)
      if (rn) {
        findings.push({ level: 'ok', id: 'rn', msg: `React Native 包加密：${rn.bundles.map((b) => `${b.name}（${b.kind === 'hermes' ? 'Hermes 字节码' : 'JS'}，${(b.size / 1024).toFixed(0)} KB）`).join('、')} 压缩加密成随机名资源，原位置只留占位文件；防护库接管 RCTJavaScriptLoader 读包，在内存里校验解密后交给 RN，明文不落盘，密文被改按 integrity 处置` })
        if (rn.bundles.some((b) => b.kind === 'js')) findings.push({ level: 'warn', id: 'rn', msg: 'React Native 包是 JS 文本（未启用 Hermes）：解密后内存里是明文 JS；建议启用 Hermes 或在打包前用 Metro 混淆插件' })
      }
    }
    const integrity = policy.ios?.detections?.integrity?.action !== 'ignore' ? integrityManifest(app, info.CFBundleExecutable, bin, sls) : null
    if (integrity) integrity.skip.push(`Frameworks/${libName}`)
    const src = transformFile(objcGuard(policy, buildId, { integrity, rn, token: !!policy.integrityToken?.enable }), 'objc', { strings: new Set(), noCff: new Set(), noAll: new Set() }, {})
    const srcFile = join(work, 'guard.m')
    writeFileSync(srcFile, src.code)
    const parts = []
    for (const s of sls) {
      const sim = s.platform === 'ios-simulator'
      const sdk = s.platform === 'macos' ? 'macosx' : sim ? 'iphonesimulator' : 'iphoneos'
      const target = s.platform === 'macos' ? `${s.arch}-apple-macos${s.minos}` : `${s.arch}-apple-ios${s.minos}${sim ? '-simulator' : ''}`
      const o = join(work, `${libName}.${s.arch}`)
      const extra = []
      if (vmC && s.arch === 'arm64') {
        writeFileSync(join(work, 'vm.c'), vmC)
        extra.push(join(work, 'vm.c'))
      }
      try {
        execFileSync('xcrun', ['--sdk', sdk, 'clang', '-target', target, '-fobjc-arc', '-O2', '-w', '-dynamiclib', '-fvisibility=hidden', '-framework', 'Foundation', '-framework', 'Security', ...(rn ? ['-lcompression'] : []), s.platform === 'macos' ? '-framework' : '-framework', s.platform === 'macos' ? 'AppKit' : 'UIKit', '-install_name', `@executable_path/Frameworks/${libName}`, srcFile, ...extra, '-o', o], { stdio: ['ignore', 'pipe', 'pipe'] })
      } catch (e) {
        throw new Error(`防护库编译失败（${s.arch}）：${String(e.stderr || e.message).split('\n').filter((l) => /error/.test(l)).slice(0, 4).join(' | ')}`)
      }
      execFileSync('xcrun', ['strip', '-x', o])
      parts.push(o)
    }
    mkdirSync(join(app, 'Frameworks'), { recursive: true })
    const lib = join(app, 'Frameworks', libName)
    if (parts.length > 1) execFileSync('xcrun', ['lipo', '-create', ...parts, '-output', lib])
    else writeFileSync(lib, readFileSync(parts[0]))
    if (integrity) findings.push({ level: 'ok', id: 'integrity', msg: `完整性清单：主程序代码段 ${Object.keys(integrity.text).length} 个架构 + 资源文件 ${Object.keys(integrity.files).length} 个（清单随防护库一起加密）；代码被打补丁、资源被替换 / 删除 / 加入即按 integrity 处置` })
    if (policy.integrityToken?.enable) findings.push(policy.server?.url && policy.server?.serverEcPublicKey ? { level: 'ok', id: 'token', msg: '应用完整性令牌：防护库提供 SLBIntegrity（业务按类名动态调用 headersForMethod:url:body:），向风控服务器申领令牌，每个请求带令牌 + 请求签名' } : { level: 'warn', id: 'token', msg: '开启了完整性令牌（integrityToken.enable），但没配风控服务器（server.url / serverEcPublicKey）：SLBIntegrity 不可用' })
    findings.push({ level: 'ok', id: 'guard', msg: `运行时防护动态库 ${libName}：字符串加密 ${src.stats.strings} 处，平坦化 ${src.stats.cff} 段，虚假控制流 ${src.stats.op} 处` })

    // 2. 主程序注入 LC_LOAD_DYLIB
    for (const s of sls) addLoadDylib(bin, s, `@executable_path/Frameworks/${libName}`)
    writeFileSync(exe, bin)
    findings.push({ level: 'ok', id: 'inject', msg: `主程序 ${info.CFBundleExecutable} 已加载防护库（${sls.length} 个切片）` })

    // 3. 重新签名：先签嵌套代码，再签整个 App（保留原有 entitlements）
    const identity = opts.identity || '-'
    let ent = null
    try {
      const e = execFileSync('codesign', ['-d', '--entitlements', ':-', app], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] })
      if (e.trim().startsWith('<?xml')) {
        ent = join(work, 'ent.plist')
        writeFileSync(ent, e)
      }
    } catch {}
    const fw = join(app, 'Frameworks')
    for (const f of readdirSync(fw)) execFileSync('codesign', ['-f', '-s', identity, join(fw, f)], { stdio: 'pipe' })
    execFileSync('codesign', ['-f', '-s', identity, ...(ent && identity !== '-' ? ['--entitlements', ent] : []), app], { stdio: 'pipe' })
    execFileSync('codesign', ['--verify', '--deep', app], { stdio: 'pipe' })
    findings.push({ level: identity === '-' ? 'warn' : 'ok', id: 'sign', msg: identity === '-' ? 'ad-hoc 签名（只能装模拟器 / 自测；正式分发请在 --identity 指定证书，描述文件沿用包内原有的）' : `已用「${identity}」重新签名` })

    // 4. 扫描：主程序里的明文敏感信息、编译安全选项
    const strs = execFileSync('strings', ['-', exe], { encoding: 'utf8', maxBuffer: 64 << 20 })
    const secretRe = (policy.scan.secretPatterns || []).map((p) => new RegExp(p))
    const risky = strs.split('\n').filter((l) => secretRe.some((r) => r.test(l)) || /^http:\/\/(?!localhost|127\.)/.test(l)).slice(0, 10)
    for (const r of risky) findings.push({ level: 'warn', id: 'strings', msg: `主程序明文：${r.slice(0, 80)}（安装包模式无法改写业务代码字符串，建议用源码模式加固）` })
    const hv = execFileSync('otool', ['-hv', exe], { encoding: 'utf8' })
    findings.push({ level: /PIE/.test(hv) ? 'ok' : 'warn', id: 'pie', msg: /PIE/.test(hv) ? 'PIE（地址随机化）已开启' : '主程序未开启 PIE' })

    // 5. 输出
    rmSync(out, { recursive: true, force: true })
    if (isIpa) {
      execFileSync('zip', ['-qry', out, 'Payload'], { cwd: work })
    } else cpSync(app, out, { recursive: true, verbatimSymlinks: true })
    const rec = { buildId, platform: 'ios-package', createdAt: new Date().toISOString(), app: { name: info.CFBundleIdentifier, version: info.CFBundleShortVersionString }, output: out, guardLib: libName, expect: {}, secrets: {}, platforms: {}, detections: Object.fromEntries(Object.entries(policy.ios?.detections || {}).filter(([k, v]) => !k.startsWith('_') && v && v.action).map(([k, v]) => [k, v.action])) }
    saveBuild(rec)
    for (const x of findings) log[x.level === 'warn' ? 'warn' : 'ok'](x.msg)
    log.info(`报告：${writeReport({ kind: 'ios-package', version: '1.0.0', buildId, createdAt: rec.createdAt, target: info.CFBundleIdentifier, ok: true, errors: 0, warns: findings.filter((x) => x.level === 'warn').length, ms: Date.now() - t0, findings, ...(assetsRep ? { assets: assetsRep } : {}) })}`)
    log.ok(`输出 ${out}，用时 ${((Date.now() - t0) / 1000).toFixed(1)}s`)
    return rec
  } finally {
    rmSync(work, { recursive: true, force: true })
  }
}

export const _test = { slices, addLoadDylib, statSync, dirname }
