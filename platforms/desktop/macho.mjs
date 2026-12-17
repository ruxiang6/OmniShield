// 桌面端 macOS 原生程序加固（.app / 可执行程序 / .dylib，arm64 + x86_64，免源码）
//   Apple 芯片强制代码签名：运行时改写代码页会被系统杀掉，所以不做就地解密加壳，而是注入运行时防护动态库：
//   · 防护库（与 iOS 同一份 Objective-C 防护，按 macOS 编译、字符串加密 + 平坦化）：反调试、反注入（DYLD_INSERT_LIBRARIES / 可疑镜像）、
//     Hook / 方法交换检测、重签名（Team ID）检测、完整性（主程序 __text 哈希 + 包内资源哈希，被改即处置）
//   · 主程序（每个切片）头部空隙插入 LC_LOAD_DYLIB → 重新签名（指定证书则保留 hardened runtime 与 entitlements）
import { execFileSync } from 'child_process'
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync, chmodSync } from 'fs'
import { tmpdir } from 'os'
import { basename, dirname, join, resolve } from 'path'
import { randomBytes } from 'crypto'
import { log } from '../../core/util.mjs'
import { writeReport } from '../../core/report.mjs'
import { saveBuild, newBuildId } from '../../core/build-record.mjs'
import { transformFile } from '../../core/c-obfuscate/transform.mjs'
import { slices, integrityManifest, addLoadDylib, headerRoom, rpaths, loadCmdSize, removeLoadCommand, machoFunctions } from '../../core/macho.mjs'

import { virtualizeMacho, globPattern as glob } from '../../core/machovm.mjs'

import { objcGuard } from '../ios/guard.mjs'

const plist = (f) => JSON.parse(execFileSync('plutil', ['-convert', 'json', '-o', '-', f], { encoding: 'utf8' }))
const IOS_ONLY = ['jailbreak', 'screenCapture', 'screenshot', 'mirror', 'mockLocation', 'fridaPort', 'proxy']

/** macOS 用的检测配置：iOS 专属项关闭，其余沿用 ios.detections，可被 desktop.native.detections 覆盖 */
function macPolicy(policy, gui = true) {
  const d = { ...(policy.ios?.detections || {}), ...(policy.desktop?.native?.detections || {}) }
  // 命令行程序 / 动态库没有界面：「阻断」「提示」类处置无法弹窗，改为直接终止
  if (!gui) for (const k of Object.keys(d)) if (['block'].includes(d[k]?.action)) d[k] = { ...d[k], action: 'exit' }
  for (const k of IOS_ONLY) d[k] = { action: 'ignore' }
  if (policy.desktop?.native?.antiDebug === false) d.debugger = { action: 'ignore' }
  if (policy.desktop?.native?.integrity === false) d.integrity = { action: 'ignore' }
  return { ...policy, ios: { ...(policy.ios || {}), detections: d, teamId: policy.desktop?.native?.teamId || policy.ios?.teamId || '', backgroundBlur: false } }
}

function signInfo(path) {
  try {
    const r = execFileSync('codesign', ['-dv', path], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
    return r
  } catch (e) {
    return String(e.stderr || '')
  }
}

export async function hardenMacho(input, policy, opts = {}) {
  const t0 = Date.now()
  input = resolve(input).replace(/\/$/, '')
  const isApp = statSync(input).isDirectory()
  const work = mkdtempSync(join(tmpdir(), 'shield-macho-'))
  const buildId = newBuildId(randomBytes(2).toString('hex'))
  const findings = []
  const add = (level, id, msg) => findings.push({ level, id, msg })
  const MP = macPolicy(policy, isApp)
  try {
    log.step(`macOS 原生程序加固 ${basename(input)}  build=${buildId}`)
    // 1. 定位主程序与防护库位置
    let root, exe, libDir, loadPath, name
    if (isApp) {
      root = join(work, basename(input))
      cpSync(input, root, { recursive: true, verbatimSymlinks: true })
      const info = plist(join(root, 'Contents', 'Info.plist'))
      exe = join(root, 'Contents', 'MacOS', info.CFBundleExecutable)
      libDir = join(root, 'Contents', 'Frameworks')
      name = info.CFBundleIdentifier || basename(input)
    } else {
      root = join(work, 'out')
      mkdirSync(root)
      exe = join(root, basename(input))
      writeFileSync(exe, readFileSync(input))
      chmodSync(exe, statSync(input).mode)
      libDir = root
      name = basename(input)
    }
    const bin = readFileSync(exe)
    const sls = slices(bin)
    if (sls.some((s) => s.platform && s.platform !== 'macos')) throw new Error(`不是 macOS 程序（平台：${sls.map((s) => s.platform).join('、')}），iOS 请走 iOS 方向`)
    const ftype = bin.readUInt32LE(sls[0].off + 12)
    const isDylib = ftype === 6
    if (ftype !== 2 && !isDylib) throw new Error('只支持可执行程序（MH_EXECUTE）与动态库（MH_DYLIB）')
    // 防护库路径：先去掉原签名（腾出 LC_CODE_SIGNATURE），按各切片头部剩余空间选最短可用写法；
    // 必须给重签名留出 LC_CODE_SIGNATURE 的 16 字节（codesign 不检查空间，会直接写进 __text）
    try {
      execFileSync('codesign', ['--remove-signature', exe], { stdio: 'pipe' })
    } catch {}
    let unsigned = readFileSync(exe)
    let room = Math.min(...slices(unsigned).map((s) => headerRoom(unsigned, s))) - 16
    if (room < 56) {
      // 空间紧张：删掉运行时不用的 LC_SOURCE_VERSION（只记录源码版本号）
      let freed = 0
      for (const s of slices(unsigned)) freed += removeLoadCommand(unsigned, s, 0x2a)
      if (freed) {
        writeFileSync(exe, unsigned)
        unsigned = readFileSync(exe)
        room = Math.min(...slices(unsigned).map((s) => headerRoom(unsigned, s))) - 16
        add('ok', 'room', '头部空隙紧张：已删除运行时不用的 LC_SOURCE_VERSION 腾出空间')
      }
    }
    const rp0 = rpaths(bin, sls[0])
    const fwRpath = isApp && rp0.find((r) => /^@(executable|loader)_path\/\.\.\/Frameworks\/?$/.test(r))
    const prefix = isApp ? (fwRpath ? '@rpath/' : '@executable_path/../Frameworks/') : isDylib ? '@loader_path/' : '@executable_path/'
    let libName = `lib${randomBytes(4).toString('hex')}.dylib`
    if (loadCmdSize(prefix + libName) > room) libName = randomBytes(2).toString('hex')
    if (loadCmdSize(prefix + libName) > room) throw new Error(`主程序头部空隙不足（剩 ${room} 字节，最短路径也需要 ${loadCmdSize(prefix + libName)}）：请在链接选项加 -Wl,-headerpad,0x100 重新编译后再加固`)
    loadPath = prefix + libName
    const orig = signInfo(input)
    const hardened = /flags=0x[0-9a-f]*\(.*runtime/.test(orig)
    log.ok(`${name}  ${isApp ? '.app' : isDylib ? '动态库' : '可执行程序'}  切片：${sls.map((s) => s.arch).join('、')}${hardened ? '  hardened runtime' : ''}`)

    // 1.5 函数虚拟化（desktop.native.vmp.include，arm64 与 x86_64 切片各自翻译）：改写主程序文件与 bin（完整性清单按改写后的代码算）
    const vmC = {}
    const vpats = (policy.desktop?.native?.vmp?.include || []).map(glob)
    if (vpats.length && !isDylib) {
      for (const sl of sls.filter((x) => x.arch === 'arm64' || x.arch === 'x86_64')) {
        const cur = readFileSync(exe)
        const slCur = slices(cur).find((x) => x.arch === sl.arch)
        const r = virtualizeMacho(cur, slCur, vpats, policy.desktop?.native?.vmp?.maxFunctions)
        if (r.skip) add('warn', 'vmp', `函数虚拟化（${sl.arch}）未执行：${r.skip}`)
        else {
          writeFileSync(exe, cur)
          // bin 用同样的改写（偏移相同：去签名 / 删加载命令只改头部）
          for (const [name, f] of machoFunctions(bin, sl)) if (r.funcs.includes(name)) cur.copy(bin, f.off, f.off - sl.off + slCur.off, f.off - sl.off + slCur.off + f.size)
          vmC[sl.arch] = r.c
          add('ok', 'vmp', `函数虚拟化（${sl.arch}）：${r.funcs.length} 个函数（${r.insns} 条指令）转成随机编码的虚拟指令，原机器码抹掉，解释器编进防护库`)
        }
        for (const x of (r.skipped || []).slice(0, 8)) add('warn', 'vmp', `未虚拟化（${sl.arch}）${x}`)
      }
      if (!sls.some((x) => x.arch === 'arm64' || x.arch === 'x86_64')) add('warn', 'vmp', '函数虚拟化只支持 arm64 / x86_64 切片')
    }

    // 2. 防护库：完整性清单 → 生成防护代码 → 字符串加密 + 平坦化 → 按切片编译
    const integ = MP.ios.detections.integrity?.action !== 'ignore' && !isDylib ? integrityManifest(isApp ? root : root, isApp ? `Contents/MacOS/${basename(exe)}` : basename(exe), bin, sls) : null
    if (integ) integ.skip.push(isApp ? `Contents/Frameworks/${libName}` : libName)
    // 单独的可执行文件（不在 .app 里）：所在目录不是它的「包」（如 /usr/local/bin 里还有别的程序），只校验代码段，不扫描目录里的文件
    if (integ && !isApp) {
      integ.files = {}
      integ.bare = true
    }
    const src = transformFile(objcGuard(MP, buildId, { integrity: integ, syncIntegrity: true }), 'objc', { strings: new Set(), noCff: new Set(), noAll: new Set() }, {})
    const srcFile = join(work, 'guard.m')
    writeFileSync(srcFile, src.code)
    const parts = []
    for (const s of sls) {
      const o = join(work, `${libName}.${s.arch}`)
      const extra = []
      if (vmC[s.arch]) {
        writeFileSync(join(work, `vm_${s.arch}.c`), vmC[s.arch])
        extra.push(join(work, `vm_${s.arch}.c`))
        if (s.arch === 'x86_64') extra.push('-mno-red-zone')
      }
      try {
        execFileSync('xcrun', ['--sdk', 'macosx', 'clang', '-target', `${s.arch}-apple-macos${s.minos || '11.0'}`, '-fobjc-arc', '-O2', '-w', '-dynamiclib', '-fvisibility=hidden', '-framework', 'Foundation', '-framework', 'Security', '-framework', 'AppKit', '-install_name', loadPath, srcFile, ...extra, '-o', o], { stdio: ['ignore', 'pipe', 'pipe'] })
      } catch (e) {
        throw new Error(`防护库编译失败（${s.arch}）：${String(e.stderr || e.message).split('\n').filter((l) => /error/.test(l)).slice(0, 4).join(' | ')}`)
      }
      execFileSync('xcrun', ['strip', '-x', o])
      parts.push(o)
    }
    mkdirSync(libDir, { recursive: true })
    const lib = join(libDir, libName)
    if (parts.length > 1) execFileSync('xcrun', ['lipo', '-create', ...parts, '-output', lib])
    else writeFileSync(lib, readFileSync(parts[0]))
    add('ok', 'guard', `运行时防护库 ${libName}（${sls.map((s) => s.arch).join(' + ')}）：反调试、反注入、Hook / 方法交换检测、重签名检测；字符串加密 ${src.stats.strings} 处、平坦化 ${src.stats.cff} 段、虚假控制流 ${src.stats.op} 处`)
    if (integ) add('ok', 'integrity', `完整性：主程序代码段 ${Object.keys(integ.text).length} 个架构${isApp ? ` + 包内资源 ${Object.keys(integ.files).length} 个` : ''}，被改 / 替换即处置`)

    // 3. 注入 LC_LOAD_DYLIB（原签名已在上面去掉）
    const b2 = readFileSync(exe)
    for (const s of slices(b2)) addLoadDylib(b2, s, loadPath)
    writeFileSync(exe, b2)
    add('ok', 'inject', `主程序 ${basename(exe)} 已加载防护库（${sls.length} 个切片，${loadPath}）`)

    // 4. 重新签名：嵌套代码 → 主程序 / 整个 .app；指定证书时保留 hardened runtime 与 entitlements
    const identity = opts.identity || policy.desktop?.native?.identity || '-'
    let ent = null
    try {
      const e = execFileSync('codesign', ['-d', '--entitlements', ':-', input], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] })
      if (e.trim().startsWith('<?xml')) {
        ent = join(work, 'ent.plist')
        writeFileSync(ent, e)
      }
    } catch {}
    const rt = identity !== '-' && hardened ? ['--options', 'runtime'] : []
    execFileSync('codesign', ['-f', '-s', identity, ...rt, lib], { stdio: 'pipe' })
    if (isApp) {
      for (const f of readdirSync(libDir)) if (f !== libName) execFileSync('codesign', ['-f', '-s', identity, ...rt, join(libDir, f)], { stdio: 'pipe' })
      execFileSync('codesign', ['-f', '-s', identity, ...rt, ...(ent && identity !== '-' ? ['--entitlements', ent] : []), root], { stdio: 'pipe' })
      execFileSync('codesign', ['--verify', '--deep', '--strict', root], { stdio: 'pipe' })
    } else {
      execFileSync('codesign', ['-f', '-s', identity, ...rt, ...(ent && identity !== '-' ? ['--entitlements', ent] : []), exe], { stdio: 'pipe' })
      execFileSync('codesign', ['--verify', exe], { stdio: 'pipe' })
    }
    add(identity === '-' ? 'warn' : 'ok', 'sign', identity === '-' ? `ad-hoc 签名（本机可运行${hardened ? '；原包的 hardened runtime 需配合开发者证书保留' : ''}；正式分发请用 --identity 指定 Developer ID 证书并公证）` : `已用「${identity}」重新签名${rt.length ? '（保留 hardened runtime）' : ''}`)
    // 5. 复检：加载命令里有防护库、签名有效
    const lc = execFileSync('otool', ['-L', exe], { encoding: 'utf8' })
    add(lc.includes(loadPath) ? 'ok' : 'error', 'verify', lc.includes(loadPath) ? '复检：每个切片都加载防护库，签名校验通过' : '复检失败：主程序没有加载防护库')

    // 6. 输出
    const errors = findings.filter((x) => x.level === 'error').length
    let out
    if (isApp) {
      out = resolve(opts.out || input.replace(/\.app$/i, '-shield.app'))
      rmSync(out, { recursive: true, force: true })
      if (!errors) cpSync(root, out, { recursive: true, verbatimSymlinks: true })
    } else {
      out = resolve(opts.out || input + '-shield')
      if (!errors) {
        mkdirSync(dirname(out), { recursive: true })
        writeFileSync(out, readFileSync(exe))
        chmodSync(out, statSync(input).mode)
        writeFileSync(join(dirname(out), libName), readFileSync(lib))
        add('warn', 'ship', `防护库 ${libName} 输出在 ${dirname(out)}，必须与程序放在同一目录一起发布`)
      }
    }
    const rec = { buildId, platform: 'desktop-macho', createdAt: new Date().toISOString(), app: { name, version: '' }, output: out, guardLib: libName, expect: {}, secrets: {}, platforms: {} }
    saveBuild(rec)
    for (const x of findings) log[x.level === 'error' ? 'bad' : x.level === 'warn' ? 'warn' : 'ok'](x.msg)
    log.info(`报告：${writeReport({ kind: 'desktop-macho', version: '1.0.0', buildId, createdAt: rec.createdAt, target: name, ok: !errors, errors, warns: findings.filter((x) => x.level === 'warn').length, ms: Date.now() - t0, findings })}`)
    if (errors) throw new Error('Mach-O 加固复检失败，未输出')
    log.ok(`输出 ${out}，用时 ${((Date.now() - t0) / 1000).toFixed(1)}s`)
    return rec
  } finally {
    rmSync(work, { recursive: true, force: true })
  }
}
