// 鸿蒙安装包模式的改包加固（默认关闭，有应用市场审核风险）：
//   · .abc 字节码混淆（harmony.packageAbc.enable）：没有源码时，用 SDK 自带的华为官方字节码混淆器 panda_guard 处理 HAP / HSP 里的 modules.abc
//     （顶层名 / 属性名混淆 + 删除 console 日志调用）。
//     保留名单不靠源码扫描，而是从字节码本身推导：系统 API 名（SDK 自带 arkguard 收集，与编译时同法）、ES 内置属性、全部字符串字面量
//     及其中的路径片段、ArkUI 组件（struct）内用到的全部属性名与组件方法、module.json / 路由配置里出现的名字；文件名、导出名不混淆。
//   · SO 虚拟化（harmony.soVmp.include）：选中的 arm64 函数翻译成随机编码的虚拟指令，由注入段里的解释器执行；
//     只做虚拟化、不加密 .text（鸿蒙代码签名禁止运行时改写代码页，加载桩不写 /proc/self/mem），解释器不申请可执行内存。
//   两者都修改了已编译的代码：改完必须用客户证书重新签名（hap-sign-tool），华为白皮书「禁止修改已签名代码」——
//   上架华为应用市场存在审核被拒的风险，只建议企业内部分发 / 不经应用市场的场景开启。
import { spawnSync } from 'child_process'
import { createHash } from 'crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from 'fs'
import { createRequire } from 'module'
import { homedir } from 'os'
import { basename, dirname, join, relative } from 'path'
import { CACHE_DIR } from '../../core/util.mjs'
import { unzipTo, zipDir, zipList } from '../../core/cli.mjs'

/** SDK 根（含 openharmony/ 与 hms/）与工具路径 */
export function harmonySdk() {
  const roots = [process.env.DEVECO_SDK_HOME && join(process.env.DEVECO_SDK_HOME, 'default'), process.env.DEVECO_SDK_HOME, '/Applications/DevEco-Studio.app/Contents/sdk/default', join(homedir(), 'Library/Huawei/Sdk'), process.env.ProgramFiles && join(process.env.ProgramFiles, 'Huawei/DevEco Studio/sdk/default')].filter(Boolean)
  for (const r of roots) {
    const oh = join(r, 'openharmony')
    if (!existsSync(join(oh, 'toolchains'))) continue
    const E = join(oh, 'ets/build-tools/ets-loader')
    const plat = process.platform === 'win32' ? 'build-win' : process.platform === 'darwin' ? 'build-mac' : 'build'
    const exe = process.platform === 'win32' ? '.exe' : ''
    return { root: r, ets: E, guard: join(E, 'bin/ark', plat, 'bin', 'panda_guard' + exe), disasm: join(oh, 'toolchains', 'ark_disasm' + exe) }
  }
  return null
}

export function pkgModOptions(policy) {
  const h = policy.harmony || {}
  const abc = !!(h.packageAbc && h.packageAbc.enable)
  const so = h.soVmp && h.soVmp.enabled !== false ? (h.soVmp.include || []).map(String).filter(Boolean) : []
  return { abc, so, any: abc || so.length > 0 }
}

/** 系统 API 保留名：用 SDK 自带的 arkguard 扫描 SDK 声明文件（与 hvigor 编译时 collectSystemApiWhitelist 同法），按 SDK 缓存 */
function systemApiNames(sdk) {
  const ver = (() => {
    try {
      return JSON.parse(readFileSync(join(sdk.root, 'openharmony/oh-uni-package.json'), 'utf8')).version
    } catch {
      return statSync(sdk.ets).mtimeMs
    }
  })()
  const cache = join(CACHE_DIR, `harmony-sysapi-${createHash('sha256').update(sdk.root + ver).digest('hex').slice(0, 12)}.json`)
  if (existsSync(cache)) return JSON.parse(readFileSync(cache, 'utf8'))
  const req = createRequire(join(sdk.ets, 'package.json'))
  const X = req(join(sdk.ets, 'node_modules/arkguard/lib/ArkObfuscator.js')).ApiExtractor
  X.mPropertySet.clear()
  X.mSystemExportSet.clear()
  const seen = new Set()
  for (const a of ['openharmony/ets/api', 'openharmony/ets/arkts', 'openharmony/ets/kits', 'hms/ets/api', 'hms/ets/kits'].map((x) => join(sdk.root, x)).filter(existsSync)) {
    X.traverseApiFiles(a, X.ApiType.API)
    const c = join(a, '../component')
    if (!seen.has(c) && existsSync(c)) {
      seen.add(c)
      X.traverseApiFiles(c, X.ApiType.COMPONENT)
    }
  }
  const pre = join(sdk.ets, 'lib/pre_define.js')
  if (existsSync(pre)) X.extractStringsFromFile(pre)
  let ui = []
  const wl = join(sdk.ets, 'obfuscateWhiteList.json5')
  if (existsSync(wl)) ui = req(join(sdk.ets, 'node_modules/json5')).parse(readFileSync(wl, 'utf8')).ReservedPropertyNames || []
  const es = Object.values(JSON.parse(readFileSync(join(sdk.ets, 'node_modules/arkguard/lib/configs/preset/es_reserved_properties.json'), 'utf8'))).flat()
  const out = { names: [...new Set([...X.mPropertySet, ...X.mSystemExportSet, ...ui, ...es])], props: [...new Set([...X.mPropertySet, ...ui, ...es])] }
  X.mPropertySet.clear()
  X.mSystemExportSet.clear()
  mkdirSync(CACHE_DIR, { recursive: true })
  writeFileSync(cache, JSON.stringify(out))
  return out
}

/** 从反汇编文本推导应用自身的保留名 */
export function abcKeepNames(pa) {
  const ident = (s) => /^[A-Za-z_$][\w$]*$/.test(s)
  const keep = new Set()
  for (const m of pa.matchAll(/lda\.str "((?:[^"\\]|\\.)*)"/g)) {
    const s = m[1]
    if (ident(s)) keep.add(s)
    // 路径 / 点分名 / JSON 片段（无空白）：路由参数、动态属性路径；带空格的提示文字不拆
    else if (!/\s/.test(s) && s.length < 200) for (const t of s.split(/[^A-Za-z0-9_$]+/)) if (ident(t)) keep.add(t)
  }
  // ArkUI 组件（struct）= 有 initialRender 的类（函数名 <记录>.#~@N>#initialRender）；组件的方法与闭包都以 <记录>.#~@N 开头，其中用到的属性名全部保留
  const funcs = [...pa.matchAll(/^\.function \S+ (\S+?)\(/gm)].map((m) => ({ name: m[1], at: m.index }))
  const ui = [...new Set(funcs.filter((f) => /\.#~@\d+>#initialRender$/.test(f.name)).map((f) => f.name.replace(/>#initialRender$/, '')))]
  const inUi = (n) => ui.some((c) => n === c || n.startsWith(c + '>') || n.startsWith(c + '=') || n.startsWith(c + '<'))
  for (let i = 0; i < funcs.length; i++) {
    if (!inUi(funcs[i].name)) continue
    const body = pa.slice(funcs[i].at, i + 1 < funcs.length ? funcs[i + 1].at : pa.length)
    for (const m of body.matchAll(/(?:ldobjbyname|stobjbyname|definefieldbyname|stownbyname|ldsuperbyname|stsuperbyname|definepropertybyname|stownbynamewithnameset|ldthisbyname|stthisbyname)\s+[^"\n]*"([^"]+)"/g)) keep.add(m[1])
    const nm = funcs[i].name.split('#').pop()
    if (ident(nm)) keep.add(nm)
  }
  // 字面量数组里组件类的方法名列表
  for (const m of pa.matchAll(/^\d+ 0x[0-9a-f]+ \{ \d+ \[ (.*) \]\}$/gm)) {
    const strs = [...m[1].matchAll(/string:"([^"]*)"/g)].map((x) => x[1])
    if (strs.includes('initialRender')) strs.forEach((s) => ident(s) && keep.add(s))
  }
  return { keep: [...keep], uiComponents: ui.length }
}

const namedFuncs = (pa) => [...pa.matchAll(/^\.function \S+ (\S+?)\(/gm)].filter((m) => /#[A-Za-z_$][\w$]{3,}$/.test(m[1])).length

/** 混淆一个 modules.abc（原地替换）。返回 { ok, msg, before, after } */
function obfuscateAbc(abc, dir, sdk, work, appInfo) {
  const pa0 = join(work, 'o.pa')
  const d0 = spawnSync(sdk.disasm, [abc, pa0], { encoding: 'utf8' })
  if (d0.status !== 0 || !existsSync(pa0)) return { ok: false, msg: `反汇编失败：${(d0.stderr || '').trim().slice(0, 160)}` }
  const pa = readFileSync(pa0, 'utf8')
  const sys = systemApiNames(sdk)
  const { keep, uiComponents } = abcKeepNames(pa)
  const cfgText = ['module.json', 'resources/base/profile'].map((f) => join(dir, f)).filter(existsSync).flatMap((p) => (statSync(p).isDirectory() ? readdirSync(p).map((x) => join(p, x)) : [p])).map((p) => readFileSync(p, 'utf8')).join(' ')
  const fromCfg = [...cfgText.matchAll(/[A-Za-z_$][\w$]*/g)].map((m) => m[0])
  const extra = ['componentClass', 'getReuseId', 'resetStateVarsOnReuse', '_ESConcurrentModuleRequestsAnnotation', '_ESSlotNumberAnnotation', '_ESAnnotation']
  writeFileSync(join(work, 'filesInfo.txt'), '')
  writeFileSync(join(work, 'sourceMaps.map'), '{}')
  const out = join(work, 'obf.abc')
  const cfg = {
    abcFilePath: abc, obfAbcFilePath: out, obfPaFilePath: '', compileSdkVersion: appInfo.compileSdkVersion || '', targetApiVersion: appInfo.targetAPIVersion || 12,
    filesInfoPath: join(work, 'filesInfo.txt'), entryPackageInfo: `${appInfo.moduleName || 'entry'}|${appInfo.versionName || '1.0.0'}`, sourceMapsPath: join(work, 'sourceMaps.map'), defaultNameCachePath: join(work, 'nameCache.json'),
    skippedRemoteHarList: [], useNormalizedOHMUrl: /^@normalized:/m.test(pa) || /&[\w.@/-]+&/.test(pa),
    obfuscationRules: {
      disableObfuscation: false, compact: true, enableExportObfuscation: false, enableRemoveLog: true, enableDecoratorObfuscation: false, printNameCache: join(work, 'nameCache.json'), applyNameCache: '',
      reservedNames: [...new Set([...sys.names, ...keep, ...fromCfg, ...extra])],
      propertyObfuscation: { enable: true, reservedProperties: [...new Set([...sys.props, ...keep, ...fromCfg, ...extra])], universalReservedProperties: [] },
      toplevelObfuscation: { enable: true, reservedToplevelNames: [], universalReservedToplevelNames: [] },
      fileNameObfuscation: { enable: false, reservedFileNames: [], universalReservedFileNames: [], reservedRemoteHarPkgNames: [] },
      keepOptions: { enable: false, keepPaths: [] },
    },
  }
  const cfgFile = join(work, 'guard.json')
  writeFileSync(cfgFile, JSON.stringify(cfg))
  const r = spawnSync(sdk.guard, [cfgFile], { encoding: 'utf8', maxBuffer: 64 << 20 })
  if (r.status !== 0 || !existsSync(out)) return { ok: false, msg: `panda_guard 失败（字节码混淆要求工程兼容 API 12 beta3 及以上）：${((r.stderr || '') + (r.stdout || '')).trim().split('\n').slice(-2).join(' ').slice(0, 200)}` }
  // 混淆后的字节码必须能被官方反汇编器完整解析
  const pa1 = join(work, 'b.pa')
  const d1 = spawnSync(sdk.disasm, [out, pa1], { encoding: 'utf8' })
  if (d1.status !== 0 || !existsSync(pa1)) return { ok: false, msg: '混淆结果校验失败（反汇编不通过），保持原样' }
  const after = readFileSync(pa1, 'utf8')
  writeFileSync(abc, readFileSync(out))
  const cons = (t) => (t.match(/"console"/g) || []).length
  return { ok: true, before: namedFuncs(pa), after: namedFuncs(after), keep: keep.length, uiComponents, console0: cons(pa), console1: cons(after) }
}

/** SO 虚拟化函数匹配：'libxx.so#函数名通配' 或 '函数名通配' */
function soMatcher(pats) {
  const g = (p) => new RegExp('^' + p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$')
  const ps = pats.map((x) => (x.includes('#') ? x.split('#') : ['*', x])).map(([l, f]) => [g(l), g(f)])
  return (so) => {
    const m = ps.filter(([l]) => l.test(so))
    return m.length ? (fn) => m.some(([, f]) => f.test(fn)) : null
  }
}

/**
 * 改包：对一个 HAP / HSP 做 .abc 字节码混淆 / SO 虚拟化，写到 outFile。返回 { changed, findings: [[level, id, msg]] }
 */
export async function modifyHap(file, policy, work, outFile) {
  const o = pkgModOptions(policy)
  const F = []
  const add = (l, id, msg) => F.push([l, id, msg])
  const dir = mkdtempSync(join(work, 'mod-'))
  unzipTo(file, dir)
  const order = zipList(file).map((e) => (typeof e === 'string' ? e : e.name))
  const mj = existsSync(join(dir, 'module.json')) ? JSON.parse(readFileSync(join(dir, 'module.json'), 'utf8')) : {}
  const app = mj.app || {}
  const name = basename(file)
  let changed = false
  const risk = '已修改编译产物，需用客户证书重新签名；上架华为应用市场有审核被拒风险（白皮书「禁止修改已签名代码」）'
  if (o.abc) {
    const sdk = harmonySdk()
    const abcs = ['ets/modules.abc'].map((x) => join(dir, x)).filter(existsSync)
    if (!sdk || !existsSync(sdk.guard) || !existsSync(sdk.disasm)) add('warn', 'pkgabc', `${name}：本机没有 HarmonyOS SDK（panda_guard / ark_disasm），跳过 .abc 字节码混淆`)
    else if (!abcs.length) add('warn', 'pkgabc', `${name}：没有 ets/modules.abc，跳过 .abc 字节码混淆`)
    for (const abc of sdk && existsSync(sdk.guard) ? abcs : []) {
      const w = mkdtempSync(join(work, 'abc-'))
      const r = obfuscateAbc(abc, dir, sdk, w, { compileSdkVersion: app.compileSdkVersion, targetAPIVersion: app.targetAPIVersion, versionName: app.versionName, moduleName: (mj.module || {}).name })
      if (!r.ok) add('warn', 'pkgabc', `${name}：.abc 字节码混淆未执行——${r.msg}`)
      else {
        changed = true
        add('warn', 'pkgabc', `${name}：.abc 字节码混淆（华为官方 panda_guard，安装包模式，无源码）：带名字的函数 ${r.before} → ${r.after}，console 日志调用 ${r.console0} → ${r.console1}（hilog 保留）；保留 ${r.keep} 个应用自身用到的名字（字符串、ArkUI 组件 ${r.uiComponents} 个的属性与方法）。效果弱于源码模式加固（源码模式另有字符串加密、平坦化、密钥白盒）。${risk}`)
      }
    }
  }
  if (o.so.length) {
    const { packSo } = await import('../../core/elf/sopack.mjs')
    const vmFor = soMatcher(o.so)
    const libDir = join(dir, 'libs', 'arm64-v8a')
    let funcs = 0
    let insns = 0
    const libs = []
    const skipped = []
    if (!existsSync(libDir)) add('warn', 'pkgsovmp', `${name}：没有 libs/arm64-v8a 原生库，跳过 SO 虚拟化`)
    for (const f of existsSync(libDir) ? readdirSync(libDir).filter((x) => x.endsWith('.so')) : []) {
      const vm = vmFor(f)
      if (!vm) continue
      try {
        const r = packSo(readFileSync(join(libDir, f)), app.bundleName || '', { vmp: vm, noEncrypt: true, exitOnMismatch: false })
        if (r.skip) {
          skipped.push(`${f}：${r.skip}`)
          continue
        }
        if (!r.vm || !r.vm.funcs.length) {
          skipped.push(...(r.vm ? r.vm.skipped.map((x) => `${f} ${x}`) : [`${f}：没有匹配的函数（发布包里的 .so 去掉了内部符号，只能选导出函数）`]))
          continue
        }
        writeFileSync(join(libDir, f), r.buf)
        funcs += r.vm.funcs.length
        insns += r.vm.insns
        libs.push(f)
        skipped.push(...r.vm.skipped.map((x) => `${f} ${x}`))
      } catch (e) {
        skipped.push(`${f}：${e.message}`)
      }
    }
    if (funcs) {
      changed = true
      add('warn', 'pkgsovmp', `${name}：SO 虚拟化（arm64）：${libs.join('、')} 中 ${funcs} 个函数（${insns} 条指令）翻译成本次加固随机编码的虚拟指令，原机器码已抹掉，由注入段里的解释器执行；只做虚拟化、不加密代码段、不申请可执行内存。虚拟化函数执行明显变慢，只选核心算法。${risk}`)
    }
    if (skipped.length) add('warn', 'pkgsovmp', `${name}：SO 虚拟化未处理 ${skipped.length} 项：${skipped.slice(0, 6).join('；')}${skipped.length > 6 ? '…' : ''}`)
  }
  if (changed) {
    // HAP 条目全部不压缩；原生库按 4 KB 页对齐（系统可直接从包内映射）；条目顺序与原包一致
    zipDir(dir, outFile, { store: true, order, align: (n) => (n.endsWith('.so') ? 4096 : null) })
  }
  return { changed, findings: F }
}

export const _test = { abcKeepNames, systemApiNames, relative, dirname }
