// 加固方向注册表（统一入口用）：每个方向 = platforms/<目录> 里的专用实现 + core/ 里的公共能力。
//   入口（命令行菜单 / 本机加固工具 / 服务端）先让用户选方向，再按方向识别输入、调用对应的加固实现。
//   新增一个方向：在 platforms/ 下建目录，实现 harden 入口，在 DIRECTIONS 里登记即可。
import { execFileSync } from 'child_process'
import { closeSync, existsSync, openSync, readFileSync, readSync, readdirSync, rmSync, statSync } from 'fs'
import { basename, extname, join, resolve } from 'path'
import { zipList } from '../core/cli.mjs'
import { log } from '../core/util.mjs'
import { hardenBundle, isBundle } from './bundle.mjs'

/** 公共能力（core/）：所有方向都可以用 */
export const COMMON = [
  { dir: 'core/util.mjs', name: '公共工具', desc: '策略加载与深合并、日志、哈希 / HKDF / 加解密、签名密钥、目录遍历' },
  { dir: 'core/build-record.mjs', name: '构建记录', desc: '每次加固的构建号、策略、映射、密钥托管（崩溃堆栈还原、服务端识别重打包）' },
  { dir: 'core/report.mjs', name: '加固报告', desc: 'JSON + HTML 报告、加固统计' },
  { dir: 'core/toolchain.mjs', name: '交叉编译工具链', desc: 'clang 交叉编译 + lld 链接（安卓 / Linux ELF / 鸿蒙原生共用）' },
  { dir: 'core/c-obfuscate/', name: 'C / C++ / OC 源码混淆', desc: '字符串加密、控制流平坦化、虚假控制流、指令替换（iOS、安卓 NDK、鸿蒙原生模块、各端原生核心共用）' },
  { dir: 'core/elf/', name: 'ELF 加壳与虚拟化', desc: '无源码 .so 代码加密 + 加载桩、包名绑定防盗用、运行期代码哈希、arm64 函数虚拟化（安卓 SO / SDK，后续 Linux 原生）' },
  { dir: 'core/kits/', name: '安全组件包', desc: 'AES / SM4 密钥白盒、交易签名、四端安全键盘、鸿蒙国密 SDK（`shield kit`）' }
]

/**
 * 加固方向。inputs：可接受的输入；features：主要能力；uses：用到的公共能力
 * harden(d, input, policy, o)：d = detect 结果，o = { opt, flag }（命令行参数读取器）
 */
export const DIRECTIONS = {
  android: {
    name: '安卓',
    dir: 'platforms/android/',
    status: 'ready',
    inputs: ['.apk', '.aab', '.aar / .jar（SDK）', '.zip（SDK 包）'],
    features: ['DEX 整体加密加壳（密钥绑定签名证书）', 'DEX 字符串加密 / 日志删除 / 控制流平坦化', 'DEX 函数抽取、代码虚拟化（VMP）、Java2C', 'SO 加壳、SO 防盗用 / 防 Hook、SO 虚拟化（arm64）', '全文件完整性、防二次打包', '数据库 / 配置透明加密', '运行时检测与风险上报（调试 / 注入 / Root / 模拟器 / 云手机 / 远控 / 修改器 等）', 'SDK（AAR / JAR / ZIP）加固：混淆、虚拟化、防第三方调用', '多渠道、AAB'],
    uses: ['core/util.mjs', 'core/build-record.mjs', 'core/report.mjs', 'core/toolchain.mjs', 'core/c-obfuscate/', 'core/elf/'],
    accepts: (d) => d.platform === 'android',
    async harden(d, input, policy, o) {
      const out = o.opt('out') && resolve(o.opt('out'))
      const classpath = (o.opt('classpath') || '').split(/[,:]/).filter(Boolean)
      const ks = o.opt('ks')
      const keystore = ks ? { ks: resolve(ks), storePass: o.opt('ks-pass', ''), alias: o.opt('ks-alias', ''), keyPass: o.opt('key-pass', o.opt('ks-pass', '')) } : undefined
      if (d.mode === 'source') throw new Error('安卓源码工程请先用 Gradle 打出 APK / AAB 再加固')
      if (d.kind === 'sdk') return (await import('./android/sdk.mjs')).hardenSdk(input, policy, { out, classpath, keepWork: o.flag('keep-work') })
      if (d.kind === 'sdk-zip') return (await import('./android/sdk.mjs')).hardenSdkZip(input, policy, { out, classpath })
      if (d.kind === 'aab') return (await import('./android/aab.mjs')).hardenAab(input, policy, { out, keystore, keepWork: o.flag('keep-work'), debug: o.flag('debug') })
      return (await import('./android/apk.mjs')).hardenApk(input, policy, { out, keystore, keepWork: o.flag('keep-work'), debug: o.flag('debug') })
    }
  },
  ios: {
    name: 'iOS',
    dir: 'platforms/ios/',
    status: 'ready',
    inputs: ['Xcode 工程目录（源码）', '.ipa / .app（安装包）'],
    features: ['OC / Swift / C 源码混淆（字符串加密、平坦化、虚假控制流、符号混淆）', '安装包模式插入防护动态库', '越狱 / 调试 / 注入 / Hook / 代理 / 截屏录屏 / 虚拟定位检测', '客户证书重签名'],
    uses: ['core/util.mjs', 'core/build-record.mjs', 'core/report.mjs', 'core/c-obfuscate/'],
    accepts: (d) => d.platform === 'ios',
    async harden(d, input, policy, o) {
      const out = o.opt('out') && resolve(o.opt('out'))
      if (d.mode === 'package') return (await import('./ios/package.mjs')).hardenIosPackage(input, policy, { out, identity: o.opt('identity') })
      return (await import('./ios/source.mjs')).hardenIosSource(input, policy, { out, verify: !o.flag('no-verify') })
    }
  },
  harmony: {
    name: '鸿蒙 NEXT',
    dir: 'platforms/harmony/',
    status: 'ready',
    inputs: ['hvigor 工程目录（源码）', '.hap / .hsp / .app（安装包检测与重签名）'],
    features: ['ArkTS 源到源混淆（平坦化 / 字符串加密 / 名称混淆 / 伪代码 / 多样性）', 'C / C++ 原生模块混淆、原生库防盗用', '首选项 / 关系型数据库 / rawfile 加密、证书固定', '运行时检测与风险上报、检测因子织入', '崩溃堆栈还原、SBOM', '遵守华为规则：不加壳、不改 .abc'],
    uses: ['core/util.mjs', 'core/build-record.mjs', 'core/report.mjs', 'core/c-obfuscate/'],
    accepts: (d) => d.platform === 'harmony',
    async harden(d, input, policy, o) {
      const out = o.opt('out') && resolve(o.opt('out'))
      if (d.mode === 'package') {
        const r = await (await import('./harmony/package.mjs')).hardenHarmonyPackage(input, policy, { out, p12: o.opt('p12'), p12Pass: o.opt('p12-pass'), keyAlias: o.opt('key-alias'), keyPass: o.opt('key-pass'), profile: o.opt('profile'), cert: o.opt('cert') })
        if (r.errors) process.exitCode = 1
        return r
      }
      return (await import('./harmony/source.mjs')).hardenHarmonySource(input, policy, { out, verify: !o.flag('no-verify'), baseline: !o.flag('no-baseline') })
    }
  },
  web: {
    name: 'H5 / 微信小程序',
    dir: 'platforms/web/',
    status: 'ready',
    inputs: ['H5 发布目录（含 .html）', '微信小程序目录（含 app.json）'],
    features: ['JS 控制流平坦化 + 字符串加密 + 伪代码', '防调试 / 禁止控制台 / 防格式化 / 域名绑定', '多态（每次产物不同）；小程序不用 eval'],
    uses: ['core/util.mjs', 'core/report.mjs'],
    accepts: (d) => d.platform === 'web',
    async harden(d, input, policy, o) {
      return (await import('./web/harden.mjs')).hardenWeb(input, policy, { out: o.opt('out') && resolve(o.opt('out')) })
    }
  },
  desktop: {
    name: '桌面端（Windows / macOS / Linux）',
    dir: 'platforms/desktop/',
    status: 'ready',
    inputs: ['Electron 工程（编译产物 out/）', '.exe / .dmg / .AppImage / .deb（Electron 安装包）', 'Linux ELF 可执行程序 / .so（x86_64 / arm64）', 'Windows 原生 .exe / .dll（x64 / x86）', 'macOS 原生 .app / 可执行程序 / .dylib（arm64 / x86_64）'],
    features: ['Electron：JS 深度混淆 + 检测因子织入、主进程代码加壳、原生核心（.node）反调试与完整性、资源签名清单 / asar 完整性 / Fuse 核对、安装包复检', 'Linux ELF：代码 / 常量段加密 + 加载桩、反调试、代码完整性、arm64 函数虚拟化', 'Windows PE：.text / .rdata 加密 + 新节加载桩、入口与 TLS 回调接管、反调试、代码完整性（保留重定位 / 导入 / CFG）', 'macOS Mach-O：注入运行时防护库（反调试 / 反注入 / Hook 检测 / 重签名检测 / 代码与资源完整性）+ 重签名（保留 hardened runtime）'],
    uses: ['core/util.mjs', 'core/build-record.mjs', 'core/report.mjs', 'core/c-obfuscate/', 'core/elf/', 'core/macho.mjs', 'core/native/', 'core/toolchain.mjs'],
    accepts: (d) => d.platform === 'desktop',
    async harden(d, input, policy, o) {
      if (d.kind === 'elf') return (await import('./desktop/elf.mjs')).hardenElf(input, policy, { out: o.opt('out') && resolve(o.opt('out')) })
      if (d.kind === 'macho') return (await import('./desktop/macho.mjs')).hardenMacho(input, policy, { out: o.opt('out') && resolve(o.opt('out')), identity: o.opt('identity') })
      if (d.kind === 'pe') return (await import('./desktop/pe.mjs')).hardenPe(input, policy, { out: o.opt('out') && resolve(o.opt('out')) })
      if (d.mode === 'source') return (await import('./desktop/prepare.mjs')).prepare(input, policy)
      if (d.kind === 'appimage' || /\.(exe|dmg|appimage|deb)$/i.test(input)) return (await import('./desktop/package.mjs')).hardenElectronPackage(input, policy, { out: o.opt('out') && resolve(o.opt('out')), kind: d.kind === 'appimage' ? 'appimage' : undefined })
      return { scanOnly: true }
    }
  }
}

/** 兼容旧接口（`shield platforms` 等） */
export const PLATFORMS = Object.fromEntries(Object.entries(DIRECTIONS).map(([k, v]) => [k, { name: v.name, status: v.status, source: v.features.join('；'), package: v.inputs.join('、') }]))

/** 解析 --target：逗号分隔的方向 id 或中文名 */
export function parseTargets(s) {
  if (!s) return null
  const alias = { 安卓: 'android', android: 'android', apk: 'android', ios: 'ios', 苹果: 'ios', 鸿蒙: 'harmony', harmony: 'harmony', web: 'web', h5: 'web', 小程序: 'web', 桌面: 'desktop', desktop: 'desktop', electron: 'desktop', pc: 'desktop' }
  const out = []
  for (const x of String(s).split(/[,，\s]+/).filter(Boolean)) {
    const id = alias[x.toLowerCase()] || alias[x]
    if (!id) throw new Error(`不认识的加固方向：${x}（可选：${Object.keys(DIRECTIONS).join(' / ')}）`)
    if (!out.includes(id)) out.push(id)
  }
  return out
}

/** 按输入自动识别平台与格式（platform = 方向 id） */
export function detect(input) {
  if (!existsSync(input)) throw new Error(`找不到：${input}`)
  if (statSync(input).isFile()) {
    const ext = extname(input).toLowerCase()
    // 原生程序按文件头识别：ELF（Linux 可执行程序 / 共享库）
    const head = Buffer.alloc(11)
    const fd = openSync(input, 'r')
    readSync(fd, head, 0, 11, 0)
    closeSync(fd)
    // AppImage 本身也是 ELF（运行时 + 追加的 squashfs）：第 8 字节起魔数 "AI" + 类型 1 / 2，按安装包处理，不能当普通程序加壳
    if (head.readUInt32BE(0) === 0x7f454c46 && (ext === '.appimage' || (head[8] === 0x41 && head[9] === 0x49 && (head[10] === 1 || head[10] === 2)))) return { platform: 'desktop', mode: 'package', kind: 'appimage' }
    if (head.readUInt32BE(0) === 0x7f454c46) return { platform: 'desktop', mode: 'package', kind: 'elf' }
    // Mach-O（单架构 / 通用二进制）：macOS 可执行程序或动态库
    if ([0xfeedfacf, 0xcafebabe].includes(head.readUInt32LE(0)) || head.readUInt32BE(0) === 0xcafebabe) return { platform: 'desktop', mode: 'package', kind: 'macho' }
    // Windows PE：.dll 一律原生；.exe 里带 NSIS 安装器特征的按 Electron 安装包处理，其余按原生程序
    if (head.readUInt16LE(0) === 0x5a4d && (ext === '.dll' || ext === '.exe' || !ext)) {
      if (ext === '.dll') return { platform: 'desktop', mode: 'package', kind: 'pe' }
      const n = Math.min(statSync(input).size, 4 << 20)
      const chunk = Buffer.alloc(n)
      const f2 = openSync(input, 'r')
      readSync(f2, chunk, 0, n, 0)
      closeSync(f2)
      if (!/Nullsoft|NSIS Error|electron\.asar|app\.asar/.test(chunk.toString('latin1'))) return { platform: 'desktop', mode: 'package', kind: 'pe' }
    }
    if (['.exe', '.dmg', '.appimage', '.deb'].includes(ext)) return { platform: 'desktop', mode: 'package' }
    if (ext === '.apk') return { platform: 'android', mode: 'package' }
    if (ext === '.aab') return { platform: 'android', mode: 'package', kind: 'aab' }
    if (['.aar', '.jar'].includes(ext)) return { platform: 'android', mode: 'package', kind: 'sdk' }
    // 混合应用包：zip 里同时有安卓（.apk / .aab）与鸿蒙（.hap / .hsp / .app 或鸿蒙工程）
    if (ext === '.zip' && isBundle(input)) return { platform: 'bundle', mode: 'package' }
    // ZIP 格式 SDK（BK-036）：包里有 .jar / .aar / .so 即按安卓 SDK 包处理
    if (ext === '.zip') {
      let names = ''
      try {
        names = zipList(input).join('\n')
      } catch {}
      if (/\.(jar|aar|so)$/m.test(names)) return { platform: 'android', mode: 'package', kind: 'sdk-zip' }
    }
    if (['.hap', '.hsp', '.app'].includes(ext)) return { platform: 'harmony', mode: 'package' }
    if (ext === '.ipa') return { platform: 'ios', mode: 'package' }
    throw new Error(`不认识的安装包格式：${ext}`)
  }
  const has = (f) => existsSync(join(input, f))
  if (isBundle(input)) return { platform: 'bundle', mode: 'package' }
  // macOS 原生 .app（有 Contents/，且不是 Electron 应用）
  if (input.endsWith('.app') && has('Contents/Info.plist') && !has('Contents/Resources/app.asar')) return { platform: 'desktop', mode: 'package', kind: 'macho' }
  // iOS .app 目录（扁平结构，没有 Contents/）
  if (input.endsWith('.app') && has('Info.plist') && !has('Contents')) return { platform: 'ios', mode: 'package' }
  if (has('package.json') && (has('electron-builder.yml') || has('out/main') || has('electron.vite.config.ts'))) return { platform: 'desktop', mode: 'source' }
  if (has('build-profile.json5') || has('oh-package.json5')) return { platform: 'harmony', mode: 'source' }
  if (has('build.gradle') || has('build.gradle.kts') || has('settings.gradle') || has('settings.gradle.kts')) return { platform: 'android', mode: 'source' }
  if (readdirSync(input).some((n) => n.endsWith('.xcodeproj') || n.endsWith('.xcworkspace'))) return { platform: 'ios', mode: 'source' }
  // H5 发布目录 / 微信小程序目录
  if (has('app.json') && (has('app.js') || has('project.config.json'))) return { platform: 'web', mode: 'source', kind: 'miniprogram' }
  if (readdirSync(input).some((n) => /\.html?$/i.test(n))) return { platform: 'web', mode: 'source', kind: 'h5' }
  // 解包后的 Electron 应用目录
  if (has('resources/app.asar') || readdirSync(input).some((n) => n.endsWith('.app'))) return { platform: 'desktop', mode: 'package' }
  throw new Error('无法识别工程类型（支持 Electron / Gradle / hvigor / Xcode 工程，或 .exe .dmg .AppImage .deb .apk .aab .hap .hsp .app .ipa）')
}

/** 按方向加固一个输入：targets（可选）限定允许的方向，输入不属于所选方向时报错 */
/**
 * 商业授权（商业版；开源版不检查）：加固前查授权是否有效、是否含本方向（服务器部署时还要含服务器部署）；
 * 加固后按本次构建记录里的应用标识记账，超出授权的应用数即删除刚生成的产物并拒绝
 */
/** 工程目录里声明的应用标识：鸿蒙 AppScope/app.json5 的 bundleName、Xcode 工程的 PRODUCT_BUNDLE_IDENTIFIER（取第一个不含变量的）、小程序 project.config.json 的 appid、H5 发布目录（或上一级）package.json 的 name */
export function projectAppId(input) {
  try {
    const d = resolve(input)
    if (!statSync(d).isDirectory()) return null
    const a5 = join(d, 'AppScope', 'app.json5')
    if (existsSync(a5)) return /bundleName['"]?\s*:\s*['"]([^'"]+)/.exec(readFileSync(a5, 'utf8'))?.[1] || null
    const xp = readdirSync(d).find((f) => f.endsWith('.xcodeproj'))
    if (xp && existsSync(join(d, xp, 'project.pbxproj'))) {
      const ids = [...readFileSync(join(d, xp, 'project.pbxproj'), 'utf8').matchAll(/PRODUCT_BUNDLE_IDENTIFIER = "?([^";]+)"?;/g)].map((m) => m[1]).filter((x) => !x.includes('$') && !/tests?$/i.test(x))
      return ids[0] || null
    }
    // 微信小程序：project.config.json 的 appid；H5 发布目录（dist 等）：目录或上一级 package.json 的 name
    const pc = join(d, 'project.config.json')
    if (existsSync(pc)) return JSON.parse(readFileSync(pc, 'utf8')).appid || null
    if (readdirSync(d).some((n) => /\.html?$/i.test(n))) {
      for (const pj of [join(d, 'package.json'), join(d, '..', 'package.json')]) if (existsSync(pj)) return JSON.parse(readFileSync(pj, 'utf8')).name || null
    }
  } catch {}
  return null
}

async function licensed(platform, input, o, run) {
  const { EDITION } = await import('../core/edition.mjs')
  if (EDITION !== 'commercial') return run()
  const { requireLicense } = await import('../core/license.mjs')
  const server = process.env.SHIELD_SERVER_MODE === '1'
  const pre = requireLicense({ platform, server })
  if (pre.notice) log.warn(pre.notice)
  // 发布引擎：闭源实现是密文，解不开（授权里没有引擎密钥 / 引擎文件被改）就不加固，不静默降级为开源版能力
  await (await import('../core/sealed.mjs')).sealedReady()
  const t0 = new Date(Date.now() - 1000).toISOString()
  const r = await run()
  const { listBuilds } = await import('../core/build-record.mjs')
  const rec = listBuilds().find((b) => String(b.createdAt || '') >= t0 && b.app?.name)
  // 应用标识：工程目录取工程里声明的包名 / Bundle ID（CI 里检出目录名不固定）；否则构建记录里的包名 / Bundle ID；
  //           没有构建记录的方向（H5、鸿蒙安装包检测、混合应用）按输入名去掉扩展名与版本号
  const appId = projectAppId(input) || rec?.app?.name || basename(resolve(input)).replace(/\.[A-Za-z0-9]+$/, '').replace(/[-_. ]?v?\d+(\.\d+)+.*$/i, '').toLowerCase() || null
  if (appId) {
    try {
      requireLicense({ platform, appId, server })
    } catch (e) {
      const out = r?.result?.output || o.opt('out')
      if (out && existsSync(resolve(out))) rmSync(resolve(out), { recursive: true, force: true })
      throw e
    }
  }
  return r
}

export async function hardenInput(input, policy, o, targets = null) {
  const d = detect(input)
  return licensed(d.platform === 'bundle' ? null : d.platform, input, o, () => hardenInputInner(input, d, policy, o, targets))
}

async function hardenInputInner(input, d, policy, o, targets) {
  if (d.platform === 'bundle') {
    // 混合应用：逐个产物按各自方向加固（--out 为输出目录），targets 限定时只要包含安卓或鸿蒙即可
    if (targets && !targets.some((t) => t === 'android' || t === 'harmony')) throw new Error(`${input} 是混合应用包（安卓 + 鸿蒙），不在本次选择的加固方向里`)
    const D = { name: '混合应用（安卓 + 鸿蒙）', dir: 'platforms/bundle.mjs' }
    const hardenOne = (it, dst) => {
      const di = detect(it.path)
      const oi = { ...o, opt: (k, def) => (k === 'out' ? dst : o.opt(k, def)), flag: (k) => o.flag(k) }
      return DIRECTIONS[di.platform].harden(di, it.path, policy, oi)
    }
    return { d, D, result: await hardenBundle(input, policy, { out: o.opt('out') && resolve(o.opt('out')), hardenOne }) }
  }
  const D = DIRECTIONS[d.platform]
  if (targets && !targets.includes(d.platform)) throw new Error(`${input} 识别为「${D.name}」，不在本次选择的加固方向（${targets.map((t) => DIRECTIONS[t].name).join('、')}）里`)
  return { d, D, result: await D.harden(d, input, policy, o) }
}
