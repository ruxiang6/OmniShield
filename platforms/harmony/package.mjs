// 鸿蒙 HAP / HSP / APP 安装包模式（默认遵守华为 K 类规则：不加壳、不改 .abc；可选改包加固见 pkgmod.mjs，默认关闭、有审核风险）：
//   安全检测（调试开关 / 构建模式 / 签名与描述文件类型 / 代码混淆程度 / .abc 与资源里的明文地址和密钥 / 敏感权限 / 原生库编译安全选项）
//   + 按需用客户证书重签名（hap-sign-tool）+ 加固整改建议（源码模式加固、ArkGuard、应用市场代码加密）
import { execFileSync, spawnSync } from 'child_process'
import { copyFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
import { homedir, tmpdir } from 'os'
import { basename, dirname, join, resolve } from 'path'
import { log } from '../../core/util.mjs'
import { writeReport } from '../../core/report.mjs'
import { unzipTo } from '../../core/cli.mjs'
import { privacyScan } from './compliance.mjs'
import { modifyHap, pkgModOptions } from './pkgmod.mjs'

const SENSITIVE_PERMS = ['ohos.permission.LOCATION', 'ohos.permission.APPROXIMATELY_LOCATION', 'ohos.permission.LOCATION_IN_BACKGROUND', 'ohos.permission.CAMERA', 'ohos.permission.MICROPHONE', 'ohos.permission.READ_CONTACTS', 'ohos.permission.WRITE_CONTACTS', 'ohos.permission.READ_CALENDAR', 'ohos.permission.READ_MESSAGES', 'ohos.permission.READ_CALL_LOG', 'ohos.permission.READ_IMAGEVIDEO', 'ohos.permission.READ_MEDIA', 'ohos.permission.WRITE_MEDIA', 'ohos.permission.ACCESS_BLUETOOTH', 'ohos.permission.READ_HEALTH_DATA', 'ohos.permission.APP_TRACKING_CONSENT', 'ohos.permission.GET_INSTALLED_BUNDLE_LIST']

function deveco() {
  const roots = [process.env.DEVECO_SDK_HOME, '/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony', join(homedir(), 'Library/Huawei/Sdk/openharmony')].filter(Boolean)
  for (const r of roots) {
    const tc = join(r, 'toolchains')
    if (existsSync(join(tc, 'ark_disasm'))) return { disasm: join(tc, 'ark_disasm'), sign: join(tc, 'lib', 'hap-sign-tool.jar') }
  }
  return {}
}
function java() {
  for (const j of [process.env.JAVA_HOME && join(process.env.JAVA_HOME, 'bin', 'java'), '/Applications/DevEco-Studio.app/Contents/jbr/Contents/Home/bin/java', '/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home/bin/java']) if (j && existsSync(j)) return j
  return 'java'
}
function walk(d, out = []) {
  for (const e of readdirSync(d, { withFileTypes: true })) {
    const p = join(d, e.name)
    if (e.isDirectory()) walk(p, out)
    else out.push(p)
  }
  return out
}

/** 单个 HAP / HSP 的检测 */
function inspectHap(file, policy, work, add) {
  const dir = mkdtempSync(join(work, 'hap-'))
  unzipTo(file, dir)
  const name = basename(file)
  const mj = join(dir, 'module.json')
  if (!existsSync(mj)) {
    add('error', 'module', `${name}：没有 module.json，不是 Stage 模型的 HAP`)
    return
  }
  const m = JSON.parse(readFileSync(mj, 'utf8'))
  const app = m.app || {}
  const mod = m.module || {}
  add(app.debug ? 'error' : 'ok', 'debug', `${name}：${app.debug ? '调试开关 debug=true（发布包必须关闭，否则可被调试器附加）' : '调试开关已关闭'}`)
  add(app.buildMode === 'debug' ? 'warn' : 'ok', 'build', `${name}：构建模式 ${app.buildMode || '未知'}（${app.bundleName} ${app.versionName}）`)
  const perms = (mod.requestPermissions || []).map((p) => p.name)
  const sens = perms.filter((p) => SENSITIVE_PERMS.includes(p))
  add(sens.length ? 'warn' : 'ok', 'perm', `${name}：申请权限 ${perms.length} 项${sens.length ? `，敏感权限 ${sens.length} 项（${sens.join('、')}）：请确认均有业务必要并在隐私声明中说明` : ''}`)
  const exported = [...(mod.abilities || []), ...(mod.extensionAbilities || [])].filter((a) => a.exported && a.name !== mod.mainElement)
  if (exported.length) add('warn', 'exported', `${name}：除入口外还有 ${exported.length} 个对外暴露的组件（${exported.map((a) => a.name).join('、')}），请确认都做了调用方校验`)
  // .abc：反汇编后统计明文字符串、敏感信息、函数名可读程度
  const { disasm } = deveco()
  const abcs = walk(dir).filter((f) => f.endsWith('.abc'))
  const secretRe = (policy.scan?.secretPatterns || []).map((p) => new RegExp(p))
  const abcTexts = []
  for (const abc of abcs) {
    const rel = abc.slice(dir.length + 1)
    if (!disasm) {
      add('warn', 'abc', `${name}/${rel}：本机没有 DevEco SDK 的 ark_disasm，跳过字节码检测`)
      continue
    }
    const txt = join(dir, `${basename(abc)}.txt`)
    const r = spawnSync(disasm, [abc, txt], { encoding: 'utf8' })
    if (r.status !== 0 || !existsSync(txt)) {
      add('warn', 'abc', `${name}/${rel}：反汇编失败（${(r.stderr || '').slice(0, 80)}）`)
      continue
    }
    const t = readFileSync(txt, 'utf8')
    abcTexts.push(t)
    const strings = [...t.matchAll(/lda\.str "((?:[^"\\]|\\.)*)"/g)].map((x) => x[1])
    const uniq = [...new Set(strings)]
    const urls = uniq.filter((s) => /^https?:\/\/[^\s]{6,}/.test(s))
    const plainHttp = urls.filter((s) => s.startsWith('http://') && !/^http:\/\/(localhost|127\.)/.test(s))
    const secrets = uniq.filter((s) => secretRe.some((re) => re.test(s)) || /(password|secret|api[_-]?key|token|private[_-]?key)\s*[:=]\s*\S{6,}/i.test(s))
    const chinese = uniq.filter((s) => /[一-龥]{2,}/.test(s))
    // 业务函数名：.function 行里的方法名（去掉编译器生成的 #~@ 前缀等），可读的长驼峰名比例高说明没做名称混淆
    const fnames = [...t.matchAll(/^\.function [^\s]+ ([^\s(]+)\(/gm)].map((x) => x[1].split(/[#>~@.&]/).filter(Boolean).pop() || '').filter((n) => n && !/^(func_main_0|instance_initializer|static_initializer|_\d+)$/.test(n))
    const readable = fnames.filter((n) => /^[a-z][a-zA-Z0-9]{5,}$/.test(n) && /[A-Z]/.test(n))
    const ratio = fnames.length ? Math.round((readable.length * 100) / fnames.length) : 0
    const paths = (t.match(/&?[\w-]+\/src\/main\/ets\/[\w/]+/g) || []).length
    const weak = chinese.length >= 20 || uniq.length >= 120
    add(weak ? 'warn' : 'ok', 'strings', `${name}/${rel}：明文字符串常量 ${uniq.length} 条（含中文 ${chinese.length} 条、URL ${urls.length} 条）${weak ? '：业务字符串未加密，建议用源码模式加固（字符串加密）' : ''}`)
    if (plainHttp.length) add('error', 'http', `${name}/${rel}：明文 HTTP 地址 ${plainHttp.length} 个，如 ${plainHttp.slice(0, 2).join('、')}`)
    if (secrets.length) add('error', 'secret', `${name}/${rel}：疑似硬编码密钥 / 口令 ${secrets.length} 处，如 ${secrets.slice(0, 2).map((s) => s.slice(0, 40)).join('、')}`)
    add(ratio > 30 ? 'warn' : 'ok', 'obf', `${name}/${rel}：函数 ${fnames.length} 个，可读函数名占 ${ratio}%${paths ? `，源码路径 ${paths} 处` : ''}${ratio > 30 ? '：看起来未做名称混淆，建议开启 ArkGuard（源码模式加固会自动开启）' : ''}`)
  }
  // 资源里的明文配置
  for (const f of (existsSync(join(dir, 'resources')) ? walk(join(dir, 'resources')) : []).filter((x) => /\.(json|txt|xml|properties|conf|ini|js)$/i.test(x) && statSync(x).size < 1 << 20)) {
    const s = readFileSync(f, 'utf8')
    const hit = (s.match(/https?:\/\/[^\s"']{6,}/g) || []).filter((u) => u.startsWith('http://') && !/localhost|127\./.test(u))
    const sec = (policy.scan?.secretPatterns || []).some((p) => new RegExp(p).test(s)) || /(password|secret|api[_-]?key)\s*["':=]+\s*["']?[^\s"']{6,}/i.test(s)
    if (hit.length || sec) add('warn', 'rawfile', `${name}/${f.slice(dir.length + 1)}：资源文件里有${hit.length ? ` 明文 HTTP 地址 ${hit.length} 个` : ''}${sec ? ' 疑似密钥 / 口令' : ''}`)
  }
  // 隐私合规（权限理由 / 超范围申请 / 个人信息接口与启动即调用 / 第三方 SDK / 明文流量 / 隐私政策）
  if (policy.privacy !== false) {
    const res = (existsSync(join(dir, 'resources')) ? walk(join(dir, 'resources')) : []).filter((x) => /\.json$/i.test(x) && statSync(x).size < 1 << 20).map((x) => ({ path: x.slice(dir.length + 1), text: readFileSync(x, 'utf8') }))
    const soNames = walk(dir).filter((f) => f.endsWith('.so')).map((f) => basename(f))
    for (const x of privacyScan({ name, module: m, abcTexts, resources: res, soNames })) add(x.level, x.id, x.msg)
  }
  // 原生库（无源码 SO）检测
  for (const so of walk(dir).filter((f) => f.endsWith('.so'))) for (const x of inspectSo(so, policy)) add(x.level, x.id, `${name}/${so.slice(dir.length + 1)}：${x.msg}`)
  return { app, mod }
}

/** 单个 HAP 的隐私合规检测（源码模式加固完成后对产物调用）：返回 [{ level, id, msg }] */
export function privacyOfHap(file, policy = {}) {
  const work = mkdtempSync(join(tmpdir(), 'shield-priv-'))
  try {
    unzipTo(file, work)
    const mj = join(work, 'module.json')
    if (!existsSync(mj)) return []
    const { disasm } = deveco()
    if (!disasm) return [{ level: 'warn', id: 'privacy', msg: '本机没有 DevEco SDK 的 ark_disasm，跳过隐私合规检测' }]
    const abcTexts = []
    for (const abc of walk(work).filter((f) => f.endsWith('.abc'))) {
      const txt = `${abc}.txt`
      spawnSync(disasm, [abc, txt], { encoding: 'utf8' })
      if (existsSync(txt)) abcTexts.push(readFileSync(txt, 'utf8'))
    }
    const res = (existsSync(join(work, 'resources')) ? walk(join(work, 'resources')) : []).filter((x) => /\.json$/i.test(x) && statSync(x).size < 1 << 20).map((x) => ({ path: x.slice(work.length + 1), text: readFileSync(x, 'utf8') }))
    return privacyScan({ name: basename(file), module: JSON.parse(readFileSync(mj, 'utf8')), abcTexts, resources: res, soNames: walk(work).filter((f) => f.endsWith('.so')).map((f) => basename(f)) })
  } finally {
    rmSync(work, { recursive: true, force: true })
  }
}

const READELF = () =>
  [join(DEVECO_HOME(), 'sdk/default/openharmony/native/llvm/bin/llvm-readelf'), ...['/opt/homebrew/share/android-commandlinetools/ndk'].flatMap((d) => (existsSync(d) ? readdirSync(d).map((v) => join(d, v, 'toolchains/llvm/prebuilt/darwin-x86_64/bin/llvm-readelf')) : []))].find(existsSync)
const DEVECO_HOME = () => process.env.DEVECO_STUDIO_HOME || '/Applications/DevEco-Studio.app/Contents'
const DANGER = { strcpy: '无长度检查的拷贝', strcat: '无长度检查的拼接', sprintf: '无长度检查的格式化', vsprintf: '无长度检查的格式化', gets: '无长度检查的读入', system: '执行 shell 命令', popen: '执行 shell 命令', execl: '启动外部程序', execlp: '启动外部程序', execv: '启动外部程序', execvp: '启动外部程序', execve: '启动外部程序' }
/**
 * 无源码 SO 检测（只读，不改 SO——华为规则不允许对 SO 加壳）：
 *   编译加固选项（RELRO / BIND_NOW / 栈保护 / FORTIFY / 栈不可执行 / 无代码段重定位）、符号与调试信息剥离、导出符号可读程度、
 *   危险函数导入、只读数据里的明文 HTTP 地址与疑似密钥
 * 返回 [{ level, id, msg }]
 */
export function inspectSo(so, policy = {}) {
  const out = []
  const add = (level, id, msg) => out.push({ level, id, msg })
  const readelf = READELF()
  if (!readelf) return [{ level: 'warn', id: 'so', msg: '本机没有 llvm-readelf，跳过原生库检测' }]
  const h = spawnSync(readelf, ['-lSdW', '--dyn-syms', so], { encoding: 'utf8', maxBuffer: 64 << 20 }).stdout || ''
  if (!/ELF|Program Headers/.test(h)) return [{ level: 'warn', id: 'so', msg: '不是可解析的 ELF，跳过' }]
  // 编译加固选项
  const dyn = [...h.matchAll(/^\s*\d+:\s+[0-9a-f]+\s+\d+\s+(\w+)\s+(\w+)\s+\w+\s+(\w+)\s+(\S+)/gm)].map((m) => ({ type: m[1], bind: m[2], ndx: m[3], name: m[4].replace(/@.*/, '') }))
  const imports = new Set(dyn.filter((x) => x.ndx === 'UND').map((x) => x.name))
  const exportsList = dyn.filter((x) => x.ndx !== 'UND' && x.type === 'FUNC' && /GLOBAL|WEAK/.test(x.bind)).map((x) => x.name)
  const stackX = /GNU_STACK[^\n]*RWE/.test(h)
  const miss = [!/GNU_RELRO/.test(h) && 'RELRO', !/BIND_NOW|FLAGS[^\n]*NOW/.test(h) && 'BIND_NOW', !imports.has('__stack_chk_fail') && '栈保护', /TEXTREL/.test(h) && '存在代码段重定位', stackX && '栈不可执行（GNU_STACK 为 RWE）'].filter(Boolean)
  add(miss.length ? 'warn' : 'ok', 'so', miss.length ? `缺少 ${miss.join('、')}` : 'RELRO / BIND_NOW / 栈保护 / 栈不可执行齐全，无代码段重定位')
  const fortify = [...imports].filter((n) => /^__\w+_chk$/.test(n) && n !== '__stack_chk_fail')
  const fortifiable = [...imports].filter((n) => /^(memcpy|memmove|memset|strcpy|strncpy|strcat|strncat|sprintf|snprintf|vsnprintf|vsprintf|read|printf|fprintf)$/.test(n))
  const runtime = /^lib(c\+\+_shared|c\+\+|ace_napi|ace_ndk|hilog_ndk|unwind)\.z?\.?so$/.test(basename(so))
  if (runtime) {
    add('ok', 'so-runtime', '工具链 / 系统运行库，只检查编译加固选项')
    return out
  }
  const usesDanger = Object.keys(DANGER).some((n) => imports.has(n))
  if (fortifiable.length && !fortify.length) add(usesDanger ? 'warn' : 'ok', 'so-fortify', `未启用 FORTIFY（导入 ${fortifiable.slice(0, 4).join('、')} 等，但没有对应的 __*_chk 版本；编译时加 -D_FORTIFY_SOURCE=2 -O2）`)
  else if (fortify.length) add('ok', 'so-fortify', `已启用 FORTIFY（${fortify.length} 个带长度检查的函数）`)
  // 符号与调试信息
  const symtab = /\]\s+\.symtab\s/.test(h)
  const debug = [...h.matchAll(/\]\s+(\.debug_\w+)\s/g)].map((m) => m[1])
  if (debug.length) add('warn', 'so-debug', `带调试信息（${debug.slice(0, 3).join('、')} 等 ${debug.length} 段），可直接还原源码行号与变量名：发布前用 llvm-strip 去掉`)
  else if (symtab) add('warn', 'so-symtab', '未剥离符号表（.symtab），内部函数名全部可见：发布前用 llvm-strip --strip-all')
  else add('ok', 'so-strip', '符号表与调试信息已剥离')
  // 导出符号：可读的业务函数名过多说明没做符号隐藏
  // 去掉模块入口、编译器 / 工具链静态带入的运行时符号（libunwind、libc++abi、std::）
  const own = exportsList.filter((n) => !/^(_init|_fini|JNI_OnLoad|napi_\w+|NAPI_\w+|RegisterEntryModule|__\w+|_Unwind_\w+|unw_\w+|_ZNSt\w+|_ZSt\w+|_ZNKSt\w+|_ZTV\w+|_ZTI\w+|_ZTS\w+|__cxa_\w+|__gxx_\w+)$/.test(n))
  const readable = own.filter((n) => /[a-z]{3,}.*[A-Z]|_[a-z]{3,}/.test(n.replace(/^_Z\w*?\d+/, '')))
  if (own.length > 20 && readable.length * 2 > own.length) add('warn', 'so-exports', `导出函数 ${own.length} 个（可读名 ${readable.length} 个，如 ${readable.slice(0, 3).join('、')}）：建议 -fvisibility=hidden，只导出模块注册入口`)
  else add('ok', 'so-exports', `导出函数 ${own.length} 个`)
  // 危险函数
  const bad = Object.keys(DANGER).filter((n) => imports.has(n))
  if (bad.length) add('warn', 'so-danger', `调用了危险函数：${bad.map((n) => `${n}（${DANGER[n]}）`).join('、')}`)
  // 只读数据里的明文
  const buf = readFileSync(so)
  const strs = (buf.toString('latin1').match(/[\x20-\x7e]{6,}/g) || [])
  const secretRe = (policy.scan?.secretPatterns || []).map((p) => new RegExp(p))
  const http = [...new Set(strs.filter((x) => /http:\/\/[^\s"']{4,}/.test(x) && !/localhost|127\.0\.0\.1|schemas\.|w3\.org|apache\.org/.test(x)))]
  const secrets = [...new Set(strs.filter((x) => secretRe.some((re) => re.test(x)) || /(password|passwd|secret|api[_-]?key|token|private[_-]?key)\s*[:=]\s*\S{6,}/i.test(x) || /-----BEGIN (RSA |EC )?PRIVATE KEY-----/.test(x)))]
  if (http.length) add('error', 'so-http', `明文 HTTP 地址 ${http.length} 个，如 ${http.slice(0, 2).map((x) => x.slice(0, 60)).join('、')}`)
  if (secrets.length) add('error', 'so-secret', `疑似硬编码密钥 / 口令 ${secrets.length} 处，如 ${secrets.slice(0, 2).map((x) => x.slice(0, 40)).join('、')}`)
  return out
}

/** 签名信息（hap-sign-tool verify-app）：是否签名、描述文件类型 */
function signInfo(file, work, add) {
  const { sign } = deveco()
  if (!sign || !existsSync(sign)) return add('warn', 'sign', '本机没有 hap-sign-tool，跳过签名检测')
  const prof = join(work, 'profile.p7b')
  const r = spawnSync(java(), ['-jar', sign, 'verify-app', '-inFile', file, '-outCertChain', join(work, 'cert.cer'), '-outProfile', prof], { encoding: 'utf8' })
  const out = `${r.stdout}${r.stderr}`
  if (r.status !== 0 || /fail|error/i.test(out) && !/success/i.test(out)) return add('warn', 'sign', `${basename(file)}：未签名或签名校验失败（上架前需用发布证书签名）`)
  let type = '未知'
  try {
    const p = readFileSync(prof, 'latin1')
    type = /"type"\s*:\s*"release"/.test(p) ? '发布' : /"type"\s*:\s*"debug"/.test(p) ? '调试' : type
  } catch {}
  add(type === '调试' ? 'warn' : 'ok', 'sign', `${basename(file)}：已签名，描述文件类型 ${type}${type === '调试' ? '（调试描述文件不能上架）' : ''}`)
}

export async function hardenHarmonyPackage(input, policy, opts = {}) {
  const t0 = Date.now()
  input = resolve(input)
  const work = mkdtempSync(join(tmpdir(), 'shield-hap-'))
  const findings = []
  const add = (level, id, msg) => findings.push({ level, id, msg })
  try {
    log.step(`鸿蒙安装包检测 ${basename(input)}（${pkgModOptions(policy).any ? '已开启改包加固：.abc 字节码混淆 / SO 虚拟化（有审核风险）' : '遵守华为规则：不加壳、不改 .abc'}）`)
    let haps = [input]
    if (/\.app$/i.test(input)) {
      const d = join(work, 'app')
      unzipTo(input, d)
      haps = readdirSync(d).filter((f) => /\.(hap|hsp)$/i.test(f)).map((f) => join(d, f))
      add('ok', 'pack', `APP 包内含 ${haps.length} 个模块：${haps.map((h) => basename(h)).join('、')}`)
    }
    let info = null
    for (const h of haps) {
      info = inspectHap(h, policy, work, add) || info
      signInfo(h, work, add)
    }
    // 改包加固（可选，默认关闭）：.abc 字节码混淆 / SO 虚拟化 —— 改完必须重签名
    const mod = pkgModOptions(policy)
    let signIn = input
    let modified = null
    if (mod.any && /\.app$/i.test(input)) add('warn', 'pkgmod', 'APP 包不做改包加固：请对其中的 HAP / HSP 分别处理后再用打包工具合成 APP')
    else if (mod.any) {
      const tmp = join(work, 'modified-' + basename(input))
      const r = await modifyHap(input, policy, work, tmp)
      for (const [l, id, msg] of r.findings) add(l, id, msg)
      if (r.changed) {
        signIn = modified = tmp
        if (!(opts.p12 && opts.profile && opts.cert)) add('warn', 'resign', '改包后的安装包未签名：真机安装与上架前必须用客户证书重新签名（--p12 --cert --profile …）；模拟器可直接安装验证')
      }
    }
    // 重签名（可选）：hap-sign-tool sign-app
    let out = null
    if (opts.p12 && opts.profile && opts.cert && !/\.app$/i.test(input)) {
      const { sign } = deveco()
      out = resolve(opts.out || input.replace(/\.(hap|hsp)$/i, '-signed.$1'))
      const r = spawnSync(java(), ['-jar', sign, 'sign-app', '-mode', 'localSign', '-keyAlias', opts.keyAlias || '', '-keyPwd', opts.keyPass || '', '-appCertFile', resolve(opts.cert), '-profileFile', resolve(opts.profile), '-inFile', signIn, '-signAlg', 'SHA256withECDSA', '-keystoreFile', resolve(opts.p12), '-keystorePwd', opts.p12Pass || '', '-outFile', out], { encoding: 'utf8' })
      // 签完立即验签：口令 / 证书 / 描述文件不匹配时 sign-app 有时仍返回 0，以 verify-app 结果为准；失败不留产物
      const v = r.status === 0 && existsSync(out) ? spawnSync(java(), ['-jar', sign, 'verify-app', '-inFile', out, '-outCertChain', join(work, 'v.cer'), '-outProfile', join(work, 'v.p7b')], { encoding: 'utf8' }) : null
      const ok = !!v && v.status === 0 && !/fail|error/i.test(v.stdout + v.stderr)
      if (!ok) rmSync(out, { force: true })
      add(ok ? 'ok' : 'error', 'resign', ok ? `已用客户证书重新签名：${out}（hap-sign-tool verify-app 验签通过）` : `重签名失败：${((v ? v.stdout + v.stderr : r.stdout + r.stderr) || '').trim().split('\n').slice(-2).join(' ').slice(-200)}`)
    }
    if (!modified) add('warn', 'advice', '华为规则禁止对已编译的 .abc 加壳 / 改写：安装包模式默认只做检测与重签名（可选的改包加固 harmony.packageAbc / harmony.soVmp 默认关闭，有审核风险）。要达到字符串加密 + 控制流平坦化 + 名称混淆，请上传鸿蒙工程 zip 走源码模式加固（会自动开启 ArkGuard），并在 AppGallery Connect 开启应用加密')
    const errors = findings.filter((x) => x.level === 'error').length
    for (const x of findings) log[x.level === 'error' ? 'bad' : x.level === 'warn' ? 'warn' : 'ok'](x.msg)
    log.info(`报告：${writeReport({ kind: 'harmony-package', version: '1.0.0', buildId: `hap-${Date.now().toString(36)}`, createdAt: new Date().toISOString(), target: basename(input), ok: !errors, errors, warns: findings.filter((x) => x.level === 'warn').length, ms: Date.now() - t0, findings })}`)
    log.ok(`检测完成，用时 ${((Date.now() - t0) / 1000).toFixed(1)}s`)
    if (!out && modified) {
      out = resolve(opts.out || input.replace(/\.(hap|hsp)$/i, '-shield-unsigned.$1'))
      copyFileSync(modified, out)
      log.info(`输出（未签名）：${out}`)
    }
    if (opts.out && !out) copyFileSync(input, resolve(opts.out))
    return { findings, errors, output: out || (opts.out ? resolve(opts.out) : input) }
  } finally {
    rmSync(work, { recursive: true, force: true })
  }
}
