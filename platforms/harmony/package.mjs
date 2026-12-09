// 鸿蒙 HAP / HSP / APP 安装包模式（遵守华为 K 类规则：不加壳、不改 .abc）：
//   安全检测（调试开关 / 构建模式 / 签名与描述文件类型 / 代码混淆程度 / .abc 与资源里的明文地址和密钥 / 敏感权限 / 原生库编译安全选项）
//   + 按需用客户证书重签名（hap-sign-tool）+ 加固整改建议（源码模式加固、ArkGuard、应用市场代码加密）
import { execFileSync, spawnSync } from 'child_process'
import { copyFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
import { homedir, tmpdir } from 'os'
import { basename, dirname, join, resolve } from 'path'
import { log } from '../../core/util.mjs'
import { writeReport } from '../../core/report.mjs'
import { unzipTo } from '../../core/cli.mjs'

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
  for (const f of walk(join(dir, 'resources')).filter((x) => /\.(json|txt|xml|properties|conf|ini|js)$/i.test(x) && statSync(x).size < 1 << 20)) {
    const s = readFileSync(f, 'utf8')
    const hit = (s.match(/https?:\/\/[^\s"']{6,}/g) || []).filter((u) => u.startsWith('http://') && !/localhost|127\./.test(u))
    const sec = (policy.scan?.secretPatterns || []).some((p) => new RegExp(p).test(s)) || /(password|secret|api[_-]?key)\s*["':=]+\s*["']?[^\s"']{6,}/i.test(s)
    if (hit.length || sec) add('warn', 'rawfile', `${name}/${f.slice(dir.length + 1)}：资源文件里有${hit.length ? ` 明文 HTTP 地址 ${hit.length} 个` : ''}${sec ? ' 疑似密钥 / 口令' : ''}`)
  }
  // 原生库编译安全选项
  const readelf = ['/opt/homebrew/share/android-commandlinetools/ndk'].flatMap((d) => (existsSync(d) ? readdirSync(d).map((v) => join(d, v, 'toolchains/llvm/prebuilt/darwin-x86_64/bin/llvm-readelf')) : [])).find(existsSync)
  for (const so of walk(dir).filter((f) => f.endsWith('.so'))) {
    if (!readelf) break
    const h = spawnSync(readelf, ['-l', '-d', '--dyn-syms', so], { encoding: 'utf8', maxBuffer: 64 << 20 }).stdout || ''
    const miss = [!/GNU_RELRO/.test(h) && 'RELRO', !/BIND_NOW|FLAGS.*NOW/.test(h) && 'BIND_NOW', !/__stack_chk_fail/.test(h) && '栈保护', /TEXTREL/.test(h) && '存在代码段重定位'].filter(Boolean)
    add(miss.length ? 'warn' : 'ok', 'so', `${name}/${so.slice(dir.length + 1)}：${miss.length ? `缺少 ${miss.join('、')}` : 'RELRO / BIND_NOW / 栈保护齐全'}`)
  }
  return { app, mod }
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
    log.step(`鸿蒙安装包检测 ${basename(input)}（遵守华为规则：不加壳、不改 .abc）`)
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
    // 重签名（可选）：hap-sign-tool sign-app
    let out = null
    if (opts.p12 && opts.profile && opts.cert && !/\.app$/i.test(input)) {
      const { sign } = deveco()
      out = resolve(opts.out || input.replace(/\.(hap|hsp)$/i, '-signed.$1'))
      const r = spawnSync(java(), ['-jar', sign, 'sign-app', '-mode', 'localSign', '-keyAlias', opts.keyAlias || '', '-keyPwd', opts.keyPass || '', '-appCertFile', resolve(opts.cert), '-profileFile', resolve(opts.profile), '-inFile', input, '-signAlg', 'SHA256withECDSA', '-keystoreFile', resolve(opts.p12), '-keystorePwd', opts.p12Pass || '', '-outFile', out], { encoding: 'utf8' })
      add(r.status === 0 ? 'ok' : 'error', 'resign', r.status === 0 ? `已用客户证书重新签名：${out}` : `重签名失败：${(r.stdout + r.stderr).slice(-200)}`)
    }
    add('warn', 'advice', '华为规则禁止对已编译的 .abc 加壳 / 改写：安装包模式只做检测与重签名。要达到字符串加密 + 控制流平坦化 + 名称混淆，请上传鸿蒙工程 zip 走源码模式加固（会自动开启 ArkGuard），并在 AppGallery Connect 开启应用加密')
    const errors = findings.filter((x) => x.level === 'error').length
    for (const x of findings) log[x.level === 'error' ? 'bad' : x.level === 'warn' ? 'warn' : 'ok'](x.msg)
    log.info(`报告：${writeReport({ kind: 'harmony-package', version: '1.0.0', buildId: `hap-${Date.now().toString(36)}`, createdAt: new Date().toISOString(), target: basename(input), ok: !errors, errors, warns: findings.filter((x) => x.level === 'warn').length, ms: Date.now() - t0, findings })}`)
    log.ok(`检测完成，用时 ${((Date.now() - t0) / 1000).toFixed(1)}s`)
    if (opts.out && !out) copyFileSync(input, resolve(opts.out))
    return { findings, errors, output: out || (opts.out ? resolve(opts.out) : input) }
  } finally {
    rmSync(work, { recursive: true, force: true })
  }
}
