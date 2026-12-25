// 安卓 APK 加固（安装包模式）：
//   apktool 解包（保留 DEX 原样）→ 扫描原 DEX 敏感字符串 → 生成随机包名的壳（字符串加密 + R8 混淆）
//   → 业务 DEX 整体 AES-256-GCM 加密（密钥绑定签名证书）→ 改清单（壳 Application / 组件工厂 / 关调试 / 关备份）
//   → 回包 → zipalign → apksigner 用客户证书签名 → 校验 → 构建记录 + 报告
import { r8DictionaryRules } from './r8dict.mjs'
import { execFileSync } from 'child_process'
import zlib from 'zlib'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, copyFileSync, statSync } from 'fs'
import { tmpdir } from 'os'
import { basename, dirname, join, resolve as resolvePath } from 'path'
import { fileURLToPath } from 'url'
import { SHIELD_DIR, aesGcmEncrypt, hkdf, log, rand, sha256, sha256Buf, ensureDir } from '../../core/util.mjs'
import { buildDir, saveBuild, newBuildId } from '../../core/build-record.mjs'
import { writeReport } from '../../core/report.mjs'
import { Findings } from '../desktop/scan.mjs'
import { dexStrings } from './dex.mjs'
import { encryptDexStrings } from './strings.mjs'
import { ABIS, buildAndroidNative, nativeAvailable } from './native.mjs'
import { makePerm } from './vmp.mjs'
import { extractAll } from './extract.mjs'
import { EDITION, COMMERCIAL_MSG } from '../../core/edition.mjs'
import { zipAdd, zipList, which as whichCmd } from '../../core/cli.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const SDK_CANDIDATES = [process.env.ANDROID_HOME, process.env.ANDROID_SDK_ROOT, '/opt/homebrew/share/android-commandlinetools', join(process.env.HOME || '', 'Library/Android/sdk')].filter(Boolean)

export function androidTools() {
  const sdk = SDK_CANDIDATES.find((d) => existsSync(join(d, 'build-tools')))
  if (!sdk) throw new Error('找不到 Android SDK（设置 ANDROID_HOME）')
  const ver = (d) => d.split('.').map((x) => x.padStart(4, '0')).join('.')
  const bt = join(sdk, 'build-tools', readdirSync(join(sdk, 'build-tools')).sort((a, b) => ver(b).localeCompare(ver(a)))[0])
  const plats = readdirSync(join(sdk, 'platforms')).filter((p) => existsSync(join(sdk, 'platforms', p, 'android.jar')))
  const plat = plats.sort((a, b) => +b.replace(/\D/g, '') - +a.replace(/\D/g, ''))[0]
  const which = (c) => {
    try {
      return whichCmd(c)
    } catch {
      return null
    }
  }
  const t = {
    sdk,
    androidJar: join(sdk, 'platforms', plat, 'android.jar'),
    d8jar: join(bt, 'lib', 'd8.jar'),
    apksigner: join(bt, 'apksigner'),
    zipalign: join(bt, 'zipalign'),
    apktool: which('apktool'),
    javac: which('javac'),
    keytool: which('keytool'),
    java: which('java')
  }
  for (const [k, v] of Object.entries(t)) if (!v || !existsSync(v)) throw new Error(`缺少工具：${k}（${v || '未找到'}）`)
  return t
}

const run = (cmd, args, opts = {}) => execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 64 << 20, ...opts })

// ── 签名证书 ─────────────────────────────────────
export function testKeystore(t) {
  const ks = join(SHIELD_DIR, 'keys', 'android-test.jks')
  if (!existsSync(ks)) {
    ensureDir(dirname(ks))
    run(t.keytool, ['-genkeypair', '-keystore', ks, '-storepass', 'shield-test', '-keypass', 'shield-test', '-alias', 'shield', '-keyalg', 'RSA', '-keysize', '2048', '-validity', '10000', '-dname', 'CN=SLB-Shield Test'])
  }
  return { ks, storePass: 'shield-test', alias: 'shield', keyPass: 'shield-test', test: true }
}

function certDer(t, k) {
  return execFileSync(t.keytool, ['-exportcert', '-keystore', k.ks, '-storepass', k.storePass, '-alias', k.alias])
}

// ── 清单 ─────────────────────────────────────────
/**
 * 组件防非授权调用（BK-074）：
 *  - 审计：列出对外暴露的界面 / 服务 / 广播 / ContentProvider（exported 或有 intent-filter 的旧默认），按用途分级
 *      启动入口、deeplink（BROWSABLE）、系统广播等「有意对外」的只记录；没有 intent-filter 却 exported、没有权限的 ContentProvider 视为内部组件暴露（高风险）
 *  - 防护（mode=auto）：给高风险组件与 include 列出的组件加 signature 级权限（系统强制：只有同一签名的应用能调用，其它应用调用被系统拒绝）
 *    mode=report（默认）只审计不改；exclude 列出的组件不处理
 */
function guardComponents(mf, pkg, G, F) {
  const mode = G.mode || 'report'
  const full = (n) => (n.startsWith('.') ? pkg + n : n.includes('.') ? n : `${pkg}.${n}`)
  const inc = new Set((G.include || []).map(full))
  const exc = new Set((G.exclude || []).map(full))
  const SYS = /android\.intent\.action\.(BOOT_COMPLETED|LOCKED_BOOT_COMPLETED|MY_PACKAGE_REPLACED|PACKAGE_\w+|TIMEZONE_CHANGED|TIME_SET|LOCALE_CHANGED|USER_PRESENT|ACTION_POWER_\w+)|com\.google\.firebase|com\.google\.android\.c2dm/
  const perm = `${pkg}.permission.SHIELD_INTERNAL`
  const rows = []
  const out = mf.replace(/<(activity-alias|activity|service|receiver|provider)\b([^>]*?)(\/>|>([\s\S]*?)<\/\1>)/g, (m, kind, attrs, tail, body = '') => {
    const name = full(/android:name="([^"]+)"/.exec(attrs)?.[1] || '')
    const ex = /android:exported="(true|false)"/.exec(attrs)?.[1]
    const filters = body.includes('<intent-filter')
    const exported = ex === 'true' || (ex === undefined && filters)
    const hasPerm = /android:(permission|readPermission|writePermission)="/.test(attrs)
    if (!exported || hasPerm && !inc.has(name)) {
      if (exported) rows.push({ kind, name, level: 'ok', why: '已有权限保护' })
      return m
    }
    const launcher = /android\.intent\.category\.LAUNCHER/.test(body)
    const browsable = /android\.intent\.category\.BROWSABLE/.test(body)
    const sys = SYS.test(body)
    const highRisk = !launcher && !browsable && !sys && (!filters || kind === 'provider')
    const why = launcher ? '启动入口' : browsable ? 'deeplink（可被浏览器 / 其它应用拉起，参数须校验）' : sys ? '系统广播 / 推送' : filters ? '有 intent-filter，对外开放' : '没有 intent-filter 却对外导出：疑似内部组件暴露'
    const guard = mode === 'auto' && !exc.has(name) && (inc.has(name) || highRisk)
    rows.push({ kind, name, level: guard ? 'guard' : highRisk ? 'high' : 'info', why: kind === 'provider' && !filters && !launcher ? '没有读写权限的 ContentProvider：其它应用可直接读写数据' : why })
    return guard ? m.replace(`<${kind}`, `<${kind} android:permission="${perm}"`) : m
  })
  const guarded = rows.filter((r) => r.level === 'guard')
  const high = rows.filter((r) => r.level === 'high')
  const pub = rows.filter((r) => r.level === 'info' || r.level === 'ok')
  let res = out
  if (guarded.length && !res.includes(`android:name="${perm}"`)) res = res.replace(/(<manifest\b[^>]*>)/, `$1\n    <permission android:name="${perm}" android:protectionLevel="signature"/>\n    <uses-permission android:name="${perm}"/>`)
  if (guarded.length) F.add('ok', 'components', `组件防非授权调用：${guarded.length} 个内部组件加了 signature 级权限（只有同签名应用可调用）：${guarded.map((r) => r.name.replace(pkg, '')).join('、')}`)
  if (high.length) F.add('warn', 'components', `${high.length} 个组件疑似内部组件却对外暴露（${high.map((r) => `${r.name.replace(pkg, '')}：${r.why}`).join('；')}）。可设 android.componentGuard.mode=auto 自动加 signature 级权限，或在源码里设 exported=false`)
  F.add('ok', 'components-audit', `对外暴露组件审计：共 ${rows.length} 个（${pub.map((r) => `${r.name.replace(pkg, '')}：${r.why}`).join('；') || '无其它'}）`)
  return res
}

function attr(tag, name) {
  const m = new RegExp(`\\s${name.replace(':', '\\:')}="([^"]*)"`).exec(tag)
  return m ? m[1] : null
}
function setAttr(tag, name, value) {
  const re = new RegExp(`\\s${name.replace(':', '\\:')}="[^"]*"`)
  if (value === null) return tag.replace(re, '')
  if (re.test(tag)) return tag.replace(re, ` ${name}="${value}"`)
  return tag.replace(/^<application/, `<application ${name}="${value}"`)
}
const fqcn = (pkg, n) => (!n ? '' : n.startsWith('.') ? pkg + n : n.includes('.') ? n : `${pkg}.${n}`)

// ── 壳源码生成：随机包名、随机种子、字符串加密 ─────────────────────
function javaUnescape(s) {
  return s.replace(/\\(u[0-9a-fA-F]{4}|.)/g, (m, c) => (c[0] === 'u' ? String.fromCharCode(parseInt(c.slice(1), 16)) : { n: '\n', t: '\t', r: '\r', '"': '"', "'": "'", '\\': '\\', 0: '\0' }[c] ?? c))
}
function encodeStr(s, seed) {
  const b = Buffer.from(s, 'utf8')
  for (let i = 0; i < b.length; i++) b[i] ^= seed[(i * 7 + 3) % seed.length]
  return b.toString('base64')
}
function genStub(dir, ctx) {
  for (const f of readdirSync(join(HERE, 'stub')).filter((x) => x.endsWith('.java'))) {
    let src = readFileSync(join(HERE, 'stub', f), 'utf8')
      .replaceAll('__PKG__', ctx.pkg)
      .replace('__SEED__', [...ctx.seed].map((b) => (b > 127 ? b - 256 : b)).join(','))
      .replace('"__CFG__"', JSON.stringify(ctx.cfgName))
      .replace('"__PAY__"', JSON.stringify(ctx.payName))
      .replace('"__IDX__"', JSON.stringify(ctx.idxName))
    if (f !== 'S.java') {
      // 字符串加密（A-04）：除注解参数外的字符串字面量 → S.d("…")
      src = src.replace(/(@\w+\()?"((?:[^"\\\n]|\\.)*)"/g, (m, ann, body) => (ann ? m : `S.d("${encodeStr(javaUnescape(body), ctx.seed)}")`))
    }
    const out = join(dir, 'src', ...ctx.pkg.split('.'), f)
    ensureDir(dirname(out))
    writeFileSync(out, src)
  }
}
function buildStub(t, work, ctx) {
  const dir = ensureDir(join(work, 'stub'))
  genStub(dir, ctx)
  const srcs = execFileSync('/usr/bin/find', [join(dir, 'src'), '-name', '*.java'], { encoding: 'utf8' }).trim().split('\n')
  ensureDir(join(dir, 'classes'))
  run(t.javac, ['-nowarn', '-Xlint:-options', '-source', '8', '-target', '8', '-encoding', 'UTF-8', '-bootclasspath', t.androidJar, '-d', join(dir, 'classes'), ...srcs])
  const classes = execFileSync('/usr/bin/find', [join(dir, 'classes'), '-name', '*.class'], { encoding: 'utf8' }).trim().split('\n')
  ensureDir(join(dir, 'dex'))
  // R8：除清单引用的两个入口类外全部改名、压缩；每次加固包名随机（A-13 多样性）
  const rules = join(dir, 'rules.pro')
  writeFileSync(
    rules,
    [`-keep class ${ctx.pkg}.A { *; }`, `-keep class ${ctx.pkg}.F { *; }`, `-keep class ${ctx.pkg}.B { *; }`, `-keep class ${ctx.pkg}.N { native <methods>; static boolean ok; static byte[] dk(); }`, `-keep class ${ctx.pkg}.B$* { *; }`, '-allowaccessmodification', '-overloadaggressively', `-repackageclasses '${ctx.pkg}'`, '-dontwarn **', '-dontnote **', ...r8DictionaryRules(dir)].join('\n')
  )
  try {
    run(t.java, ['-cp', t.d8jar, 'com.android.tools.r8.R8', '--release', '--min-api', '21', '--lib', t.androidJar, '--pg-conf', rules, '--output', join(dir, 'dex'), ...classes])
  } catch (e) {
    log.warn(`R8 不可用，退回 d8（壳不做名称混淆）：${String(e.stderr || e.message).slice(0, 120)}`)
    run(t.java, ['-cp', t.d8jar, 'com.android.tools.r8.D8', '--release', '--min-api', '21', '--lib', t.androidJar, '--output', join(dir, 'dex'), ...classes])
  }
  return readFileSync(join(dir, 'dex', 'classes.dex'))
}


// ── 全文件完整性清单：读 APK 中央目录（CRC32、大小），关键文件再算 SHA-256 ──
function zipEntries(buf) {
  let e = buf.length - 22
  while (e >= 0 && buf.readUInt32LE(e) !== 0x06054b50) e--
  if (e < 0) throw new Error('不是 ZIP 文件')
  const n = buf.readUInt16LE(e + 10)
  let p = buf.readUInt32LE(e + 16)
  const out = []
  for (let i = 0; i < n; i++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) throw new Error('ZIP 中央目录损坏')
    const method = buf.readUInt16LE(p + 10)
    const crc = buf.readUInt32LE(p + 16)
    const csize = buf.readUInt32LE(p + 20)
    const size = buf.readUInt32LE(p + 24)
    const nl = buf.readUInt16LE(p + 28)
    const xl = buf.readUInt16LE(p + 30)
    const cl = buf.readUInt16LE(p + 32)
    const lho = buf.readUInt32LE(p + 42)
    const name = buf.toString('utf8', p + 46, p + 46 + nl)
    out.push({ name, method, crc, csize, size, lho })
    p += 46 + nl + xl + cl
  }
  const data = (x) => {
    const s = x.lho + 30 + buf.readUInt16LE(x.lho + 26) + buf.readUInt16LE(x.lho + 28)
    const raw = buf.subarray(s, s + x.csize)
    return x.method === 0 ? raw : zlib.inflateRawSync(raw)
  }
  return { entries: out, data }
}
const DEEP = /^(AndroidManifest\.xml|classes\d*\.dex|resources\.arsc)$|^assets\/|^lib\/|\.(html?|js|json|xml|properties)$/i
export function integrityIndex(apkBuf, skip) {
  const { entries, data } = zipEntries(apkBuf)
  const idx = {}
  let deep = 0
  for (const x of entries) {
    if (x.name.startsWith('META-INF/') || x.name.endsWith('/') || skip.has(x.name)) continue
    const r = [x.crc, x.size]
    // 已经 GCM 认证过的密文（业务 DEX / SO 包）不再重复哈希，只比 CRC + 大小
    if (DEEP.test(x.name) && !skip.has('#gcm:' + x.name)) {
      r.push(sha256Buf(data(x)).toString('hex'))
      deep++
    }
    idx[x.name] = r
  }
  return { idx, files: Object.keys(idx).length, deep }
}

// ── 主流程 ───────────────────────────────────────
export async function hardenApk(input, policy, opts = {}) {
  const t0 = Date.now()
  const t = androidTools()
  const P = policy.android
  const F = new Findings()
  const key = opts.keystore || testKeystore(t)
  if (key.test) F.add('warn', 'codesign', '使用的是测试签名证书：正式发布请用 --ks 指定客户自己的签名证书（C-07）')
  const work = mkdtempSync(join(tmpdir(), 'shield-apk-'))
  const buildId = newBuildId(rand(2).toString('hex'))
  try {
    log.step(`安卓加固 ${basename(input)}  build=${buildId}`)
    const dec = join(work, 'dec')
    if (!zipEntries(readFileSync(input)).entries.some((x) => x.name === 'resources.arsc'))
      throw new Error('这个 APK 没有资源表（resources.arsc），apktool 无法回包。请在工程里加至少一个资源（如 res/values/strings.xml 的应用名）后重新打包')
    run(t.apktool, ['d', '-s', '-f', '-o', dec, input])
    log.ok('apktool 解包（DEX 保持原样）')

    // 清单
    const mfFile = join(dec, 'AndroidManifest.xml')
    let mf = readFileSync(mfFile, 'utf8')
    const pkg = /<manifest[^>]*\spackage="([^"]+)"/.exec(mf)?.[1]
    const appTag = /<application\b[^>]*>/.exec(mf)?.[0] || (mf = mf.replace('</manifest>', '<application></application></manifest>'), '<application>')
    // 清单里写的是系统默认 Application（Flutter 模板 ${applicationName} 的默认值）：等同没有自定义 Application
    const origApp = ((n) => (n === 'android.app.Application' ? null : n))(fqcn(pkg, attr(appTag, 'android:name')))
    const origFactory = fqcn(pkg, attr(appTag, 'android:appComponentFactory'))
    if (attr(appTag, 'android:debuggable') === 'true') F.add('warn', 'debuggable', '原包为可调试版本（android:debuggable=true），已在加固包中关闭（C-11）')
    const yml = readFileSync(join(dec, 'apktool.yml'), 'utf8')
    const minSdk = +(/minSdkVersion:\s*'?(\d+)/.exec(yml)?.[1] || 21)
    log.ok(`包名 ${pkg}  Application=${origApp || '（默认）'}  组件工厂=${origFactory || '（无）'}  minSdk=${minSdk}`)
    // 纯原生模式（GM-079，android.dexShell = false）：业务 DEX 不整体加密（字符串加密 / 虚拟化 / 平坦化照常），系统多 DEX 直接加载，
    // 没有启动解密开销、渠道打包工具能识别 DEX；保护靠原生核心、SO 加壳、资源 / 脚本加密、运行时检测与全文件完整性校验。需要 minSdk ≥ 21
    const noShell = P.dexShell === false && minSdk >= 21
    if (P.dexShell === false && !noShell) F.add('warn', 'dex-shell', `纯原生模式需要 minSdk ≥ 21（当前 ${minSdk}，Android 4.x 没有系统多 DEX），本次仍整体加密 DEX`)

    // 内嵌 H5（混合应用 assets/www 等）：JS 混淆 + 资源加密（包内只有密文）；android.h5.enable / encrypt 可关
    await (await import('./h5.mjs')).hardenEmbeddedH5(join(dec, 'assets'), policy, F)

    // 原 DEX：扫描敏感字符串（H-13），再整体加密
    const dexNames = readdirSync(dec).filter((f) => /^classes\d*\.dex$/.test(f)).sort((a, b) => (+a.replace(/\D/g, '') || 1) - (+b.replace(/\D/g, '') || 1))
    if (!dexNames.length) throw new Error('APK 里没有 classes.dex')
    const dexes = dexNames.map((f) => readFileSync(join(dec, f)))
    const secretRe = (policy.scan.secretPatterns || []).map((p) => new RegExp(p))
    const risky = new Set()
    for (const d of dexes)
      for (const s of dexStrings(d)) {
        if (secretRe.some((r) => r.test(s))) risky.add(`疑似密钥：${s.slice(0, 40)}`)
        else if (/^http:\/\/(?!localhost|127\.|schemas\.|www\.w3\.org|ns\.adobe|xml\.org|java\.sun|apache\.org)/i.test(s)) risky.add(`明文 HTTP 地址：${s.slice(0, 60)}`)
        else if (/(password|secret|aes_?key|private_?key)\s*[:=]\s*\S{6,}/i.test(s)) risky.add(`疑似硬编码口令：${s.slice(0, 40)}`)
      }
    for (const r of [...risky].slice(0, 30)) F.add('warn', 'dex-strings', `原 DEX ${r}（加固后已加密，但建议从源码中移除）`)
    if (risky.size > 30) F.add('warn', 'dex-strings', `……共 ${risky.size} 条`)

    // 自带 SQLite 的应用（androidx 内置驱动、SQLCipher、WCDB、Realm 等）：数据库不经系统 SQLite，「SQLite 落盘加密」接管的是系统 SQLite 的文件层，
    // 两边混用会把应用自己写的明文库当旧库转成密文，应用自带的 SQLite 再打开就报 file is not a database（NewPipe 实测）——检测到即自动关闭 SQLite 加密
    const bundledDb = []
    {
      const soAll = existsSync(join(dec, 'lib')) ? readdirSync(join(dec, 'lib')).flatMap((a) => (statSync(join(dec, 'lib', a)).isDirectory() ? readdirSync(join(dec, 'lib', a)) : [])) : []
      for (const so of new Set(soAll)) if (/^lib(sqliteJni|sqlcipher|sqlcipher_android|database_sqlcipher|wcdb|WCDB|realm-jni|realm|sqlite3?|sqlite3x|objectbox-jni)\.so$/i.test(so)) bundledDb.push(so)
      const marks = [['Landroidx/sqlite/driver/bundled/', 'androidx 内置 SQLite 驱动'], ['Lnet/zetetic/database/sqlcipher/', 'SQLCipher'], ['Lnet/sqlcipher/', 'SQLCipher'], ['Lcom/tencent/wcdb/', 'WCDB'], ['Lio/realm/', 'Realm'], ['Lio/objectbox/', 'ObjectBox']]
      for (const [m, n] of marks) if (dexes.some((d) => d.includes(m))) bundledDb.push(n)
    }
    const dbEnc = !!P.dataEncrypt && P.dataEncrypt.sqlite !== false
    if (dbEnc && bundledDb.length) F.add('warn', 'sqlite', `应用自带 SQLite（${[...new Set(bundledDb)].join('、')}）：数据库不经系统 SQLite，已自动关闭「SQLite 落盘加密」（否则应用自带的 SQLite 读不了被转换的库）；需要加密请在应用内使用 SQLCipher / WCDB 自带的加密。SharedPreferences 加密不受影响`)

    // 隐私合规检测（加固前、对原 DEX）：个人信息接口、启动即收集、超范围权限、第三方 SDK、明文流量、隐私政策文案
    if (policy.privacy !== false) {
      const { androidPrivacyScan } = await import('./privacy.mjs')
      const resFiles = []
      const resDir = join(dec, 'res')
      if (existsSync(resDir)) for (const d of readdirSync(resDir).filter((x) => /^(xml|values(-zh.*)?)$/.test(x))) for (const f of readdirSync(join(resDir, d)).filter((x) => x.endsWith('.xml'))) resFiles.push({ path: `res/${d}/${f}`, text: readFileSync(join(resDir, d, f), 'utf8') })
      const soNames = existsSync(join(dec, 'lib')) ? readdirSync(join(dec, 'lib')).flatMap((a) => (statSync(join(dec, 'lib', a)).isDirectory() ? readdirSync(join(dec, 'lib', a)) : [])) : []
      const targetSdk = +(/targetSdkVersion:\s*'?(\d+)/.exec(yml)?.[1] || 0)
      for (const x of androidPrivacyScan({ name: basename(input), manifest: mf, dexes, resFiles, soNames: [...new Set(soNames)], targetSdk })) F.add(x.level === 'error' ? 'warn' : x.level, x.id, `合规：${x.msg}`)
    }

    // DEX 字符串加密：业务代码的字符串常量改为「密文 + 解密调用」（dump 出 DEX 也看不到原文）
    let dexStats = null
    let assetsReport = null
    let helperApp = null
    const ctx = {
      pkg: `${String.fromCharCode(97 + (rand(1)[0] % 26))}${rand(3).toString('hex')}.${String.fromCharCode(97 + (rand(1)[0] % 26))}${rand(2).toString('hex')}`,
      seed: rand(32),
      cfgName: `${rand(6).toString('hex')}.dat`,
      payName: `${rand(6).toString('hex')}.bin`,
      idxName: `${rand(6).toString('hex')}.idx`
    }
    const spEncrypt = P.dataEncrypt?.sharedPreferences !== false && !!P.dataEncrypt
    // 原生核心能否启用要提前知道：代码虚拟化依赖它（解释器在原生核心里）
    const libAbis = existsSync(join(dec, 'lib')) ? readdirSync(join(dec, 'lib')).filter((a) => statSync(join(dec, 'lib', a)).isDirectory()) : []
    const unknownAbis = libAbis.filter((a) => !ABIS[a])
    const nativeOk = P.native !== false && !unknownAbis.length && nativeAvailable()
    const j2cOn = !!P.java2c && P.java2c.enabled !== false && ((P.java2c.include || []).length > 0 || P.java2c.auto)
    // 资产识别（policy.assets）：mode = report（默认，只列清单与建议）/ apply（核心→代码虚拟化或 Java2C，重要→平坦化）/ off
    const AS = policy.assets || {}
    const assetsOn = (AS.mode || 'report') !== 'off'
    const assetsApply = AS.mode === 'apply'
    const vmpOn = (!!P.vmp && P.vmp.enabled !== false && ((P.vmp.include || []).length > 0 || P.vmp.auto)) || j2cOn || (assetsApply && nativeOk)
    if (vmpOn && !nativeOk) F.add('warn', 'vmp', EDITION === 'oss' ? `代码虚拟化 / Java2C：${COMMERCIAL_MSG}` : '代码虚拟化需要原生核心（本机 clang / lld 且应用 ABI 受支持），本次未启用')
    const perm = makePerm()
    let vmOut = null
    const userCff = !!P.cff && P.cff.enabled !== false
    const cffOn = userCff || assetsApply
    // React Native 包（index.android.bundle 等，JS 或 Hermes 字节码）：加密需要原生核心在运行时接管读包
    const { findRnBundles } = await import('./rn.mjs')
    const rnBundles = P.rn?.encrypt !== false ? findRnBundles(join(dec, 'assets')) : []
    const rnOn = rnBundles.length > 0 && nativeOk
    // Unity：IL2CPP 元数据加密（需要原生核心）；Mono 后端只提示
    const { detectUnity, metaKeys, sealMetadata, metadataSupported, assetCandidates, monoCandidates, assetKeys, subKey, uaXor, hotKeyFor } = await import('./unity.mjs')
    const unity = detectUnity(dec)
    const unityVerOk = metadataSupported(unity?.version) || P.unity?.forceMetadata === true
    const unityOn = !!unity?.il2cpp && P.unity?.encryptMetadata !== false && nativeOk && unityVerOk
    // 资源加密（data.unity3d / AssetBundle / .resS 等）：同样需要原生核心；已实测版本同元数据（2021 及以前），更新版本需 forceAssets
    const uaVerOk = metadataSupported(unity?.version) || P.unity?.forceAssets === true
    const uaOn = !!unity && P.unity?.encryptAssets !== false && nativeOk && uaVerOk
    if (unity && P.unity?.encryptAssets !== false && !uaVerOk) F.add('warn', 'unity', `Unity ${unity.version ? unity.version.text : '（版本未识别）'}：这一版尚未实测资源加密（已实测 Unity 2019.2、2021.3），默认不加密 data.unity3d / AssetBundle；确认后可设 android.unity.forceAssets 开启，务必实测加固版能进游戏`)
    // Mono 业务程序集加密（默认关：Mono 只有 32 位，未在设备上实测）：并入资源加密，同一套按偏移解密
    const monoOn = !!unity?.mono && P.unity?.encryptMono === true && nativeOk && uaVerOk
    // Mono 代码虚拟化（GM-024，默认关）：业务程序集里选中方法的 IL 换成随机编码的虚拟指令（加密存放）+ 程序集内解释器；先于程序集加密
    const MV = P.unity?.monoVmp || {}
    if (unity?.mono && (MV.include?.length || MV.auto)) {
      try {
        const { virtualizeAssembly } = await import('./monovmp.mjs')
        for (const { rel } of monoCandidates(dec, P.unity?.monoAssemblies)) {
          const f = join(dec, ...rel.split('/'))
          const r = await virtualizeAssembly(f, { include: MV.include || [], auto: !!MV.auto, max: MV.maxMethods || 300, search: [dirname(f)] })
          if (r.virtualized.length) F.add('ok', 'unity', `Unity Mono 代码虚拟化：${basename(rel)} 里 ${r.virtualized.length} 个方法（${r.virtualized.slice(0, 4).map((x) => x.split('::').pop()).join('、')}${r.virtualized.length > 4 ? ' 等' : ''}）的 IL 换成本次随机编码的虚拟指令（加密存放，${(r.blob / 1024).toFixed(1)} KB），dnSpy / ILSpy 里只能看到调用解释器的桩；解释器克隆进同一程序集（类名随机），不新增 DLL`)
          else F.add('warn', 'unity', `Unity Mono 代码虚拟化：${basename(rel)} 没有可虚拟化的方法${r.skipped.length ? `（跳过 ${r.skipped.length} 个：${r.skipped.slice(0, 3).join('；')}）` : '（检查 android.unity.monoVmp.include）'}`)
          if (r.virtualized.length && r.skipped.length) F.add('warn', 'unity', `Unity Mono 代码虚拟化跳过 ${r.skipped.length} 个方法：${r.skipped.slice(0, 5).join('；')}${r.skipped.length > 5 ? ' 等' : ''}`)
        }
        F.add('warn', 'unity', 'Unity Mono 代码虚拟化的限制：① 虚拟化的方法经反射执行调用，比原方法慢很多，只用于核心算法，不要选每帧调用的方法；② Mono 后端只有 32 位，本功能在桌面 Mono / .NET 上验证、未在设备上运行，发布前务必在 32 位真机上实测')
      } catch (e) {
        F.add('warn', 'unity', `Unity Mono 代码虚拟化未做：${e.message}`)
      }
    }
    // Unreal Engine PAK / IoStore 加密（默认关：没有真实 UE 样本，只在仿 UE 读法的演示应用上实测）：并入资源加密，同一套按偏移解密
    const { detectUnreal, pakCandidates } = await import('./unreal.mjs')
    const unreal = detectUnreal(dec)
    const UE = P.unreal || {}
    const ueList = unreal && UE.encryptPak === true ? pakCandidates(dec, UE.exclude || []) : []
    const ueOn = ueList.length > 0 && nativeOk
    if (unreal) {
      const name = `Unreal Engine ${unreal.version ? unreal.version.text : unreal.major}（${unreal.lib}）`
      if (UE.encryptPak !== true) F.add('warn', 'unreal', `${name}：游戏数据（PAK / IoStore）未加密，UnrealPakViewer / FModel 等可直接导出模型、贴图、蓝图。可开启 android.unreal.encryptPak 加密 APK 内的 PAK（${unreal.obbInApk ? '本包数据在 assets/main.obb.png 里，可以加密' : '本包 assets 里没有 main.obb.png，数据多半在外部 OBB，需在 UE 里勾选 Package game data inside .apk 才能加密'}）；该功能未在真实 UE 游戏上实测，务必先实测进游戏`)
      else if (!ueList.length) F.add('warn', 'unreal', `${name}：APK 里没有找到 PAK（assets/main.obb.png、*.pak / *.utoc / *.ucas）。游戏数据在外部 OBB（/sdcard/Android/obb）或 Play Asset Delivery 资源包里时不在加密范围：请在 UE 项目设置里勾选 Package game data inside .apk`)
      else if (!nativeOk) F.add('warn', 'unreal', `${name}：PAK 加密需要原生核心（${EDITION === 'oss' ? COMMERCIAL_MSG : '本机 clang / lld 且应用 ABI 受支持'}），本次未加密`)
    }
    // 外部 OBB 加密（GM-080）：--obb / android.obb.files 指定的 OBB 原地加密（大小不变），输出到 <输出名>-obb/；运行时原生核心按文件内偏移解密
    const { parseObbName, sealObb, obbOutDir, ensureObbDir } = await import('./obb.mjs')
    const obbFiles = opts.aab ? [] : (P.obb?.files || []).filter((f) => {
      if (!existsSync(f)) { F.add('error', 'obb', `OBB 文件不存在：${f}`); return false }
      const nm = parseObbName(f)
      if (!nm) { F.add('error', 'obb', `OBB 文件名不符合 main|patch.<版本号>.<包名>.obb：${basename(f)}（系统按文件名找 OBB，改名后应用读不到）`); return false }
      if (nm.pkg !== pkg) F.add('warn', 'obb', `OBB ${basename(f)} 的包名（${nm.pkg}）与应用包名（${pkg}）不同：系统只把 /Android/obb/${pkg}/ 下的文件交给本应用`)
      return true
    })
    const obOn = obbFiles.length > 0 && nativeOk
    if (obbFiles.length && !nativeOk) F.add('warn', 'obb', `OBB 加密需要原生核心（${EDITION === 'oss' ? COMMERCIAL_MSG : '本机 clang / lld 且应用 ABI 受支持'}），本次未加密`)
    if (!obbFiles.length && unreal && !unreal.obbInApk && UE.encryptPak === true) F.add('warn', 'unreal', '本包的游戏数据多半在外部 OBB：加固时用 --obb main.<版本号>.<包名>.obb 一并加密（android.obb.files）')
    const unityHook = unityOn || uaOn || monoOn || ueOn || obOn
    // 脚本 / 资源加密（Cocos JS / jsc / Lua、内嵌 Lua 的原生游戏……）：应用库经 AAssetManager 读 assets 时原生核心按位置解密
    const { detectEngine, nativeAssetReaders, assetEncCandidates, aeKey, sealAsset } = await import('./assetenc.mjs')
    const AE = P.assetEncrypt || {}
    const aeEngine = detectEngine(dec)
    const aeReaders = AE.enable === false ? [] : nativeAssetReaders(dec)
    const aeList = AE.enable === false ? [] : assetEncCandidates(dec, { include: AE.include || [], exclude: AE.exclude || [], engine: aeEngine.name, skip: rnBundles.map((b) => `assets/${b.name}`) })
    const aeOn = nativeOk && aeList.length > 0 && aeReaders.length > 0
    if (aeList.length && !aeReaders.length && AE.enable !== false) F.add('warn', 'asset-enc', `assets 里有 ${aeList.length} 个脚本（${aeList.slice(0, 3).join('、')}${aeList.length > 3 ? ' 等' : ''}），但没有原生库经 AAssetManager 读取它们（可能由 Java / WebView 读取），未加密`)
    if (aeList.length && aeReaders.length && !nativeOk) F.add('warn', 'asset-enc', `脚本 / 资源加密需要原生核心（${EDITION === 'oss' ? COMMERCIAL_MSG : '本机 clang / lld 且应用 ABI 受支持'}），本次未加密 ${aeList.length} 个文件`)
    if (unity?.il2cpp && P.unity?.encryptMetadata !== false && !unityVerOk) F.add('warn', 'unity', `Unity ${unity.version ? unity.version.text : '（版本未识别）'} IL2CPP：这一版尚未实测元数据加密（已实测 Unity 2019.2、2021.3），默认不加密；确认这一版的 libil2cpp 按文件路径读元数据（自行实测加固版能进游戏）后，可设 android.unity.forceMetadata 开启；libil2cpp.so / libunity.so 照常随 SO 代码加壳加密`)
    if (unity?.il2cpp && !nativeOk && P.unity?.encryptMetadata !== false) F.add('warn', 'unity', `Unity IL2CPP 元数据（global-metadata.dat）未加密：需要原生核心（${EDITION === 'oss' ? COMMERCIAL_MSG : '本机 clang / lld 且应用 ABI 受支持'}）`)
    if (unity?.mono && P.unity?.encryptMono !== true) F.add('warn', 'unity', 'Unity Mono 后端：C# 代码在 Assembly-CSharp.dll（.NET IL），dnSpy 等可直接反编译；建议在 Unity 里改用 IL2CPP 后端再用本工具加密元数据，或开启 android.unity.encryptMono 加密程序集（未在设备上实测，务必先实测进游戏）')
    if (monoOn === false && unity?.mono && P.unity?.encryptMono === true) F.add('warn', 'unity', `Unity Mono 程序集未加密：${!nativeOk ? '需要原生核心' : `Unity ${unity.version ? unity.version.text : '（版本未识别）'} 尚未在实测范围内（可设 android.unity.forceAssets 开启）`}`)
    if (rnBundles.length && !nativeOk) F.add('warn', 'rn', `React Native 包（${rnBundles.map((b) => b.name).join('、')}）未加密：需要原生核心（${EDITION === 'oss' ? COMMERCIAL_MSG : '本机 clang / lld 且应用 ABI 受支持'}）`)
    if (P.stringEncrypt !== false || P.stripLogs || spEncrypt || P.detections.mockLocation || (vmpOn && nativeOk) || cffOn || rnOn || assetsOn || unityHook || aeOn) {
      const r = encryptDexStrings(t, input, work, { exclude: P.stringExclude || [], encrypt: P.stringEncrypt !== false, stripLogs: P.stripLogs, spEncrypt, spSkip: P.dataEncrypt?.skip || [], spDefault: spEncrypt && !!P.dataEncrypt?.defaultPrefs, spUnity: spEncrypt && !!unity && P.dataEncrypt?.unityPrefs !== false, origApp, mockLocation: (P.detections.mockLocation?.action || 'ignore') !== 'ignore', stub: `${ctx.pkg}.A`, rn: rnOn ? `L${ctx.pkg.replace(/\./g, '/')}/A;` : null, unity: unityHook ? `L${ctx.pkg.replace(/\./g, '/')}/A;` : null, unityPkgs: obOn ? [''] : ueOn ? ['com/unity3d/', 'com/epicgames/'] : ['com/unity3d/'], ae: aeOn ? `L${ctx.pkg.replace(/\./g, '/')}/A;` : null, cff: cffOn ? P.cff || {} : null, assets: assetsOn ? { mode: assetsApply ? 'apply' : 'report', core: AS.core === 'java2c' ? 'java2c' : 'vmp', maxCore: AS.maxCore, exclude: AS.exclude || [], cffOnly: !userCff } : null, vmp: vmpOn && nativeOk ? { include: P.vmp?.include || [], auto: !!P.vmp?.auto, maxMethods: P.vmp?.maxMethods, perm, java2c: j2cOn ? { include: P.java2c.include || [], auto: !!P.java2c.auto } : null } : null })
      dexes.splice(0, dexes.length, ...r.dexes)
      dexStats = r.stats
      vmOut = r.vm
      if (r.app) helperApp = r.app
      if (r.stats.assets) {
        const { assetsSummary } = await import('./assets.mjs')
        const sm = assetsSummary(r.stats.assets)
        assetsReport = { mode: assetsApply ? 'apply' : 'report', ...sm, applied: r.stats.assetsApplied || null }
        F.add('ok', 'assets', `资产识别（按代码行为分级）：核心 ${sm.counts.core} 个方法、重要 ${sm.counts.important} 个、基础 ${sm.counts.basic} 个${sm.core.length ? `；核心：${sm.core.slice(0, 6).join('；')}${sm.counts.core > 6 ? ' 等' : ''}` : ''}`)
        if (assetsApply) {
          const ap = r.stats.assetsApplied
          F.add('ok', 'assets', `按资产分级加固：核心 ${ap.core} 个方法${ap.vm ? `并入${ap.java2c ? ' Java2C' : '代码虚拟化'}` : '做控制流平坦化（没有原生核心，不能虚拟化）'}，重要 ${ap.important} 个方法做控制流平坦化，基础代码做字符串加密与完整性保护`)
        } else if (sm.counts.core) F.add('warn', 'assets', `发现 ${sm.counts.core} 个核心资产方法（加解密、签名、密钥常量等）只做了基础保护：策略 assets.mode = "apply" 自动按级别加固（核心→代码虚拟化，重要→控制流平坦化），或把它们加入 android.vmp.include`)
      }
      if (r.stats.integrity) F.add(policy.integrityToken?.enable && policy.server?.url ? 'ok' : 'warn', 'token', policy.integrityToken?.enable && policy.server?.url ? '应用完整性令牌：业务代码引用了 com.slbshield.Integrity，已换成真实实现；运行时向风控服务器申领令牌（核对安装包、吊销、风险等级、平台设备证明），每个请求带令牌 + 请求签名，业务后台 / WAF 验证后才放行' : '业务代码引用了 com.slbshield.Integrity，但没有开启完整性令牌（integrityToken.enable）或没配风控服务器（server.url）：Integrity.headers() 返回空表')
      if (r.stats.spUnity) F.add('ok', 'unity-prefs', `Unity PlayerPrefs 加密（GM-074）：libunity 经 JNI 直接打开的 ${pkg}.v2.playerprefs 同样加密（本应用 ${r.stats.spDef} 个 Context 子类注入 getSharedPreferences 覆盖${r.app ? '、补充 Application 子类' : ''}）；老版本的明文存档首次读取时转成密文，升级后照常读出`)
      if (r.stats.spDef !== undefined && P.dataEncrypt?.defaultPrefs) F.add('ok', 'spdef', `默认配置文件加密（F2）：本应用 ${r.stats.spDef} 个 Context 子类注入 getSharedPreferences 覆盖${r.app ? '、补充 Application 子类' : ''}，系统 / androidx 设置界面经 Context 读写时同样加密；旧明文条目照常读出、写入时转密文`)
      if (r.stats.cff) F.add('ok', 'cff', `控制流平坦化（BK-007）：${r.stats.cff} 个方法切成 ${r.stats.cffBlocks} 个代码块打乱顺序，块间经状态寄存器 + sparse-switch 分发跳转（寄存器活跃性 + 流敏感类型推导，只在各存活寄存器类型可确定且一致处切块，保证通过 ART 校验）`)
      if (vmOut && r.stats.java2c) F.add('ok', 'java2c', `Java2C（BK-005）：${r.stats.java2c} 个方法转成 C 代码编进原生核心（每个 ABI 编译为机器码），安装包里不再有这些方法的字节码，DEX 中只剩调用桩`)
      if (vmOut && r.stats.vmp - (r.stats.java2c || 0) > 0) F.add('ok', 'vmp', `代码虚拟化（BK-004）：${r.stats.vmp - (r.stats.java2c || 0)} 个方法的 DEX 指令转成本次加固随机编码的虚拟指令，DEX 中只剩调用解释器的桩；字节码在内存中加密，执行时才解密${vmOut.reasons.length ? `；${vmOut.reasons.length} 个指定方法含不支持的结构未虚拟化` : ''}`)
      else if (vmpOn && nativeOk) F.add('warn', 'vmp', `代码虚拟化：没有可虚拟化的方法${r.stats.vmp === 0 && (P.vmp.include || []).length ? '（指定的方法不存在或含 try/catch、构造函数等不支持的结构）' : ''}`)
    }

    const cert = certDer(t, key)
    const certHash = sha256Buf(cert)
    // 密文格式：[个数][各 DEX 长度…][分块数] + 分块 [长度][iv|tag|密文]。先压缩再加密（密文无法再被 zip 压缩，
    // 不先压缩包体会明显变大）；每块 1MB 独立 GCM，运行时流式解密，内存峰值低
    const u32 = (n) => {
      const b = Buffer.alloc(4)
      b.writeUInt32LE(n)
      return b
    }
    // 原生核心（默认开启）：业务 DEX 密钥 DK 随机生成，按 ABI 包装：W = DK ⊕ HKDF(sha256(种子) ⊕ 内嵌秘密 ⊕ 原生库代码段哈希, 证书, v2)
    let nat = null
    if (P.native !== false) {
      const unknown = unknownAbis
      if (unknown.length) F.add('warn', 'native', `应用含原生核心不支持的 ABI（${unknown.join('、')}），原生核心不启用，密钥退回 Java 层派生`)
      else if (!nativeAvailable()) F.add('warn', 'native', EDITION === 'oss' ? `原生防护核心（含代码虚拟化、Java2C、函数抽取、防内存 dump）：${COMMERCIAL_MSG}；本次业务 DEX 密钥在 Java 层派生` : '本机没有 clang / lld，原生核心不启用，密钥退回 Java 层派生')
      else {
        const abis = libAbis.length ? libAbis : ['arm64-v8a', 'armeabi-v7a', 'x86_64', 'x86']
        const libName = `lib${rand(4).toString('hex')}.so`
        const b = buildAndroidNative({ abis, cls: `${ctx.pkg.replace(/\./g, '/')}/N`, work, libName, perm, j2c: vmOut?.j2c?.length ? (await import('./vmp.mjs')).java2cSource(readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'native', 'vm.inc'), 'utf8'), vmOut.j2c) : '' })
        const act = (n) => ['block', 'exit'].includes(P.detections[n]?.action)
        const mode = (act('debugger') ? 1 : 0) | (act('injection') ? 6 : 0) | (act('hook') ? 8 : 0)
        const DK = rand(32)
        const nk = {}
        for (const [abi, l] of Object.entries(b.libs)) {
          const sh = sha256Buf(ctx.seed)
          const ikm = Buffer.alloc(32)
          for (let i = 0; i < 32; i++) ikm[i] = sh[i] ^ b.ns[i] ^ l.text[i]
          const d = hkdf(ikm, certHash, 'slb-android/v2')
          nk[abi] = Buffer.from(DK.map((x, i) => x ^ d[i])).toString('hex')
        }
        nat = { DK, nk, libName, mode, libs: b.libs, abis, cff: b.cff }
      }
    }
    if (vmOut && !nat) throw new Error('代码虚拟化需要原生核心，但原生核心构建失败')
    const dk = nat ? nat.DK : hkdf(sha256Buf(ctx.seed), certHash, 'slb-android/v1')
    // DEX 函数抽取（BK-003）：方法指令抽出另存（压缩 + 加密），DEX 里清零；需要原生核心在运行时回填
    let fx = null
    if (nat && P.extract !== false && !noShell) {
      const r = extractAll(dexes)
      dexes.splice(0, dexes.length, ...r.dexes)
      const name = `${rand(6).toString('hex')}.bin`
      fx = { name, data: aesGcmEncrypt(dk, zlib.deflateRawSync(r.table, { level: 9 }), name), methods: r.methods, bytes: r.bytes }
      F.add('ok', 'extract', `函数抽取：${r.methods} 个方法的指令（${(r.bytes / 1024).toFixed(0)} KB）从 DEX 中抽出另存，内存中的 DEX 只有空方法；Android 10+ arm64 在类加载时才回填（hook ART LoadMethod），其他情况加载前一次回填`)
    }
    // React Native 包加密：压缩 + 加密（与业务 DEX 同一把密钥），原文件删除；运行时由壳解密、原生核心从内存供给 RN
    const rnMap = {}
    const rnBlobs = []
    if (rnBundles.length && nativeOk) {
      if (!nat) F.add('warn', 'rn', 'React Native 包未加密：原生核心构建失败')
      else if (!dexStats?.rn) F.add('warn', 'rn', 'React Native 包未加密：业务代码里没找到 RN 读包调用（jniLoadScriptFromAssets / loadJSBundleFromAssets），可能是 RN 版本过旧或包从网络 / 文件加载（如热更新）')
      else {
        for (const b of rnBundles) {
          const name = `${rand(6).toString('hex')}.bin`
          rnBlobs.push({ name, data: aesGcmEncrypt(dk, zlib.deflateRawSync(readFileSync(join(dec, 'assets', b.name)), { level: 9 }), name) })
          rmSync(join(dec, 'assets', b.name))
          rnMap[b.name] = name
        }
        F.add('ok', 'rn', `React Native 包加密：${rnBundles.map((b) => `${b.name}（${b.kind === 'hermes' ? 'Hermes 字节码' : 'JS'}，${(b.size / 1024).toFixed(0)} KB）`).join('、')} 压缩加密后换名存放，原文件已删除（密钥绑定签名证书与原生核心）；运行时在内存里解密，原生核心接管 RN 读包（${dexStats.rn} 处读包调用），明文不落盘`)
        if (rnBundles.some((b) => b.kind === 'js')) F.add('warn', 'rn', 'React Native 包是 JS 文本（未启用 Hermes）：运行时解密后在内存里是明文 JS；建议启用 Hermes（字节码）或在打包前用 Metro 混淆插件混淆业务代码')
      }
    }
    // Unity IL2CPP 元数据：原地换成密文（运行时原生核心在内存里解密）
    let unityDone = false
    // 资源加密：条目原地加密，记下随机数（运行时按条目名找数据起点），回包时这些条目不压缩
    const uaMap = {}
    const uaNoCompress = []
    let uaHot = ''
    if ((uaOn || monoOn || ueOn) && nat && dexStats?.unity) {
      // 热更新密钥（每个应用固定）：随加密配置下发，运行时打开 'SLBA1' 热更新资源时用
      if (uaOn && P.unity?.hotAssets !== false) {
        const hk = hotKeyFor(pkg, P.unity?.hotKey || '')
        uaHot = hk.key.toString('hex')
        F.add('ok', 'unity', `Unity 热更新资源：用 shield unity-seal --pkg ${pkg} <资源包…> 加密后下发（游戏用 AssetBundle.LoadFromFile 等读取本地文件时自动校验解密进内存，明文不落盘）；热更新密钥${hk.file ? `在 ${hk.file}，请与工程一起离线备份` : '取自策略 android.unity.hotKey'}`)
      }
      const { ek } = assetKeys(dk)
      const list = uaOn ? assetCandidates(dec, P.unity?.assetsExclude || []) : []
      const monoList = monoOn ? monoCandidates(dec, P.unity?.monoAssemblies) : []
      let bytes = 0
      for (const { rel } of list) {
        const f = join(dec, ...rel.split('/'))
        const nonce = rand(16)
        writeFileSync(f, uaXor(subKey(ek, nonce), readFileSync(f), 0))
        uaMap[rel] = nonce.toString('hex')
        uaNoCompress.push(rel)
        bytes += statSync(f).size
      }
      if (list.length) {
        const bundles = list.filter((x) => !x.rel.startsWith('assets/bin/Data/')).length
        F.add('ok', 'unity', `Unity 资源加密：${list.length} 个文件（${(bytes / 1048576).toFixed(1)} MB）原地加密——data.unity3d / 序列化资源 / .resource / .resS${bundles ? `、${bundles} 个 AssetBundle（StreamingAssets / Addressables）` : ''}，AssetStudio / UABE 等导不出模型、贴图、音频、场景；运行时 Unity 按偏移读取时原生核心逐段解密（不落盘、不占额外内存）。热更新资源包可用 shield unity-seal 加密后下发`)
      }
      // Mono 业务程序集：与资源同一套按条目偏移的密钥流；加密后立即解回比对（自检）
      let monoBytes = 0
      for (const { rel } of monoList) {
        const f = join(dec, ...rel.split('/'))
        const plain = readFileSync(f)
        const nonce = rand(16)
        const kp = subKey(ek, nonce)
        const ct = uaXor(kp, plain, 0)
        if (ct.toString('latin1', 0, 2) === 'MZ' || !uaXor(kp, ct, 0).equals(plain)) throw new Error(`Mono 程序集加密自检失败：${rel}`)
        writeFileSync(f, ct)
        uaMap[rel] = nonce.toString('hex')
        uaNoCompress.push(rel)
        monoBytes += plain.length
      }
      // Unreal PAK / IoStore / APK 内 OBB：同一套按条目偏移的密钥流；加密后立即解回比对（自检）
      let ueBytes = 0
      for (const { rel } of ueOn ? ueList : []) {
        const f = join(dec, ...rel.split('/'))
        const plain = readFileSync(f)
        const nonce = rand(16)
        const kp = subKey(ek, nonce)
        const ct = uaXor(kp, plain, 0)
        if (!uaXor(kp, ct, 0).equals(plain)) throw new Error(`Unreal PAK 加密自检失败：${rel}`)
        writeFileSync(f, ct)
        uaMap[rel] = nonce.toString('hex')
        uaNoCompress.push(rel)
        ueBytes += plain.length
      }
      if (ueOn && ueList.length) {
        F.add('ok', 'unreal', `Unreal Engine PAK 加密：${ueList.length} 个文件（${ueList.slice(0, 4).map((x) => x.rel.replace(/^assets\//, '')).join('、')}${ueList.length > 4 ? ' 等' : ''}，${(ueBytes / 1048576).toFixed(1)} MB）原地加密、不压缩存放，UnrealPakViewer / FModel / umodel 解包拿到的是密文；运行时 ${unreal.lib} 经 open / AAsset_openFileDescriptor 打开 APK、按偏移 read / pread / mmap 时原生核心逐段解密（不落盘）`)
        F.add('warn', 'unreal', 'Unreal PAK 加密的限制：① 只覆盖 APK 内的数据（assets/main.obb.png、*.pak），外部 OBB / Play Asset Delivery 资源包不在范围；② 本功能只在仿 UE 读法的演示应用上实测（AAsset_openFileDescriptor64 + pread、open + pread、lseek + read、mmap），未在真实 UE 游戏上运行，发布前务必实测进游戏；③ 可与 UE 自带的 PAK 加密（AES 密钥编进 libUE4）叠加使用')
      }
      if (monoList.length) {
        F.add('ok', 'unity', `Unity Mono 程序集加密：${monoList.map((x) => basename(x.rel)).join('、')}（${(monoBytes / 1024).toFixed(0)} KB）在安装包里是密文、不压缩存放，dnSpy / ILSpy 解包后无法反编译；运行时 libunity / Mono 读安装包时原生核心按偏移解密`)
        F.add('warn', 'unity', 'Unity Mono 程序集加密的限制：① Mono 加载后内存里仍是明文程序集（Mono 运行需要），防不住内存 dump，需要防内存提取请改用 IL2CPP；② Mono 后端只有 32 位（armeabi-v7a），本功能未在设备上实测，发布前务必在 32 位真机上实测进游戏')
      } else if (monoOn) F.add('warn', 'unity', `Unity Mono：没有匹配的业务程序集（android.unity.monoAssemblies：${(P.unity?.monoAssemblies || ['默认 Assembly-CSharp*.dll']).join('、')}）`)
    } else if ((uaOn || monoOn || ueOn) && nat && !dexStats?.unity) {
      if (uaOn || monoOn) F.add('warn', 'unity', 'Unity 资源 / 程序集未加密：业务代码里没找到 UnityPlayer 加载原生库的调用')
      if (ueOn) F.add('warn', 'unreal', 'Unreal PAK 未加密：业务代码里没找到 com.epicgames 下加载原生库（System.loadLibrary）的调用')
    }
    const obMap = {}
    if (obOn && nat && dexStats?.unity) {
      const { ek } = assetKeys(dk)
      const dir = ensureObbDir(obbOutDir(opts.out || input.replace(/\.apk$/i, '') + '-shield.apk'))
      let bytes = 0
      for (const f of obbFiles) {
        const nonce = rand(16)
        const dst = join(dir, basename(f))
        if (resolvePath(dst) === resolvePath(f)) throw new Error(`OBB 输出会覆盖原文件：${f}`)
        bytes += sealObb(f, dst, subKey(ek, nonce))
        obMap[basename(f)] = nonce.toString('hex')
      }
      F.add('ok', 'obb', `外部 OBB 加密：${obbFiles.map((f) => basename(f)).join('、')}（${(bytes / 1048576).toFixed(1)} MB）整个文件原地加密、大小不变，输出到 ${dir}（文件名不变，按原方式上传 / 下发）；应用只读打开它时原生核心按偏移解密（read / pread / mmap / fread，不落盘），从手机里拷出去的 OBB 解不开`)
      F.add('warn', 'obb', 'OBB 加密的限制：① 加密后的 OBB 只能配这一次加固的安装包使用（密钥随构建），发新版时 OBB 要和安装包一起重新加固；② 只在仿 UE 读法的演示应用上实测（open + pread / lseek + read / mmap），未在真实 UE / Unity 游戏上运行，发布前务必实测；③ 经 Java 层（ZipFile / StorageManager.mountObb）读取 OBB 的应用读到的是密文，不适用')
    } else if (obOn && nat && !dexStats?.unity) F.add('warn', 'obb', 'OBB 未加密：业务代码里没找到加载原生库（System.loadLibrary）的调用')
    // 美术资源水印（GM-064）：assets 下的 PNG 嵌入不可见水印（标识 = 构建号，写进构建记录；shield watermark 提取），在脚本 / 资源加密之前做
    let wmHex = ''
    if (policy.watermark?.enable) {
      const { wmKeyFor, wmId, watermarkDir } = await import('../../core/watermark.mjs')
      const k = await wmKeyFor(policy.watermark.app || pkg, policy.watermark.key || '')
      wmHex = wmId(buildId).toString('hex')
      const r = existsSync(join(dec, 'assets')) ? await watermarkDir(join(dec, 'assets'), wmId(buildId), k.key, (rel) => !rel.startsWith('bin/Data/')) : { files: 0, skipped: 0 }
      F.add(r.files ? 'ok' : 'warn', 'watermark', r.files ? `美术资源水印：assets 下 ${r.files} 张 PNG 嵌入不可见水印（标识 = 构建号 ${buildId}）${r.skipped ? `，${r.skipped} 张太小跳过` : ''}；资源被盗用时用 shield watermark <图片> --app ${policy.watermark.app || pkg} 提取并对应到本构建${k.file ? `（水印密钥 ${k.file}，请备份）` : ''}` : 'assets 下没有可嵌入水印的 PNG（Unity 等引擎的贴图在打包好的数据文件里，请在引擎导出前处理或用资源加密）')
    }
    const aeMap = {}
    if (aeOn && nat && dexStats?.ae) {
      const ek = aeKey(dk)
      const kinds = {}
      for (const rel of aeList) {
        const f = join(dec, ...rel.split('/'))
        const nonce = rand(16)
        writeFileSync(f, sealAsset(ek, nonce, readFileSync(f)))
        aeMap[rel.replace(/^assets\//, '')] = nonce.toString('hex')
        const ext = (/\.([^./]+)$/.exec(rel) || [])[1] || '其他'
        kinds[ext] = (kinds[ext] || 0) + 1
      }
      F.add('ok', 'asset-enc', `脚本 / 资源加密${aeEngine.name ? `（${aeEngine.name}）` : ''}：${aeList.length} 个文件（${Object.entries(kinds).map(([k, v]) => `.${k} ${v}`).join('、')}）原地加密，解包只能拿到密文；运行时 ${aeReaders.slice(0, 3).join('、')} 经 AAssetManager 读取时原生核心按位置解密（read / getBuffer / seek，明文不落盘、不经 Java 层；${dexStats.ae} 处加载原生库的调用接入）`)
    } else if (aeOn && nat && !dexStats?.ae) F.add('warn', 'asset-enc', '脚本 / 资源未加密：业务代码里没找到 System.loadLibrary 调用')
    if (unityOn) {
      if (!nat) F.add('warn', 'unity', 'Unity IL2CPP 元数据未加密：原生核心构建失败')
      else if (!dexStats?.unity) F.add('warn', 'unity', 'Unity IL2CPP 元数据未加密：业务代码里没找到 UnityPlayer 加载原生库的调用（com/unity3d/player 下的 System.loadLibrary）')
      else {
        const { ek, mk } = metaKeys(dk)
        let plain = readFileSync(unity.il2cpp)
        // 名称混淆（GM-021，默认关，保守版）：编译器生成的类型 / 方法 / 字段名、参数名、include 列出的类里的方法名；改名对照表存进构建记录（还原崩溃堆栈用）
        if (P.unity?.obfuscateNames === true) {
          const { obfuscateNames } = await import('./il2cppnames.mjs')
          const on = obfuscateNames(plain, { params: P.unity.obfuscateParams !== false, include: P.unity.obfuscateInclude || [] })
          if (on.error) F.add('warn', 'unity', `IL2CPP 名称混淆未做：${on.error}（元数据加密照常）`)
          else {
            plain = on.buf
            const { writeMaybeSealed } = await import('../../core/secure-store.mjs')
            writeMaybeSealed(join(buildDir(buildId), 'il2cpp-names.json'), JSON.stringify(on.map)) // 反混淆对照表：与混淆映射一样加密存放
            F.add('ok', 'unity', `IL2CPP 名称混淆（元数据版本 ${on.stats.version}）：编译器生成的类型 ${on.stats.types} 个、方法 ${on.stats.methods} 个（含 include 列出的类里的方法）、字段 ${on.stats.fields} 个${on.stats.params ? `、参数名 ${on.stats.params} 个` : ''}改为随机名，原名从元数据里抹掉（闭包 / 迭代器 / lambda 名里带的原方法名、局部变量名不再泄露）；MonoBehaviour 类名、序列化字段、Unity 消息方法不动。对照表在构建记录 il2cpp-names.json`)
            F.add('warn', 'unity', 'IL2CPP 名称混淆的限制：① 用反射按参数名构造对象（如 Newtonsoft 的 [JsonConstructor] 按参数名匹配）的代码会受影响，此时设 android.unity.obfuscateParams = false；② include 列出的类必须不是 MonoBehaviour / ScriptableObject、方法不被 SendMessage / Invoke / 动画事件 / UnityEvent 按名字调用；③ 开启后务必完整实测')
          }
        }
        writeFileSync(unity.il2cpp, sealMetadata(plain, ek, mk))
        unityDone = true
        F.add('ok', 'unity', `Unity ${unity.version ? unity.version.text + ' ' : ''}IL2CPP${metadataSupported(unity.version) ? '' : '（按 forceMetadata 强制开启，未在本工具实测范围内，请务必实测进游戏）'}：global-metadata.dat（${(plain.length / 1024).toFixed(0)} KB，全部类名 / 方法名 / 字符串常量）加密，Il2CppDumper 等读不出符号；Unity 拷到外部存储的也是密文，运行时原生核心接管 libil2cpp 的读取在内存里校验解密（${dexStats.unity} 处加载原生库的调用接入），明文不落盘；libil2cpp.so / libunity.so 随 SO 代码加壳加密`)
      }
    }
    // 代码虚拟化数据：压缩 + 加密（与业务 DEX 同一把密钥）
    const vmBlob = vmOut && nat ? { name: `${rand(6).toString('hex')}.bin` } : null
    if (vmBlob) vmBlob.data = aesGcmEncrypt(dk, zlib.deflateRawSync(vmOut.blob, { level: 9 }), vmBlob.name)
    const packed = zlib.deflateRawSync(Buffer.concat(dexes), { level: 9 })
    const CH = 1 << 20
    const chunks = []
    for (let i = 0, c = 0; i < packed.length; i += CH, c++) {
      const blob = aesGcmEncrypt(dk, packed.subarray(i, i + CH), `${ctx.payName}|${c}`)
      chunks.push(u32(blob.length), blob)
    }
    const payload = Buffer.concat([u32(dexes.length), ...dexes.map((d) => u32(d.length)), u32(chunks.length / 2), ...chunks])

    // SO 代码加壳（BK-008 / 010 / 011 / 013）：应用自带 SO 的 .text / .rodata 加密，注入加载桩（核对包名、按包名派生密钥、经 /proc/self/mem 解密）；
    // 记录解密后代码哈希，运行时由原生核心比对（防 inline hook / 补丁）
    const soPacked = []
    if (P.soPack !== false && existsSync(join(dec, 'lib'))) {
      const { packSo } = await import('../../core/elf/sopack.mjs')
      const skipSo = new Set([...(P.soExclude || []), ...(P.soPackExclude || [])])
      // SO 虚拟化（BK-012，arm64）：android.soVmp.include = ['libxx.so#函数名通配', '函数名通配']
      const vmPats = (P.soVmp && P.soVmp.enabled !== false ? P.soVmp.include || [] : []).map((x) => {
        const [lib, fn] = String(x).includes('#') ? String(x).split('#') : ['*', String(x)]
        const g = (p) => new RegExp('^' + p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$')
        return [g(lib), g(fn)]
      })
      const vmFor = (so) => {
        const ps = vmPats.filter(([l]) => l.test(so))
        return ps.length ? (fn) => ps.some(([, f]) => f.test(fn)) : null
      }
      const soVm = { funcs: 0, insns: 0, libs: new Set(), skipped: [] }
      for (const abi of readdirSync(join(dec, 'lib'))) {
        const dir = join(dec, 'lib', abi)
        if (!statSync(dir).isDirectory()) continue
        for (const f of readdirSync(dir).filter((x) => x.endsWith('.so') && !skipSo.has(x))) {
          try {
            const r = packSo(readFileSync(join(dir, f)), pkg, { vmp: vmFor(f), vmpMax: P.soVmp?.maxFunctions })
            if (r.vm) {
              soVm.funcs += r.vm.funcs.length
              soVm.insns += r.vm.insns
              if (r.vm.funcs.length) soVm.libs.add(f)
              soVm.skipped.push(...r.vm.skipped.map((x) => `${abi}/${f} ${x}`))
            }
            if (r.skip) {
              F.add('warn', 'sopack', `${abi}/${f} 未加壳：${r.skip}`)
              continue
            }
            writeFileSync(join(dir, f), r.buf)
            soPacked.push({ abi, name: f, hash: r.hash, ranges: r.ranges.filter((x) => x.n === '.text'), extra: r.ranges.filter((x) => x.n !== '.text' && x.n !== '.rodata').map((x) => x.n) })
          } catch (e) {
            F.add('warn', 'sopack', `${abi}/${f} 未加壳：${e.message}`)
          }
        }
      }
      if (soVm.funcs) F.add('ok', 'sovmp', `SO 虚拟化（BK-012）：${[...soVm.libs].join('、')} 中 ${soVm.funcs} 个函数（${soVm.insns} 条 arm64 指令）翻译成本次加固随机编码的虚拟指令，原机器码已抹掉，由注入段里的解释器执行（arm64-v8a）`)
      if (vmPats.length && !soVm.funcs) F.add('warn', 'sovmp', 'SO 虚拟化：没有选中可虚拟化的 arm64 函数（需要符号表里有函数名与大小）')
      for (const x of soVm.skipped.slice(0, 8)) F.add('warn', 'sovmp', `SO 虚拟化跳过 ${x}`)
      // Flutter：Dart 业务代码编成 AOT 机器码 + 对象快照放在 libapp.so（字符串、类名都在快照里）
      const flutterLib = soPacked.some((x) => x.name === 'libapp.so') && readdirSync(join(dec, 'lib')).some((a) => existsSync(join(dec, 'lib', a, 'libflutter.so')))
      if (flutterLib) F.add('ok', 'flutter', 'Flutter：Dart 业务代码（libapp.so 里的 AOT 机器码与对象快照，含字符串常量、类名）已随 SO 代码加壳加密，blutter / reFlutter 等静态分析工具读不到；Flutter 引擎 libflutter.so 同样加壳。建议构建时再加 flutter build --obfuscate --split-debug-info 混淆 Dart 符号名')
      else if (existsSync(join(dec, 'lib')) && readdirSync(join(dec, 'lib')).some((a) => existsSync(join(dec, 'lib', a, 'libapp.so')) && existsSync(join(dec, 'lib', a, 'libflutter.so')))) F.add('warn', 'flutter', 'Flutter：libapp.so（Dart 业务代码与快照）未加壳，Dart 字符串与类名可被静态分析；请检查 android.soPackExclude / soExclude')
      if (soPacked.length) F.add('ok', 'sopack', `SO 代码加壳：${soPacked.length} 个（${[...new Set(soPacked.map((x) => x.name))].join('、')}）的 .text / .rodata${(() => { const ex = [...new Set(soPacked.flatMap((x) => (x.extra || []).map((n) => `${x.name} 的 ${n}`)))]; return ex.length ? ` 与其他代码节（${ex.join('、')}）` : '' })()} 已加密，加载时才在本应用进程内解密（密钥与包名绑定，拷到别的应用里加载即终止）；解密后代码哈希已记录，运行时比对防 inline hook`)
    }

    // SO 加壳（第一级）：lib/<ABI>/*.so 移出 APK，按 ABI 压缩加密进 assets（密钥同样绑定签名证书）。
    // 运行时只解密本机 ABI 那份到私有目录，并加入业务加载器的原生库搜索路径；System.loadLibrary 无需改动
    const soBlobs = {}
    const soSkip = P.soExclude || []
    // 自带 SO 加载器的应用（React Native 的 SoLoader、ReLinker）：不经 ClassLoader 的原生库路径，只在系统原生库目录 / APK 里找 SO，
    // 整体移出会找不到库 → 这类应用不移出（就地 SO 代码加壳照常）
    // Unity：libmain 先按原生库目录的完整路径加载 libunity / libil2cpp（Unity 2021 实测整体移出后偶发「Failed to load Il2CPP」），同样不移出
    const ownLoader = P.encryptSo && !noShell && existsSync(join(dec, 'lib')) ? [['Lcom/facebook/soloader/SoLoader;', 'SoLoader（React Native 等）'], ['Lcom/getkeepsafe/relinker/ReLinker;', 'ReLinker'], ['Lcom/unity3d/player/UnityPlayer;', 'Unity（libmain 按原生库目录路径加载引擎库）']].filter(([m]) => dexes.some((d) => d.includes(m))).map(([, n]) => n) : []
    if (ownLoader.length) F.add('warn', 'soenc', `应用用 ${ownLoader.join('、')} 自行加载 SO（只在系统原生库目录 / APK 里找），SO 不整体移出 APK${soPacked.length ? '；SO 代码加壳（.text / .rodata 加密）照常生效' : ''}`)
    if (P.encryptSo && !noShell && !ownLoader.length && existsSync(join(dec, 'lib'))) {
      for (const abi of readdirSync(join(dec, 'lib'))) {
        const dir = join(dec, 'lib', abi)
        const libs = readdirSync(dir).filter((f) => f.endsWith('.so') && !soSkip.includes(f))
        if (!libs.length) continue
        const bufs = libs.map((f) => readFileSync(join(dir, f)))
        const head = [u32(libs.length)]
        libs.forEach((f, i) => head.push(u32(Buffer.byteLength(f)), Buffer.from(f), u32(bufs[i].length)))
        const name = `${rand(6).toString('hex')}.bin`
        const packedSo = zlib.deflateRawSync(Buffer.concat(bufs), { level: 9 })
        const ch = []
        for (let i = 0, c = 0; i < packedSo.length; i += CH, c++) {
          const blob = aesGcmEncrypt(dk, packedSo.subarray(i, i + CH), `${name}|${c}`)
          ch.push(u32(blob.length), blob)
        }
        soBlobs[abi] = { name, data: Buffer.concat([...head, u32(ch.length / 2), ...ch]), libs }
        for (const f of libs) rmSync(join(dir, f))
        // 每个 ABI 留一个随机内容的占位库：系统按 lib/<ABI>/ 决定进程位数（32 / 64 位），整个目录移走会导致只带 32 位库的应用被按 64 位启动
        writeFileSync(join(dir, `lib${rand(4).toString('hex')}.so`), rand(64))
      }
      const abis = Object.keys(soBlobs)
      if (abis.length) log.ok(`SO 已加密：${abis.map((a) => `${a}(${soBlobs[a].libs.length})`).join('  ')}，原 lib/ 目录已移出 APK`)
    }
    const cfg = {
      buildId,
      cert: certHash.toString('hex'),
      app: origApp || helperApp || '',
      factory: origFactory,
      so: Object.fromEntries(Object.entries(soBlobs).map(([abi, b]) => [abi, b.name])),
      soEph: P.soEphemeral !== false,
      ...(fx ? { fx: fx.name, fxHook: P.extractHook !== false } : {}),
      ...(rnBlobs.length ? { rn: rnMap } : {}),
      ...(unityDone ? { unity: true } : {}),
      ...(Object.keys(uaMap).length ? { ua: uaMap } : {}),
      ...(uaHot ? { uh: uaHot } : {}),
      ...(Object.keys(obMap).length ? { ob: obMap } : {}),
      ...(Object.keys(aeMap).length ? { ae: aeMap } : {}),
      // 应用完整性令牌：配了风控服务器且 integrityToken.enable 时，运行时向服务器申领令牌（业务经 com.slbshield.Integrity 取请求头）
      ...(policy.integrityToken?.enable && policy.server?.url ? { token: true } : {}),
      ...(soPacked.length ? { soHash: soPacked.map((x) => ({ abi: x.abi, name: x.name, hash: x.hash, off: x.ranges[0]?.vaddr || 0, size: x.ranges[0]?.size || 0 })) } : {}),
      ...(vmBlob ? { vm: vmBlob.name, vmc: vmOut.cls } : {}),
      ...(nat ? { nk: nat.nk, nlib: nat.libName.replace(/^lib|\.so$/g, ''), nmode: nat.mode, wipe: P.antiDump !== false && !noShell, db: dbEnc && !bundledDb.length } : {}),
      intervalSeconds: policy.runtime.intervalSeconds,
      detections: P.detections,
      // 平台官方设备证明（Play Integrity）：开启且配了风控服务器时启用（需应用自己集成 Play Integrity 库）
      attest: !!policy.server.url && (policy.attest?.android ?? policy.attest?.enable) === true,
      hijack: P.hijack || null,
      messages: policy.runtime.messages,
      server: {
        url: policy.server.url || '',
        ecPub: policy.server.serverEcPublicKey || '',
        // 双向认证（E-08）：客户端证书（PKCS12）与只信任的服务端 CA，随配置一起加密存放
        ...(policy.server.clientCert?.p12 ? { mtlsP12: readFileSync(policy.server.clientCert.p12).toString('base64'), mtlsPass: policy.server.clientCert.pass || '' } : {}),
        ...(policy.server.ca ? { ca: readFileSync(policy.server.ca, 'utf8') } : {})
      },
      // 仅测试构建：检测结果与失败原因写进 logcat（标签 SLBShield），方便排查误报
      debug: !!opts.debug,
      ...(noShell ? { noShell: true } : {}),
      // AAB 模式：最终 APK 由 Play / bundletool 拆分生成，文件组成不确定，不做全文件清单（签名证书绑定照常）
      fi: !opts.aab && P.fileIntegrity !== false
    }
    const cfgBlob = aesGcmEncrypt(hkdf(sha256Buf(ctx.seed), sha256Buf(Buffer.from(ctx.cfgName)), 'slb-android/cfg'), Buffer.from(JSON.stringify(cfg)), ctx.cfgName)
    if (noShell) F.add('ok', 'dex-shell', `纯原生模式：业务 DEX ${dexes.length} 个不整体加密，由系统多 DEX 直接加载（无启动解密开销，渠道打包工具可识别）；保护靠原生核心、SO 加壳、资源 / 脚本加密、运行时检测与全文件完整性校验（DEX 被改即触发 integrity），签名不符直接阻断；函数抽取、SO 整体移出、内存 DEX 抹头在此模式下不做`)
    else log.ok(`业务 DEX ${dexes.length} 个（${(dexes.reduce((a, d) => a + d.length, 0) / 1048576).toFixed(2)} MB）已加密，密钥绑定签名证书 ${certHash.toString('hex').slice(0, 16)}…`)

    const stub = buildStub(t, work, ctx)
    log.ok(`壳 DEX 已生成（包名 ${ctx.pkg}，${(stub.length / 1024).toFixed(0)} KB，字符串加密 + R8 混淆）`)
    for (const f of dexNames) rmSync(join(dec, f))
    ensureDir(join(dec, 'assets'))
    if (noShell) {
      // 业务 DEX 原位（classes.dex、classes2.dex…），壳放在最后一个
      dexes.forEach((d, i) => writeFileSync(join(dec, i ? `classes${i + 1}.dex` : 'classes.dex'), d))
      writeFileSync(join(dec, `classes${dexes.length + 1}.dex`), stub)
    } else {
      writeFileSync(join(dec, 'classes.dex'), stub)
      writeFileSync(join(dec, 'assets', ctx.payName), payload)
    }
    writeFileSync(join(dec, 'assets', ctx.cfgName), cfgBlob)
    for (const b of Object.values(soBlobs)) writeFileSync(join(dec, 'assets', b.name), b.data)
    if (fx) writeFileSync(join(dec, 'assets', fx.name), fx.data)
    for (const b of rnBlobs) writeFileSync(join(dec, 'assets', b.name), b.data)
    if (vmBlob) writeFileSync(join(dec, 'assets', vmBlob.name), vmBlob.data)
    if (nat) {
      for (const abi of nat.abis) {
        ensureDir(join(dec, 'lib', abi))
        writeFileSync(join(dec, 'lib', abi, nat.libName), readFileSync(nat.libs[abi].file))
      }
      F.add('ok', 'native', `原生核心 ${nat.libName}（${nat.abis.join(' / ')}，不依赖任何系统库，系统调用直接发起）：业务 DEX 密钥在原生层派生，绑定原生库代码段哈希${nat.mode ? ' + 调试 / 注入 / hook 环境' : ''}；原生层检测调试器、Frida 映射与线程、libc 关键函数 inline hook；自身平坦化 ${nat.cff.cff} 段、虚假控制流 ${nat.cff.op} 处`)
    }

    // 改清单
    let tag = appTag
    tag = setAttr(tag, 'android:name', `${ctx.pkg}.A`)
    tag = setAttr(tag, 'android:appComponentFactory', `${ctx.pkg}.F`)
    tag = setAttr(tag, 'android:debuggable', null)
    tag = setAttr(tag, 'android:testOnly', null)
    if (P.disableBackup) tag = setAttr(tag, 'android:allowBackup', 'false')
    mf = mf.replace(appTag, tag)
    // 配了风控服务端：风险上报 / 策略与特征库下发需要网络权限（普通权限、安装时自动授予）；应用自己没声明时补上
    if (policy.server?.url && !mf.includes('android.permission.INTERNET')) {
      mf = mf.replace(/(<manifest\b[^>]*>)/, '$1\n    <uses-permission android:name="android.permission.INTERNET"/>')
      F.add('warn', 'internet', '应用清单没有网络权限：已补充 INTERNET（风险上报、策略与特征库下发需要）')
    }
    // 组件防非授权调用（BK-074 / JR/T 0092 5.3.2 a）：审计对外暴露的组件；componentGuard.mode=auto 时给内部组件加 signature 级权限
    mf = guardComponents(mf, pkg, P.componentGuard || {}, F)
    // 防悬浮窗劫持（Android 12+ setHideOverlayWindows 需要的普通权限，安装时自动授予）
    if (P.hijack?.overlay !== false && !mf.includes('android.permission.HIDE_OVERLAY_WINDOWS')) mf = mf.replace(/(<manifest\b[^>]*>)/, '$1\n    <uses-permission android:name="android.permission.HIDE_OVERLAY_WINDOWS"/>')
    // 远控软件检测（Android 11+ 包可见性）：按包名声明 queries，只能看到这些包是否安装
    // 内存修改 / 破解工具检测（BK-020）同理
    {
      const REMOTE = ['com.teamviewer.quicksupport.market', 'com.teamviewer.host.market', 'com.anydesk.anydeskandroid', 'com.oray.sunlogin', 'com.oray.sunlogin.control', 'youqu.android.todesk', 'com.rustdesk.rustdesk', 'com.splashtop.streamer.csrs', 'com.splashtop.sos', 'com.awesun.control', 'com.aweray.remotecontrol']
      const MEMTOOL = ['catch_.me_.if_.you_.can_', 'cn.maocai.gamekiller', 'cn.maocai.gameki11er', 'com.cih.game_cih', 'com.cih.gamecih', 'com.cih.gamecih2', 'org.sbtools.gamehack', 'com.huluxia.gametools', 'com.chelpus.lackypatch', 'com.dimonvideo.luckypatcher', 'com.android.vending.billing.InAppBillingService.LACK', 'com.android.vending.billing.InAppBillingService.LOCK', 'com.android.vending.billing.InAppBillingService.CLON', 'com.xmodgame', 'com.zhangkongapp.joke.bamenshenqi']
      const ACLICK = ['com.cyjh.mobileanjian', 'com.cyjh.mobileanjianen', 'com.touchsprite.android', 'com.xxAssistant', 'com.zdanjian.zdanjian', 'com.truedevelopersstudio.automatictap.autoclicker']
      const q = [...((P.detections.remoteControl?.action || 'ignore') !== 'ignore' ? REMOTE : []), ...((P.detections.memoryTool?.action || 'ignore') !== 'ignore' ? MEMTOOL : []), ...((P.detections.autoClicker?.action || 'ignore') !== 'ignore' ? ACLICK : [])].filter((p) => !mf.includes(`"${p}"`))
      if (q.length) mf = mf.replace(/(<application\b)/, `<queries>\n${q.map((p) => `        <package android:name="${p}"/>`).join('\n')}\n    </queries>\n    $1`)
    }
    if (/android:appComponentFactory/.test(tag) && !/xmlns:tools=/.test(mf)) void 0
    writeFileSync(mfFile, mf)
    // apktool 回包时 minSdk < 28 也能保留 appComponentFactory 属性（低版本系统会忽略它，走壳 Application）
    log.ok('清单已改写：壳 Application / 组件工厂；关闭调试' + (P.disableBackup ? '、关闭备份' : ''))

    // 回包 + 对齐 + 签名
    const unsigned = join(work, 'unsigned.apk')
    const aligned = join(work, 'aligned.apk')
    // 清单声明 extractNativeLibs="false"（AGP 8 / minSdk ≥ 23 的默认）：系统直接从 APK 里映射原生库，.so 必须不压缩存放并按页对齐，
    // 否则安装报 INSTALL_FAILED_INVALID_APK（Failed to extract native libraries）。加固新增的原生核心等 .so 也要不压缩
    if (/android:extractNativeLibs\s*=\s*"false"/.test(readFileSync(mfFile, 'utf8'))) {
      const ymlFile = join(dec, 'apktool.yml')
      let yml = readFileSync(ymlFile, 'utf8')
      if (!/^doNotCompress:/m.test(yml)) yml += '\ndoNotCompress:\n- so\n'
      else if (!/^doNotCompress:[\s\S]*?^- so$/m.test(yml)) yml = yml.replace(/^doNotCompress:\n/m, 'doNotCompress:\n- so\n')
      writeFileSync(ymlFile, yml)
    }
    // Unity 加密资源：必须不压缩存放（运行时按 APK 内偏移解密）
    if (uaNoCompress.length) {
      const ymlFile = join(dec, 'apktool.yml')
      let yml = readFileSync(ymlFile, 'utf8')
      const q = (x) => (/[:#'"{}[\],&*?|<>=!%@`]|^[-\s]|\s$/.test(x) ? `'${x.replace(/'/g, "''")}'` : x)
      const have = new Set([...yml.matchAll(/^- (.+)$/gm)].map((m) => m[1].replace(/^'(.*)'$/, '$1').replace(/''/g, "'")))
      const add = uaNoCompress.filter((x) => !have.has(x)).map((x) => `- ${q(x)}`).join('\n')
      if (add) {
        if (!/^doNotCompress:/m.test(yml)) yml += `\ndoNotCompress:\n${add}\n`
        else yml = yml.replace(/^doNotCompress:\n/m, `doNotCompress:\n${add}\n`)
        writeFileSync(ymlFile, yml)
      }
    }
    run(t.apktool, ['b', dec, '-o', unsigned])
    // 全文件完整性清单（BK-014）：以回包后的内容为准，加密后作为一个 assets 文件追加（追加不改变其他条目）
    if (P.fileIntegrity !== false && !opts.aab) {
      const skip = new Set([`assets/${ctx.idxName}`, `#gcm:assets/${ctx.payName}`, ...Object.values(soBlobs).map((b) => `#gcm:assets/${b.name}`)])
      const ix = integrityIndex(readFileSync(unsigned), skip)
      const ik = hkdf(sha256Buf(ctx.seed), sha256Buf(Buffer.from(ctx.idxName)), 'slb-android/idx')
      const ia = join(work, 'idx')
      ensureDir(join(ia, 'assets'))
      writeFileSync(join(ia, 'assets', ctx.idxName), aesGcmEncrypt(ik, zlib.deflateRawSync(Buffer.from(JSON.stringify(ix.idx)), { level: 9 }), ctx.idxName))
      zipAdd(unsigned, ia, [`assets/${ctx.idxName}`], { store: true })
      F.add('ok', 'file-integrity', `全文件完整性清单：${ix.files} 个文件（其中清单 / DEX / 资源表 / assets / SO / H5 等 ${ix.deep} 个做 SHA-256），运行时被改、被删、被加入文件都会触发 integrity 处置`)
    }
    // 原生库按 16 KB 页对齐（Android 15+ 的 16 KB 页设备要求；旧 build-tools 不支持 -P 时退回 4 KB 页对齐）
    try {
      run(t.zipalign, ['-P', '16', '-f', '4', unsigned, aligned])
    } catch {
      run(t.zipalign, ['-p', '-f', '4', unsigned, aligned])
    }
    const out = opts.out || input.replace(/\.apk$/i, '') + '-shield.apk'
    run(t.apksigner, ['sign', '--ks', key.ks, '--ks-pass', `pass:${key.storePass}`, '--ks-key-alias', key.alias, '--key-pass', `pass:${key.keyPass}`, '--out', out, aligned])
    const v = run(t.apksigner, ['verify', '--print-certs', '-v', out])
    const okV = /Verified using v2 scheme \(APK Signature Scheme v2\): true|Verified using v3 scheme \(APK Signature Scheme v3\): true/.test(v)
    const certOk = v.includes(certHash.toString('hex'))
    F.add(okV && certOk ? 'ok' : 'error', 'sign', okV && certOk ? `签名校验通过（v2/v3），证书 SHA-256 与加壳密钥绑定一致` : `签名校验失败：${v.slice(0, 200)}`)
    rmSync(out + '.idsig', { force: true })

    // 复检：输出包里只能有壳 DEX，业务类名不能出现
    const outDex = zipList(out).filter((l) => /classes\d*\.dex$/.test(l))
    if (noShell) F.add(outDex.length === dexes.length + 1 ? 'ok' : 'error', 'shell', `输出包 DEX 数量 ${outDex.length}（纯原生模式：业务 DEX ${dexes.length} 个 + 壳 DEX 1 个）`)
    else F.add(outDex.length === 1 ? 'ok' : 'error', 'shell', `输出包 DEX 数量 ${outDex.length}（应为 1 个壳 DEX）`)
    const probe = origApp || (dexStrings(dexes[0]).find((s) => s.startsWith(`L${pkg.replace(/\./g, '/')}/`)) || '').slice(1, -1).replace(/\//g, '.')
    if (probe && !noShell) {
      const stubStrings = dexStrings(stub)
      F.add(stubStrings.some((s) => s.includes(probe.replace(/\./g, '/'))) ? 'error' : 'ok', 'plaintext', `业务类名（${probe}）在输出包中不可见`)
    }
    const sizeIn = statSync(input).size
    const sizeOut = statSync(out).size
    // 包体增量（BK-032：银行要求 ≤5%）
    const pct = ((sizeOut - sizeIn) / sizeIn) * 100
    const limit = P.maxSizeIncreasePct ?? 5
    if (sizeIn > 1048576) F.add(pct > limit ? 'warn' : 'ok', 'size', `包体 ${(sizeIn / 1048576).toFixed(2)} MB → ${(sizeOut / 1048576).toFixed(2)} MB（${pct >= 0 ? '+' : ''}${pct.toFixed(1)}%，要求 ≤${limit}%）${pct > limit ? '：超出，可关闭 DEX 字符串加密或把大型第三方库加入 stringExclude' : ''}`)
    else F.add('ok', 'size', `包体 ${(sizeIn / 1024).toFixed(0)} KB → ${(sizeOut / 1024).toFixed(0)} KB（小于 1 MB 的包按固定开销计，不做比例考核）`)
    const rec = {
      buildId,
      platform: 'android',
      createdAt: new Date().toISOString(),
      app: { name: pkg, version: /versionName:\s*'?([^'\n]+)/.exec(yml)?.[1] || '' },
      input: basename(input),
      output: out,
      stub: { pkg: ctx.pkg, cfg: ctx.cfgName, payload: ctx.payName },
      seed: ctx.seed.toString('base64'),
      expect: { cert: certHash.toString('hex') },
      ...(wmHex ? { watermark: { id: wmHex } } : {}),
      secrets: {},
      platforms: { android: { cert: certHash.toString('hex') } },
      detections: Object.fromEntries(Object.entries(P.detections || {}).filter(([k, v]) => !k.startsWith('_') && v && v.action).map(([k, v]) => [k, v.action]))
    }
    saveBuild(rec)
    // 测试用（只在内存里、不可枚举，不写进构建记录 / 报告）：离线复现设备上的资源 / 程序集解密
    if (opts.debug) Object.defineProperty(rec, '_debug', { value: { dk: Buffer.from(dk).toString('hex'), ua: uaMap, ob: obMap }, enumerable: false })
    if (opts.aab) Object.assign(rec, { work, dec, stubPkg: ctx.pkg }) // 临时目录信息不写进构建记录
    const rep = {
      kind: 'android',
      version: '1.0.0',
      buildId,
      createdAt: rec.createdAt,
      target: `${pkg} ${rec.app.version}`,
      ok: !F.errors.length,
      errors: F.errors.length,
      warns: F.items.filter((x) => x.level === 'warn').length,
      ms: Date.now() - t0,
      sizeDelta: sizeOut - sizeIn,
      findings: F.items,
      ...(assetsReport ? { assets: assetsReport } : {}),
      policySummary: {
        壳: noShell ? `纯原生模式（业务 DEX ${dexes.length} 个不整体加密，系统多 DEX 加载）；签名不符阻断` : `DEX 整体加密（${dexes.length} 个）+ 内存加载（Android 10+）；密钥绑定签名证书`,
        DEX字符串加密: dexStats ? `${dexStats.strings} 处（${dexStats.files} 个类，第三方库 ${dexStats.skippedFiles} 个类未处理）` : '关闭',
        壳包名: ctx.pkg,
        签名: key.test ? '测试证书' : key.ks,
        运行时处置: Object.entries(P.detections).map(([k, v]) => `${k}=${v.action}`).join('  '),
        服务端: policy.server.url || '离线'
      }
    }
    for (const x of F.items) log[x.level === 'error' ? 'bad' : x.level === 'warn' ? 'warn' : 'ok'](x.msg)
    log.info(`报告：${writeReport(rep)}`)
    log.ok(`输出 ${out}（${(sizeIn / 1048576).toFixed(2)} MB → ${(sizeOut / 1048576).toFixed(2)} MB），用时 ${((Date.now() - t0) / 1000).toFixed(1)}s`)
    if (F.errors.length) throw new Error(`安卓加固复检发现 ${F.errors.length} 个错误`)
    return rec
  } finally {
    if (!opts.keepWork && !opts.aab) rmSync(work, { recursive: true, force: true })
    else log.info(`工作目录保留：${work}`)
  }
}

export { copyFileSync, mkdirSync, buildDir }
