// 安卓 AAB 加固（BK-034）：
//   1. bundletool 把 AAB 转成 universal APK → 走完整的 APK 加固流程（DEX 加壳 / 字符串加密 / 原生核心 / SO 加密 / 运行时防护…）
//   2. 把加固结果搬回 AAB：base/dex 换成壳 DEX，加密载荷进 base/assets，原生库进 base/lib，proto 清单改写入口
//   3. jarsigner 签名（上传密钥），bundletool validate + build-apks 复检
// 密钥绑定的证书 = 最终给 APK 签名的证书（自行分发时就是 --ks 指定的证书；走 Google Play 应用签名时需填 Play 的应用签名证书）。
// 只支持单模块（base）的 AAB；带动态功能模块的 AAB 会提示。
import { execFileSync } from 'child_process'
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
import { homedir, tmpdir } from 'os'
import { basename, dirname, join, resolve } from 'path'
import { fileURLToPath } from 'url'
import { createHash } from 'crypto'
import { SHIELD_DIR, CACHE_DIR, log } from '../../core/util.mjs'
import { writeReport } from '../../core/report.mjs'
import { androidTools, hardenApk, testKeystore } from './apk.mjs'
import { unzipTo, zipDir, zipList } from '../../core/cli.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))

export function bundletoolDir() {
  const d = process.env.SHIELD_BUNDLETOOL_DIR || join(homedir(), '.slb-shield', 'toolchains', 'bundletool')
  if (!existsSync(d) || !readdirSync(d).some((f) => /^bundletool-.*\.jar$/.test(f))) throw new Error(`没有 bundletool：请把 bundletool 及其依赖 jar 放到 ${d}（或设置 SHIELD_BUNDLETOOL_DIR）`)
  return d
}

function tools(t) {
  const bt = bundletoolDir()
  const cp = `${bt}/*`
  const src = join(HERE, 'aabtool', 'ManifestTool.java')
  const h = createHash('sha256').update(readFileSync(src)).digest('hex').slice(0, 12)
  const dir = join(CACHE_DIR, `aabtool-${h}`)
  if (!existsSync(join(dir, 'ManifestTool.class'))) {
    mkdirSync(dir, { recursive: true })
    execFileSync(t.javac, ['-nowarn', '-encoding', 'UTF-8', '-cp', cp, '-d', dir, src], { stdio: 'pipe' })
  }
  const bundletool = (...a) => execFileSync(t.java, ['-cp', cp, 'com.android.tools.build.bundletool.BundleToolMain', ...a], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 64 << 20 })
  const manifest = (...a) => execFileSync(t.java, ['-cp', `${cp}:${dir}`, 'ManifestTool', ...a], { encoding: 'utf8' })
  return { bundletool, manifest }
}

const ksArgs = (k) => [`--ks=${k.ks}`, `--ks-pass=pass:${k.storePass}`, `--ks-key-alias=${k.alias}`, `--key-pass=pass:${k.keyPass}`]
// Maven 版 bundletool 不内置 aapt2：用 SDK build-tools 里的
const aapt2 = (t) => `--aapt2=${join(dirname(t.zipalign), 'aapt2')}`

export async function hardenAab(input, policy, opts = {}) {
  const t0 = Date.now()
  const t = androidTools()
  const T = tools(t)
  input = resolve(input)
  const out = resolve(opts.out || input.replace(/\.aab$/i, '-shield.aab'))
  const key = opts.keystore || testKeystore(t)
  const work = mkdtempSync(join(tmpdir(), 'shield-aab-'))
  const findings = []
  try {
    log.step(`安卓 AAB 加固 ${basename(input)}`)
    const src = join(work, 'src')
    unzipTo(input, src)
    const modules = readdirSync(src).filter((d) => statSync(join(src, d)).isDirectory() && !['META-INF', 'BUNDLE-METADATA'].includes(d))
    if (modules.join() !== 'base') throw new Error(`暂只支持单模块（base）的 AAB，这个包含有模块：${modules.join('、')}`)
    // 1. universal APK → APK 加固
    T.bundletool('build-apks', `--bundle=${input}`, `--output=${join(work, 'u.apks')}`, '--mode=universal', aapt2(t), ...ksArgs(key))
    unzipTo(join(work, 'u.apks'), work, ['universal.apk'])
    log.ok('bundletool 生成 universal APK，按 APK 流程加固')
    const rec = await hardenApk(join(work, 'universal.apk'), policy, { ...opts, keystore: key, aab: true, out: join(work, 'universal-shield.apk') })
    try {
      const dec = rec.dec
      // 2. 搬回 AAB
      const base = join(src, 'base')
      rmSync(join(base, 'dex'), { recursive: true, force: true })
      mkdirSync(join(base, 'dex'))
      cpSync(join(dec, 'classes.dex'), join(base, 'dex', 'classes.dex'))
      rmSync(join(base, 'lib'), { recursive: true, force: true })
      if (existsSync(join(dec, 'lib'))) cpSync(join(dec, 'lib'), join(base, 'lib'), { recursive: true })
      if (existsSync(join(dec, 'assets'))) cpSync(join(dec, 'assets'), join(base, 'assets'), { recursive: true })
      const mf = join(base, 'manifest', 'AndroidManifest.xml')
      const P = policy.android
      T.manifest(mf, mf, `${rec.stubPkg}.A`, `${rec.stubPkg}.F`, P.disableBackup ? '1' : '0', P.hijack?.overlay !== false ? 'android.permission.HIDE_OVERLAY_WINDOWS' : '')
      rmSync(join(src, 'META-INF'), { recursive: true, force: true })
      rmSync(out, { force: true })
      zipDir(src, out) // AAB 不允许目录条目（zipDir 不写目录条目）
      execFileSync(join(dirname(t.javac), 'jarsigner'), ['-keystore', key.ks, '-storepass', key.storePass, '-keypass', key.keyPass, '-sigalg', 'SHA256withRSA', '-digestalg', 'SHA-256', out, key.alias], { stdio: 'pipe' })
      findings.push({ level: 'ok', id: 'aab', msg: 'AAB 已重组：base/dex 只剩壳 DEX，业务 DEX / SO 加密进 base/assets，原生核心进 base/lib，proto 清单入口已改写，jarsigner 签名' })
      // 3. 复检
      T.bundletool('validate', `--bundle=${out}`)
      T.bundletool('build-apks', `--bundle=${out}`, `--output=${join(work, 'o.apks')}`, aapt2(t), ...ksArgs(key))
      const splits = zipList(join(work, 'o.apks')).filter((l) => l.endsWith('.apk'))
      findings.push({ level: 'ok', id: 'verify', msg: `bundletool validate 通过；build-apks 生成 ${splits.length} 个 APK（${splits.slice(0, 4).join('、')}${splits.length > 4 ? '…' : ''}）` })
      findings.push({ level: key.test ? 'warn' : 'ok', id: 'cert', msg: key.test ? '密钥绑定的是测试证书：正式发布请用 --ks 指定给 APK 签名的证书（走 Google Play 应用签名时，填 Play 控制台里的应用签名证书）' : '密钥已绑定 --ks 指定的签名证书' })
      findings.push({ level: 'warn', id: 'fi', msg: 'AAB 模式不做全文件清单（最终 APK 由 Play / bundletool 拆分，文件组成不确定）；防二次打包由签名证书绑定保证' })
    } finally {
      if (rec.work) rmSync(rec.work, { recursive: true, force: true })
    }
    for (const x of findings) log[x.level === 'warn' ? 'warn' : 'ok'](x.msg)
    log.info(`报告：${writeReport({ kind: 'android-aab', version: '1.0.0', buildId: rec.buildId, createdAt: new Date().toISOString(), target: basename(input), ok: true, errors: 0, warns: findings.filter((x) => x.level === 'warn').length, ms: Date.now() - t0, sizeDelta: statSync(out).size - statSync(input).size, findings })}`)
    log.ok(`输出 ${out}，用时 ${((Date.now() - t0) / 1000).toFixed(1)}s`)
    return { ...rec, output: out }
  } finally {
    if (!opts.keepWork) rmSync(work, { recursive: true, force: true })
  }
}
