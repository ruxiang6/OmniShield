// 安卓构建插件回归（android-plugin/，需要 Gradle、Android SDK；设 ANDROID_SERIAL 时再上模拟器运行）
//   原版 assembleRelease（对照）→ 接入 → assembleRelease：加固完成、APK 里业务类与密钥串不再明文、用工程 release 证书签名、运行结果一致；
//   再次构建不重复加固；assembleDebug 不加固；bundleRelease（AAB）加固；Android Studio「Generate Signed APK」注入的签名生效；
//   enable=false 不加固；移除后 build.gradle 逐字节还原
// 用法：[ANDROID_SERIAL=<模拟器>] [GRADLE=<gradle 路径>] node test/android-gradle-plugin.mjs
import { spawnSync } from 'child_process'
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'fs'
import { tmpdir, homedir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const { install, uninstall } = await import(join(SHIELD, 'android-plugin', 'lib.mjs'))
const GRADLE = process.env.GRADLE || [join(homedir(), '.slb-shield/tools/gradle-8.11.1/bin/gradle')].find(existsSync) || 'gradle'
const SDK = process.env.ANDROID_HOME || '/opt/homebrew/share/android-commandlinetools'
const BT = join(SDK, 'build-tools', readdirSync(join(SDK, 'build-tools')).sort().pop())
const serial = process.env.ANDROID_SERIAL
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const sh = (cmd, a, o = {}) => spawnSync(cmd, a, { encoding: 'utf8', maxBuffer: 256 << 20, ...o })
const T = join(tmpdir(), 'shield-android-gradle')
rmSync(T, { recursive: true, force: true })
cpSync(join(HERE, 'fixtures', 'android-gradle'), T, { recursive: true })
writeFileSync(join(T, 'local.properties'), `sdk.dir=${SDK}\n`)
for (const [ks, cn] of [['demo.jks', 'Demo'], ['other.jks', 'Other']]) sh('keytool', ['-genkeypair', '-keystore', join(T, 'app', ks), '-storepass', 'demopass', '-keypass', 'demopass', '-alias', 'demo', '-keyalg', 'RSA', '-keysize', '2048', '-validity', '3650', '-dname', `CN=${cn}`])
const gradle = (...a) => {
  const r = sh(GRADLE, ['-p', T, '--console=plain', ...a], { timeout: 1200000 })
  return { ok: r.status === 0, log: r.stdout + r.stderr }
}
const apk = join(T, 'app/build/outputs/apk/release/app-release.apk')
// 包里全部 DEX 的内容（业务类名 / 密钥串是否明文）
const dexText = (pkg) => {
  const d = join(T, 'x-' + Math.random().toString(36).slice(2))
  mkdirSync(d)
  sh('unzip', ['-q', '-o', pkg, '-d', d])
  const all = []
  const walk = (p) => {
    for (const e of readdirSync(p, { withFileTypes: true })) {
      const q = join(p, e.name)
      if (e.isDirectory()) walk(q)
      else if (e.name.endsWith('.dex')) all.push(readFileSync(q))
    }
  }
  walk(d)
  rmSync(d, { recursive: true, force: true })
  return Buffer.concat(all).toString('latin1')
}
const cert = (pkg) => ((sh(join(BT, 'apksigner'), ['verify', '--print-certs', pkg]).stdout || '').match(/certificate SHA-256 digest: ([0-9a-f]+)/) || [])[1]
const ksCert = (ks) => (((sh('keytool', ['-list', '-v', '-keystore', join(T, 'app', ks), '-storepass', 'demopass']).stdout || '').match(/SHA256: ([0-9A-F:]+)/) || [])[1] || '').replace(/:/g, '').toLowerCase()
const run = (pkg) => {
  if (!serial) return null
  const adb = (...a) => sh('adb', ['-s', serial, ...a])
  adb('uninstall', 'com.example.gradledemo')
  adb('install', pkg)
  adb('shell', 'am', 'start', '-n', 'com.example.gradledemo/.MainActivity')
  sh('sleep', ['6'])
  adb('shell', 'uiautomator', 'dump', '/sdcard/gd.xml')
  const ui = adb('shell', 'cat', '/sdcard/gd.xml').stdout || ''
  adb('uninstall', 'com.example.gradledemo')
  return (ui.match(/GRADLE_DEMO_OK sign=[0-9a-f]+/) || [''])[0]
}

const b0 = gradle('assembleRelease')
const t0 = b0.ok ? dexText(apk) : ''
check('原版 assembleRelease（对照）：业务类与密钥串在 DEX 里明文可见', b0.ok && t0.includes('Lcom/example/gradledemo/MainActivity;') && t0.includes('GRADLE-SECRET-5521'), b0.ok ? '' : b0.log.split('\n').filter((l) => /error|FAIL/i.test(l)).slice(0, 3).join(' | '))
const o = b0.ok ? run(apk) : null
const demoCert = ksCert('demo.jks')

const buildFile = join(T, 'app', 'build.gradle')
const orig = readFileSync(buildFile, 'utf8')
const r = await install(T)
check('接入：slbshield/ 就位，app/build.gradle 末尾加了一行 apply from', existsSync(join(T, 'slbshield', 'engine', 'shield.mjs')) && r.patched.length === 1 && /apply from: "\$rootDir\/slbshield\/slbshield.gradle" \/\/ SLB-Shield/.test(readFileSync(buildFile, 'utf8')))
const b1 = gradle('assembleRelease')
const t1 = b1.ok ? dexText(apk) : ''
check('接入后 assembleRelease：构建日志显示加固完成', b1.ok && /\[SLB-Shield\] 加固完成/.test(b1.log), b1.ok ? '' : b1.log.split('\n').filter((l) => /SLB-Shield|error|FAIL/i.test(l)).slice(-4).join(' | '))
check('加固后的 APK：业务类与密钥串不再出现在 DEX 里', b1.ok && !t1.includes('Lcom/example/gradledemo/MainActivity;') && !t1.includes('GRADLE-SECRET-5521'))
check('加固后的 APK 用工程自己的 release 证书签名（apksigner 校验通过）', b1.ok && cert(apk) === demoCert && !!demoCert, `${cert(apk)?.slice(0, 16)} / ${demoCert.slice(0, 16)}`)
if (serial) check('模拟器上运行结果与原版一致', !!o && run(apk) === o, o || '原版未运行')
const b2 = gradle('assembleRelease')
const t2 = b2.ok ? dexText(apk) : ''
check('再次构建：不重复加固（产物仍是一份加固版、签名有效）', b2.ok && !t2.includes('Lcom/example/gradledemo/MainActivity;') && cert(apk) === demoCert && (b2.log.match(/加固完成/g) || []).length <= 1)
const bd = gradle('assembleDebug')
const dapk = join(T, 'app/build/outputs/apk/debug/app-debug.apk')
check('assembleDebug 不加固（运行调试不受影响）', bd.ok && !/\[SLB-Shield\] 加固/.test(bd.log) && dexText(dapk).includes('Lcom/example/gradledemo/MainActivity;'))
const bb = gradle('bundleRelease')
const aab = join(T, 'app/build/outputs/bundle/release/app-release.aab')
check('bundleRelease（AAB，上架 Google Play / 应用市场）同样加固', bb.ok && /\[SLB-Shield\] 加固完成/.test(bb.log) && existsSync(aab) && !dexText(aab).includes('Lcom/example/gradledemo/MainActivity;'), bb.ok ? '' : bb.log.split('\n').filter((l) => /SLB-Shield|error|FAIL/i.test(l)).slice(-4).join(' | '))
const otherCert = ksCert('other.jks')
const bi = gradle('assembleRelease', `-Pandroid.injected.signing.store.file=${join(T, 'app', 'other.jks')}`, '-Pandroid.injected.signing.store.password=demopass', '-Pandroid.injected.signing.key.alias=demo', '-Pandroid.injected.signing.key.password=demopass')
check('Android Studio「Generate Signed APK」注入的签名证书生效', bi.ok && cert(apk) === otherCert && !!otherCert)
const cfgFile = join(T, 'slbshield', 'config.json')
const cfg = JSON.parse(readFileSync(cfgFile, 'utf8'))
writeFileSync(cfgFile, JSON.stringify({ ...cfg, enable: false }))
const be = gradle('assembleRelease', '--rerun-tasks')
check('config.json enable=false：不加固', be.ok && !/\[SLB-Shield\] 加固完成/.test(be.log) && dexText(apk).includes('Lcom/example/gradledemo/MainActivity;'))
writeFileSync(cfgFile, JSON.stringify(cfg))
uninstall(T)
check('移除：app/build.gradle 与接入前逐字节一致，引擎已删', readFileSync(buildFile, 'utf8') === orig && !existsSync(join(T, 'slbshield', 'engine')))
rmSync(T, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
