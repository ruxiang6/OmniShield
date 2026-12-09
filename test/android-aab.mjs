// 安卓 AAB 加固测试（需要 bundletool 依赖目录与一台 arm64 设备 / 模拟器，ANDROID_SERIAL 指定）：
//   构建演示 AAB → 加固 → bundletool validate → 正版证书生成拆分包安装运行（业务界面出现）→ 攻击者证书生成拆分包（业务不运行）
import { execFileSync, spawnSync } from 'child_process'
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'fs'
import { homedir, tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const serial = process.env.ANDROID_SERIAL
if (!serial) {
  console.error('请设置 ANDROID_SERIAL')
  process.exit(2)
}
const { androidTools, testKeystore } = await import('../platforms/android/apk.mjs')
const { bundletoolDir } = await import('../platforms/android/aab.mjs')
const t = androidTools()
const BT = bundletoolDir()
const aapt2 = join(dirname(t.zipalign), 'aapt2')
const W = mkdtempSync(join(tmpdir(), 'shield-aab-test-'))
const adb = (...a) => spawnSync('adb', ['-s', serial, ...a], { encoding: 'utf8' }).stdout || ''
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
const btl = (...a) => spawnSync(t.java, ['-cp', `${BT}/*`, 'com.android.tools.build.bundletool.BundleToolMain', ...a], { encoding: 'utf8' })
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))

execFileSync('bash', [join(HERE, 'fixtures', 'android-demo', 'build-aab.sh')], { stdio: 'ignore', env: { ...process.env, JAVA: t.java } })
const aab = join(W, 'demo-shield.aab')
const r = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', join(HERE, 'fixtures', 'android-demo', 'build', 'demo.aab'), '--out', aab], { encoding: 'utf8' })
check('AAB 加固（含 bundletool validate 复检）', r.status === 0 && existsSync(aab), r.status ? r.stdout.split('\n').filter((l) => l.includes('✖')).join(' ') : '')
const k = testKeystore(t)
const atk = join(tmpdir(), 'shield-attacker.jks')
if (!existsSync(atk)) execFileSync(t.keytool, ['-genkeypair', '-keystore', atk, '-storepass', 'attack1', '-keypass', 'attack1', '-alias', 'a', '-keyalg', 'RSA', '-keysize', '2048', '-validity', '100', '-dname', 'CN=Attacker'])
const abi = adb('shell', 'getprop', 'ro.product.cpu.abi').trim()
const sdk = +adb('shell', 'getprop', 'ro.build.version.sdk').trim()
writeFileSync(join(W, 'spec.json'), JSON.stringify({ supportedAbis: [abi], supportedLocales: ['en-US'], screenDensity: 440, sdkVersion: sdk }))
const P = 'com.example.shielddemo'
const run = (name, ks, pass, alias) => {
  const apks = join(W, `${name}.apks`)
  btl('build-apks', `--bundle=${aab}`, `--output=${apks}`, `--aapt2=${aapt2}`, `--ks=${ks}`, `--ks-pass=pass:${pass}`, `--ks-key-alias=${alias}`, `--key-pass=pass:${pass}`)
  const dir = join(W, name)
  btl('extract-apks', `--apks=${apks}`, `--device-spec=${join(W, 'spec.json')}`, `--output-dir=${dir}`)
  const files = existsSync(dir) ? readdirSync(dir).map((f) => join(dir, f)) : []
  adb('uninstall', P)
  const inst = spawnSync('adb', ['-s', serial, 'install-multiple', ...files], { encoding: 'utf8' }).stdout || ''
  adb('logcat', '-c')
  adb('shell', 'am', 'start', '-n', `${P}/.MainActivity`)
  sleep(6000)
  const ui = adb('exec-out', 'uiautomator', 'dump', '/dev/tty')
  const crash = (adb('logcat', '-d').match(/(FATAL EXCEPTION|SLBShield)[^\n]*\n[^\n]*/g) || []).slice(0, 2).join(' | ')
  return { ok: /Success/.test(inst), files: files.length, ran: ui.includes('SHIELD_DEMO_OK'), why: `${inst.trim().split('\n').pop()} ${crash}`.slice(0, 300) }
}
if (!fail) {
  const a = run('legit', k.ks, k.storePass, k.alias)
  check(`正版证书生成拆分包（${a.files} 个）安装后业务正常运行`, a.ok && a.ran, a.ok && a.ran ? '' : a.why)
  const b = run('attacker', atk, 'attack1', 'a')
  check('攻击者证书生成拆分包：业务代码不运行', b.ok && !b.ran)
  adb('uninstall', P)
}
rmSync(W, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
