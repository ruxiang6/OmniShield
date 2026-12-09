// 默认配置文件（包名_preferences）加密回归（F2）：系统框架设置界面（android.preference.PreferenceFragment）+ 业务代码
//   两个变体（无 / 有自定义 Application）× 开启 dataEncrypt.defaultPrefs：
//     设置项写入、业务代码与应用级 Context 读回一致；重启后设置界面读到加密存储里的值；磁盘上没有明文键名与值
//   从明文旧版本升级：旧值照常读出，之后的写入为密文；默认策略（不开启）时文件保持明文、行为不变
// 用法：ANDROID_SERIAL=emulator-5610 node test/android-prefs.mjs（需 userdebug 模拟器以读取应用数据目录）
import { execFileSync, spawnSync } from 'child_process'
import { writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const serial = process.env.ANDROID_SERIAL
if (!serial) {
  console.error('请设置 ANDROID_SERIAL')
  process.exit(2)
}
const adb = (...a) => spawnSync('adb', ['-s', serial, ...a], { encoding: 'utf8' }).stdout || ''
if (!/uid=0/.test(adb('shell', 'id'))) {
  spawnSync('adb', ['-s', serial, 'root'])
  spawnSync('adb', ['-s', serial, 'wait-for-device'])
}
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const PKG = 'com.example.prefsdemo'
const FILE = `/data/data/${PKG}/shared_prefs/${PKG}_preferences.xml`
const launch = () => {
  adb('shell', 'am', 'force-stop', PKG)
  adb('shell', 'am', 'start', '-n', `${PKG}/.MainActivity`)
  sleep(6000)
  const ui = adb('exec-out', 'uiautomator', 'dump', '/dev/tty')
  return (ui.match(/PREFS=[^"]*/) || [''])[0]
}
const install = (apk) => /Success/.test(adb('install', '-r', apk))

execFileSync('bash', [join(HERE, 'fixtures', 'android-prefs', 'build.sh')], { stdio: 'ignore' })
execFileSync('bash', [join(HERE, 'fixtures', 'android-prefs', 'build.sh'), 'app'], { stdio: 'ignore' })
const pol = join(tmpdir(), 'shield-prefs-on.json')
writeFileSync(pol, JSON.stringify({ android: { dataEncrypt: { sharedPreferences: true, defaultPrefs: true, sqlite: false } } }))
const harden = (src, out, policy) => spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', src, '--out', out, ...(policy ? ['--policy', policy] : [])], { encoding: 'utf8' })

for (const v of ['', '-app']) {
  const label = v ? '有自定义 Application' : '无自定义 Application'
  const src = join(HERE, 'fixtures', 'android-prefs', 'build', `prefs${v}.apk`)
  const out = join(tmpdir(), `shield-prefs${v}-on.apk`)
  const h = harden(src, out, pol)
  check(`${label}：加固（开启 defaultPrefs）`, h.status === 0 && /默认配置文件加密（F2）/.test(h.stdout), (h.stdout.match(/默认配置文件加密[^\n]*/) || [h.stderr.slice(-200)])[0])
  // 全新安装
  adb('uninstall', PKG)
  install(out)
  const r1 = launch()
  const r2 = launch()
  const disk = adb('shell', 'cat', FILE)
  check(`${label}：首次运行，设置界面写入与业务代码 / 应用级 Context 读回一致`, r1 === 'PREFS=1/DEF-SECRET-42/DEF-SECRET-42/https://bank.example/SETTING-SECRET-1/true/https://default', r1)
  check(`${label}：重启后设置界面读到加密存储里的值，计数延续`, r2 === 'PREFS=2/DEF-SECRET-42/DEF-SECRET-42/https://bank.example/SETTING-SECRET-2/true/https://bank.example/SETTING-SECRET-1', r2)
  check(`${label}：磁盘上的默认配置文件没有明文键名和值`, disk.length > 50 && !/SECRET|server_url|secret_token|launches|biometric|bank\.example/.test(disk) && /_e[\w-]{27}/.test(disk), disk.replace(/\s+/g, ' ').slice(0, 140))
  // 从明文旧版本升级
  adb('uninstall', PKG)
  install(src)
  launch()
  const plain = adb('shell', 'cat', FILE)
  install(out)
  const up = launch()
  const after = adb('shell', 'cat', FILE)
  check(`${label}：从明文版本升级，旧值照常读出（设置界面与业务代码）`, /SETTING-SECRET-1/.test(plain) && up === 'PREFS=2/DEF-SECRET-42/DEF-SECRET-42/https://bank.example/SETTING-SECRET-2/true/https://bank.example/SETTING-SECRET-1', up)
  check(`${label}：升级后再写入的条目为密文（启动次数、设置项）`, !/launches|server_url|SETTING-SECRET-2/.test(after) && /_e[\w-]{27}/.test(after), after.replace(/\s+/g, ' ').slice(0, 140))
}
// 默认策略：不开启时默认配置文件保持明文、行为与原版一致
{
  const src = join(HERE, 'fixtures', 'android-prefs', 'build', 'prefs.apk')
  const out = join(tmpdir(), 'shield-prefs-off.apk')
  const h = harden(src, out)
  adb('uninstall', PKG)
  install(out)
  const r = launch()
  const disk = adb('shell', 'cat', FILE)
  check('默认策略（不开启）：行为与原版一致、文件保持明文', h.status === 0 && r === 'PREFS=1/DEF-SECRET-42/DEF-SECRET-42/https://bank.example/SETTING-SECRET-1/true/https://default' && /server_url/.test(disk), r)
}
adb('uninstall', PKG)
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
