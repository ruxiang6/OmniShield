// 组件防非授权调用回归（BK-074 / JR/T 0092 5.3.2 a）：样本应用含 启动页 / 误导出的内部界面 / deeplink / 误导出的服务 / 无权限 ContentProvider / 开机广播
//   加固（componentGuard.mode=auto）→ 报告审计分级正确；设备上：其它应用（adb shell 身份）调用内部界面 / 服务 / Provider 被系统拒绝，
//   启动页与 deeplink 照常可用；同签名的调用方应用仍能调用；对照：未加固版其它应用可直接调用
// 用法：ANDROID_SERIAL=emulator-5610 node test/android-components.mjs
import { execFileSync, spawnSync } from 'child_process'
import { join, dirname } from 'path'
import { tmpdir } from 'os'
import { writeFileSync } from 'fs'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const serial = process.env.ANDROID_SERIAL
if (!serial) {
  console.error('请设置 ANDROID_SERIAL')
  process.exit(2)
}
const adb = (...a) => { const r = spawnSync('adb', ['-s', serial, ...a], { encoding: 'utf8' }); return (r.stdout || '') + (r.stderr || '') }
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const F = join(HERE, 'fixtures', 'android-components')
execFileSync('bash', [join(F, 'build.sh')], { stdio: 'ignore' })
const PKG = 'com.example.comp'
const pol = join(tmpdir(), 'shield-comp-pol.json')
writeFileSync(pol, JSON.stringify({ android: { componentGuard: { mode: 'auto' } } }))
const out = join(tmpdir(), 'shield-comp.apk')
const h = spawnSync(process.execPath, [join(HERE, '..', 'shield.mjs'), 'harden', join(F, 'build', 'comp.apk'), '--out', out, '--policy', pol], { encoding: 'utf8', env: { ...process.env, SHIELD_BUILDS_DIR: join(tmpdir(), 'shield-comp-builds') } })
const rep = h.stdout
check('加固通过；审计：内部界面 / 服务 / Provider 加 signature 权限，启动页 / deeplink / 开机广播只记录', h.status === 0 && /3 个内部组件加了 signature 级权限/.test(rep) && /InternalActivity/.test(rep) && /SyncService/.test(rep) && /DataProvider/.test(rep) && /MainActivity：启动入口/.test(rep) && /LinkActivity：deeplink/.test(rep) && /BootReceiver：系统广播/.test(rep), (rep.match(/组件防非授权调用[^\n]*/) || [''])[0].slice(0, 160))
const reportOnly = spawnSync(process.execPath, [join(HERE, '..', 'shield.mjs'), 'harden', join(F, 'build', 'comp.apk'), '--out', join(tmpdir(), 'shield-comp-r.apk')], { encoding: 'utf8', env: { ...process.env, SHIELD_BUILDS_DIR: join(tmpdir(), 'shield-comp-builds') } }).stdout
check('默认策略（report）只审计不改：提示 3 个疑似内部组件暴露', /3 个组件疑似内部组件却对外暴露/.test(reportOnly) && !/加了 signature 级权限/.test(reportOnly))

const probe = () => {
  adb('logcat', '-c')
  const act = adb('shell', 'am', 'start', '-W', '-n', `${PKG}/.InternalActivity`)
  sleep(1500)
  const svc = adb('shell', 'am', 'startservice', '-n', `${PKG}/.SyncService`)
  const prov = adb('shell', 'content', 'query', '--uri', `content://${PKG}.data/x`)
  const main = adb('shell', 'am', 'start', '-W', '-n', `${PKG}/.MainActivity`)
  sleep(1500)
  const link = adb('shell', 'am', 'start', '-W', '-a', 'android.intent.action.VIEW', '-d', 'compdemo://x')
  sleep(1500)
  const log = adb('logcat', '-d')
  return { act, svc, prov, main, link, log }
}
const denied = (s) => /Permission Denial|SecurityException|requires? (permission )?com\.example\.comp\.permission/i.test(s)
// 对照：未加固版
adb('uninstall', PKG)
adb('install', join(F, 'build', 'comp.apk'))
const p0 = probe()
check('对照（未加固）：其它应用能直接拉起内部界面、启动服务、读出 Provider 数据', !denied(p0.act) && /opened InternalActivity/.test(p0.log) && !denied(p0.svc) && /TOKEN-XYZ/.test(p0.prov))
// 加固版
adb('uninstall', PKG)
check('加固版安装', /Success/.test(adb('install', out)))
const p1 = probe()
check('其它应用调用内部界面被系统拒绝', denied(p1.act) && !/opened InternalActivity/.test(p1.log), (p1.act.match(/Permission Denial[^\n]*|SecurityException[^\n]*/) || [''])[0].slice(0, 120))
check('其它应用启动内部服务被系统拒绝', denied(p1.svc) && !/service started/.test(p1.log))
check('其它应用读 ContentProvider 被系统拒绝（数据读不到）', denied(p1.prov) && !/TOKEN-XYZ/.test(p1.prov))
check('启动页、deeplink 照常可用', !denied(p1.main) && /Status: ok|Complete/.test(p1.main) && !denied(p1.link) && /opened LinkActivity/.test(p1.log))
// 同签名调用方
adb('uninstall', 'com.example.caller')
adb('install', join(F, 'build', 'caller.apk'))
adb('logcat', '-c')
adb('shell', 'am', 'start', '-W', '-n', 'com.example.caller/.MainActivity')
sleep(3000)
const cr = (adb('logcat', '-d', '-s', 'CALLER_RESULT:I').match(/CALLER_RESULT[^\n]*/) || [''])[0]
check('同签名的调用方应用仍能调用内部界面与 Provider', /activity=ok/.test(cr) && /provider=TOKEN-XYZ/.test(cr), cr.replace(/^.*CALLER_RESULT:?\s*/, ''))
adb('uninstall', 'com.example.caller')
adb('uninstall', PKG)
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
