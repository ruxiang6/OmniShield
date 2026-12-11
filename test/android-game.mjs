// 安卓游戏反外挂补充（GM-094 / GM-096）：
//   1. 触摸来源：真实触摸（内核触摸屏设备事件，需 userdebug 模拟器 adb root）不误报；adb input 注入的点击命中 D22 injected-touch
//   2. 包装 Window.Callback 后业务界面与点击照常
//   3. 模拟器白名单：默认命中 D08；policy 的 detections.emulator.allow 填关键词后放行（不处置、只记日志）
// 用法：ANDROID_SERIAL=emulator-5640 node test/android-game.mjs
import { execFileSync, spawnSync } from 'child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const serial = process.env.ANDROID_SERIAL
if (!serial) {
  console.error('请设置 ANDROID_SERIAL')
  process.exit(2)
}
const adb = (...a) => spawnSync('adb', ['-s', serial, ...a], { encoding: 'utf8' }).stdout || ''
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const W = mkdtempSync(join(tmpdir(), 'shield-game-'))
const PKG = 'com.example.shielddemo'
execFileSync('bash', [join(HERE, 'fixtures', 'android-demo', 'build.sh')], { stdio: 'ignore' })
const build = (name, pol) => {
  const p = join(W, `${name}.json`)
  writeFileSync(p, JSON.stringify(pol))
  const out = join(W, `${name}.apk`)
  const r = spawnSync(process.execPath, [join(HERE, '..', 'shield.mjs'), 'harden', join(HERE, 'fixtures', 'android-demo', 'build', 'demo.apk'), '--out', out, '--policy', p, '--debug'], { encoding: 'utf8', env: { ...process.env, SHIELD_BUILDS_DIR: join(W, 'builds') } })
  return r.status === 0 ? out : null
}
const shieldLog = () => adb('logcat', '-d', '-s', 'SLBShield:W')
const launch = (apk) => {
  adb('uninstall', PKG)
  adb('install', '-r', apk)
  adb('logcat', '-c')
  adb('shell', 'am', 'start', '-n', `${PKG}/.MainActivity`)
  sleep(7000)
}
// 触摸屏设备（主屏）：getevent 里第一个带 ABS_MT_POSITION_X 的 virtio 触摸设备
adb('root')
spawnSync('adb', ['-s', serial, 'wait-for-device'])
sleep(2000)
const ge = adb('shell', 'getevent', '-pl')
const devs = []
let cur = null
for (const l of ge.split('\n')) {
  const m = /add device \d+: (\S+)/.exec(l)
  if (m) cur = m[1]
  if (/ABS_MT_POSITION_X/.test(l) && cur && !devs.includes(cur)) devs.push(cur)
}
let dev = null
const kernelTap = (d) => adb('shell', `sendevent ${d} 3 47 0; sendevent ${d} 3 57 7; sendevent ${d} 3 53 16000; sendevent ${d} 3 54 16000; sendevent ${d} 3 58 50; sendevent ${d} 1 330 1; sendevent ${d} 0 0 0; sendevent ${d} 3 57 4294967295; sendevent ${d} 1 330 0; sendevent ${d} 0 0 0`)

// 1 + 2
const a1 = build('touch', { android: { detections: { autoClicker: { action: 'report' } } } })
launch(a1)
const startLog = shieldLog()
const ui = adb('exec-out', 'uiautomator', 'dump', '/dev/tty')
// 多屏模拟器有多个虚拟触摸设备：挨个试，以应用确实收到真实触摸（调试日志 touch real）为准
let k = ''
for (const d of devs) {
  adb('logcat', '-c')
  kernelTap(d)
  sleep(1500)
  k = shieldLog()
  if (/touch real/.test(k)) {
    dev = d
    break
  }
}
check('真实触摸（内核触摸屏事件）送达应用且不误报', !!dev && !/D22/.test(k), dev ? (/D22/.test(k) ? k.match(/hit D22[^\n]*/)[0] : `设备 ${dev}`) : '真实触摸没有送达应用')
adb('shell', 'input', 'tap', '500', '900')
sleep(2000)
const i = shieldLog()
check('adb input 注入的点击命中 D22（injected-touch）', /hit D22 autoClicker injected-touch/.test(i), (i.match(/hit D22[^\n]*/) || [''])[0])
const alive = adb('shell', 'pidof', PKG).trim().length > 0
check('包装 Window.Callback 后业务界面正常、点击后进程存活', ui.includes('SHIELD_DEMO_OK') && alive)
// 3. 模拟器白名单
check('模拟器默认命中 D08', /hit D08 emulator/.test(startLog))
const model = adb('shell', 'getprop', 'ro.product.model').trim().toLowerCase()
const a2 = build('allow', { android: { detections: { emulator: { action: 'report', allow: [model] } } } })
launch(a2)
const e1 = shieldLog()
check('白名单（按型号关键词）放行：不再命中 D08，只记日志', !/hit D08 emulator/.test(e1) && /emulator allowed/.test(e1), `allow=${model}`)
adb('uninstall', PKG)
adb('unroot')
rmSync(W, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
