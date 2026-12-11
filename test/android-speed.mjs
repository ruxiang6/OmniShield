// 安卓防变速多时钟源比对（游戏招标 GM-092）：原生核心经系统调用直接读内核时钟，与 libc / Java 看到的时钟比走速。
// 变速器用 test/fixtures/android-speed/speed.c（2 倍速），经 wrap.<包名> 属性 LD_PRELOAD 进应用进程（需 userdebug 模拟器 adb root）：
//   1. 不注入：运行 30 秒以上不误报 D12
//   2. 符号接管 libc 时钟函数（所有时钟加速）：命中 D12 clock（Java 各时钟）
//   3. 只加速单调时钟（引擎帧计时用的时钟，墙上时间不变）：新比对命中；原有「墙上时间 vs 文件修改时间」检测不命中
//   4. GG 式 inline hook（改写 libc 函数头）：命中 D12 clock libc-*，同时命中 D05 libc-inline
//   每种情况应用界面正常、进程存活
// 用法：ANDROID_SERIAL=emulator-5640 node test/android-speed.mjs
import { execFileSync, spawnSync } from 'child_process'
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'fs'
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
const W = mkdtempSync(join(tmpdir(), 'shield-speed-'))
const PKG = 'com.example.shielddemo'
const SDK = process.env.ANDROID_HOME || '/opt/homebrew/share/android-commandlinetools'
const NB = join(SDK, 'ndk', readdirSync(join(SDK, 'ndk')).sort().pop(), 'toolchains/llvm/prebuilt/darwin-x86_64/bin')
const abi = adb('shell', 'getprop', 'ro.product.cpu.abi').trim()
if (abi !== 'arm64-v8a') {
  console.error(`测试变速器只有 arm64 版（设备 ${abi}）`)
  process.exit(2)
}

// 变速器三个变体
const SRC = join(HERE, 'fixtures', 'android-speed', 'speed.c')
const libs = {}
for (const [k, def] of [['all', null], ['mono', 'MONO_ONLY'], ['inline', 'INLINE']]) {
  libs[k] = join(W, `libspeed_${k}.so`)
  execFileSync(join(NB, 'aarch64-linux-android29-clang'), ['-O2', '-shared', '-fPIC', ...(def ? [`-D${def}`] : []), SRC, '-o', libs[k]])
}

execFileSync('bash', [join(HERE, 'fixtures', 'android-demo', 'build.sh')], { stdio: 'ignore' })
const pol = join(W, 'p.json')
writeFileSync(pol, JSON.stringify({ runtime: { intervalSeconds: 5 }, android: { detections: { speedHack: { action: 'report' }, hook: { action: 'report' } } } }))
const apk = join(W, 's.apk')
const r = spawnSync(process.execPath, [join(HERE, '..', 'shield.mjs'), 'harden', join(HERE, 'fixtures', 'android-demo', 'build', 'demo.apk'), '--out', apk, '--policy', pol, '--debug'], { encoding: 'utf8', env: { ...process.env, SHIELD_BUILDS_DIR: join(W, 'builds') } })
if (r.status !== 0) {
  console.error(r.stdout, r.stderr)
  process.exit(1)
}

adb('root')
spawnSync('adb', ['-s', serial, 'wait-for-device'])
sleep(2000)
adb('uninstall', PKG)
adb('install', '-r', apk)
const shieldLog = () => adb('logcat', '-d', '-s', 'SLBShield:W')
// 运行一轮：可选注入变速器，等 secs 秒后取日志、界面、存活
const run = (lib, secs) => {
  adb('shell', 'am', 'force-stop', PKG)
  if (lib) {
    adb('push', lib, '/data/local/tmp/libspeed.so')
    adb('shell', 'chmod 755 /data/local/tmp/libspeed.so; chcon u:object_r:system_lib_file:s0 /data/local/tmp/libspeed.so')
    adb('shell', 'setprop', `wrap.${PKG}`, 'LD_PRELOAD=/data/local/tmp/libspeed.so')
  } else adb('shell', 'setprop', `wrap.${PKG}`, "''")
  adb('logcat', '-c')
  adb('shell', 'am', 'start', '-n', `${PKG}/.MainActivity`)
  sleep(secs * 1000)
  const pid = adb('shell', 'pidof', PKG).trim()
  const injected = pid ? adb('shell', 'cat', `/proc/${pid}/maps`).includes('libspeed') : false
  // 业务界面（业务 DEX 解密后才有）在任务栈里；不用界面截取，模拟器上其他应用可能弹到前台
  const ui = adb('shell', 'dumpsys', 'activity', 'activities').includes(`${PKG}/.MainActivity`)
  const log = shieldLog()
  if (process.env.DEBUG) console.log(`[${lib || 'none'}] pid=${pid} injected=${injected} ui=${ui}\n${log.split('\n').filter((l) => /hit /.test(l)).join('\n')}`)
  return { log, alive: !!pid, injected, ui }
}
const hits = (log, re) => (log.match(new RegExp(`hit ${re}[^\\n]*`, 'g')) || [])

// 1. 不注入
const a = run(null, 35)
check('不注入变速器运行 35 秒：不误报 D12，业务界面正常', !a.injected && a.alive && a.ui && !/hit D12/.test(a.log), a.injected ? '变速器残留在进程里' : hits(a.log, 'D12')[0] || '无 D12')

// 2. 全部时钟加速
const b = run(libs.all, 30)
const bc = hits(b.log, 'D12 speedHack clock')
check('符号接管 libc 时钟（2 倍速）：命中 D12 clock，Java 墙上 / 单调 / 含休眠时钟都偏离', b.injected && bc.some((l) => /java-wall/.test(l) && /java-nano/.test(l) && /java-elapsed/.test(l) && / 2\.0\d/.test(l)), b.injected ? bc[0] || '未命中' : '变速器没有注入进程')
check('全加速时应用界面正常、进程存活', b.alive && b.ui)

// 3. 只加速单调时钟
const c = run(libs.mono, 30)
const cc = hits(c.log, 'D12 speedHack clock')
const old = hits(c.log, 'D12 speedHack').filter((l) => !/clock/.test(l))
check('只加速单调时钟：多时钟比对命中（java-nano / java-uptime），墙上时间不误判', c.injected && cc.some((l) => /java-nano/.test(l) && /java-uptime/.test(l) && !/java-wall/.test(l)), c.injected ? cc[0] || '未命中' : '变速器没有注入进程')
check('只加速单调时钟：原有墙上时间检测确实不命中（新比对补上的场景）', c.injected && old.length === 0, old[0] || '原检测未命中')

// 4. inline hook libc
const d = run(libs.inline, 30)
const dc = hits(d.log, 'D12 speedHack clock')
check('inline hook libc 时钟函数：命中 D12 clock libc-*（原生经 libc 读的时钟偏离）', d.injected && dc.some((l) => /libc-monotonic/.test(l) && /libc-realtime/.test(l)), d.injected ? dc[0] || '未命中' : '变速器没有注入进程')
check('inline hook libc 时钟函数：同时命中 D05 libc-inline', /hit D05 hook libc-inline/.test(d.log), hits(d.log, 'D05')[0] || '未命中')
check('inline hook 时应用界面正常、进程存活', d.alive && d.ui)

adb('shell', 'setprop', `wrap.${PKG}`, "''")
adb('shell', 'rm', '-f', '/data/local/tmp/libspeed.so')
adb('uninstall', PKG)
adb('unroot')
rmSync(W, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
