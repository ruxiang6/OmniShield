// iOS 虚拟定位回归（BK-060 / F7，iOS 17+ 模拟器）：
//   1. 安装包加固（mockLocation = exit）：代理回调、manager.location、iOS 17 CLLocationUpdate.liveUpdates 三种取坐标方式读到模拟位置都被拦截；
//      同一 App 按 ignore 加固作对照（三种方式照常输出坐标）
//   2. iOS 15 以下的判断（测试开关跳过系统来源字段）：防护库注入原版 App —— 正常小范围移动不误报、瞬移（北京 → 上海）命中、
//      虚拟定位插件特征（加载了名为 LocSim 的动态库）命中
//   3. Swift 源码模式防护：同样的拦截、对照与瞬移判断
// 用法：node test/ios-location.mjs [iOS 17+ 模拟器 UDID，默认启动一台 iOS 17.5 / 18 的模拟器，测完关闭]
import { execFileSync, spawnSync } from 'child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const FX = join(HERE, 'fixtures', 'ios-location')
const BID = 'com.slbshield.loctest'
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const W = mkdtempSync(join(tmpdir(), 'shield-iosloc-'))
const sh = (...a) => execFileSync(a[0], a.slice(1), { encoding: 'utf8' })
let sim = process.argv[2]
let booted = false
if (!sim) {
  const list = sh('xcrun', 'simctl', 'list', 'devices', 'available')
  for (const v of ['17.5', '18.0', '17.4', '17.2', '18.6']) {
    const sec = list.split(`-- iOS ${v} --`)[1]
    const id = sec && (/iPhone[^\n]*\(([0-9A-F-]{36})\)/.exec(sec.split('-- ')[0]) || [])[1]
    if (id) { sim = id; break }
  }
  if (!sim) { console.error('没有 iOS 17+ 模拟器'); process.exit(2) }
  if (!/Booted/.test(sh('xcrun', 'simctl', 'list', 'devices').split('\n').find((l) => l.includes(sim)) || '')) {
    spawnSync('xcrun', ['simctl', 'boot', sim])
    booted = true
  }
  spawnSync('xcrun', ['simctl', 'bootstatus', sim, '-b'])
}
const sdk = sh('xcrun', '--sdk', 'iphonesimulator', '--show-sdk-path').trim()
const arch = process.arch === 'arm64' ? 'arm64' : 'x86_64'
// 测试 App
const app = join(W, 'LocTest.app')
mkdirSync(app)
sh('xcrun', 'swiftc', '-sdk', sdk, '-target', `${arch}-apple-ios17.0-simulator`, '-O', join(FX, 'main.swift'), '-o', join(app, 'LocTest'))
copyFileSync(join(FX, 'Info.plist'), join(app, 'Info.plist'))
sh('codesign', '-s', '-', '-f', app)
const run = (mode, env = {}) => {
  const r = spawnSync('xcrun', ['simctl', 'launch', '--console-pty', sim, BID, mode], { encoding: 'utf8', timeout: 90000, env: { ...process.env, ...env } })
  return (r.stdout || '').replace(/\r/g, '')
}
const install = (a) => {
  spawnSync('xcrun', ['simctl', 'uninstall', sim, BID])
  sh('xcrun', 'simctl', 'install', sim, a)
  spawnSync('xcrun', ['simctl', 'privacy', sim, 'grant', 'location-always', BID])
  run('delegate') // 预热：安装后第一次启动时定位服务准备较慢，结果不计
}
spawnSync('xcrun', ['simctl', 'location', sim, 'set', '39.9042,116.4074'])

// 1. 安装包加固
const harden = (action) => {
  const pol = join(W, `pol-${action}.json`)
  writeFileSync(pol, JSON.stringify({ ios: { detections: { mockLocation: { action } } } }))
  const out = join(W, action, 'LocTest.app')
  const r = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', app, '--target', 'ios', '--out', out, '--policy', pol], { encoding: 'utf8' })
  if (r.status) console.log(r.stdout.split('\n').filter((l) => l.includes('✖')).join('\n'))
  return out
}
install(harden('ignore'))
const ctl = Object.fromEntries(['delegate', 'live', 'property'].map((m) => [m, run(m)]))
check('对照（mockLocation = ignore）：加固后三种取坐标方式照常输出', /DELEGATE 39\.9042/.test(ctl.delegate) && /LIVE 39\.9042/.test(ctl.live) && /PROPERTY 39\.9042/.test(ctl.property) && Object.values(ctl).every((o) => o.includes('DONE')))
install(harden('exit'))
for (const [m, tag, label] of [['delegate', 'DELEGATE', '代理回调 didUpdateLocations'], ['live', 'LIVE', 'iOS 17 CLLocationUpdate.liveUpdates'], ['property', 'PROPERTY', 'manager.location 属性']]) {
  const o = run(m)
  check(`模拟位置（iOS 15+ 来源字段）：${label} 读坐标时被拦截`, !o.includes(tag) && !o.includes('DONE'), o.trim().replace(/\n/g, ' ').slice(0, 100))
}

// 2. iOS 15 以下的判断：测试开关跳过来源字段，防护库注入原版 App
{
  const { objcGuard } = await import('../platforms/ios/guard.mjs')
  const { loadPolicy } = await import('../core/util.mjs').catch(() => ({}))
  const base = JSON.parse(execFileSync('cat', [join(SHIELD, 'policy.json')], { encoding: 'utf8' }))
  for (const k of Object.keys(base.ios.detections)) if (!k.startsWith('_')) base.ios.detections[k] = { ...base.ios.detections[k], action: 'ignore' }
  base.ios.detections.mockLocation = { action: 'exit' }
  void loadPolicy
  writeFileSync(join(W, 'guard.m'), objcGuard(base, 'test', { testNoSim: true }))
  const gl = join(W, 'libguard.dylib')
  const cc = spawnSync('xcrun', ['clang', '-fobjc-arc', '-dynamiclib', '-w', '-isysroot', sdk, '-target', `${arch}-apple-ios17.0-simulator`, join(W, 'guard.m'), '-framework', 'Foundation', '-framework', 'UIKit', '-o', gl], { encoding: 'utf8' })
  check('防护库（测试开关）编译', cc.status === 0, cc.stderr.slice(-300))
  writeFileSync(join(W, 'e.c'), 'int slb_locsim_marker;\n')
  const plug = join(W, 'LocSim.dylib')
  sh('xcrun', 'clang', '-dynamiclib', '-isysroot', sdk, '-target', `${arch}-apple-ios17.0-simulator`, join(W, 'e.c'), '-o', plug)
  spawnSync('codesign', ['-s', '-', '-f', gl])
  spawnSync('codesign', ['-s', '-', '-f', plug])
  install(app)
  // 正常移动：几十米范围内变化，不误报
  const moveSteps = ['39.9043,116.4075', '39.9045,116.4078', '39.9047,116.4080']
  const t1 = spawnSync('bash', ['-c', `(sleep 3; ${moveSteps.map((p) => `xcrun simctl location ${sim} set ${p}; sleep 2`).join('; ')}) & SIMCTL_CHILD_DYLD_INSERT_LIBRARIES=${gl} xcrun simctl launch --console-pty ${sim} ${BID} track; wait`], { encoding: 'utf8', timeout: 90000 })
  const o1 = (t1.stdout || '').replace(/\r/g, '')
  check('正常小范围移动不误报（多次定位、来源字段跳过）', (o1.match(/DELEGATE/g) || []).length >= 3 && o1.includes('DONE'), `${(o1.match(/DELEGATE/g) || []).length} 次定位`)
  // 瞬移：北京 → 上海（约 1070 公里）几秒内
  spawnSync('xcrun', ['simctl', 'location', sim, 'set', '39.9042,116.4074'])
  const t2 = spawnSync('bash', ['-c', `(sleep 4; xcrun simctl location ${sim} set 31.2304,121.4737) & SIMCTL_CHILD_DYLD_INSERT_LIBRARIES=${gl} xcrun simctl launch --console-pty ${sim} ${BID} track; wait`], { encoding: 'utf8', timeout: 90000 })
  const o2 = (t2.stdout || '').replace(/\r/g, '')
  check('瞬移（北京 → 上海，几秒内）被拦截', /DELEGATE 39\.904/.test(o2) && !/DELEGATE 31\.23/.test(o2) && !o2.includes('DONE'), o2.trim().replace(/\n/g, ' ').slice(0, 100))
  // 插件特征：加载了名为 LocSim 的动态库
  spawnSync('xcrun', ['simctl', 'location', sim, 'set', '39.9042,116.4074'])
  const o3 = run('delegate', { SIMCTL_CHILD_DYLD_INSERT_LIBRARIES: `${gl}:${plug}` })
  check('虚拟定位插件特征（已加载 LocSim 动态库）被拦截', !o3.includes('DELEGATE') && !o3.includes('DONE'), o3.trim().replace(/\n/g, ' ').slice(0, 100))
}
// 3. Swift 源码模式防护（swiftGuard，与 App 源码一起编译）
{
  const { swiftGuard } = await import('../platforms/ios/guard.mjs')
  const base = JSON.parse(execFileSync('cat', [join(SHIELD, 'policy.json')], { encoding: 'utf8' }))
  for (const k of Object.keys(base.ios.detections)) if (!k.startsWith('_')) base.ios.detections[k] = { ...base.ios.detections[k], action: 'ignore' }
  const build = (action, extra = {}) => {
    base.ios.detections.mockLocation = { action }
    const g = swiftGuard(base, 'test', extra)
    const d = join(W, `sw-${action}${extra.testNoSim ? '-nosim' : ''}`)
    const a = join(d, 'LocTest.app')
    mkdirSync(a, { recursive: true })
    writeFileSync(join(d, 'guard.swift'), g.code)
    writeFileSync(join(d, 'main.swift'), execFileSync('cat', [join(FX, 'main.swift')], { encoding: 'utf8' }).replace('setvbuf(stdout, nil, _IONBF, 0)', 'setvbuf(stdout, nil, _IONBF, 0)\n' + g.start))
    const r = spawnSync('xcrun', ['swiftc', '-sdk', sdk, '-target', `${arch}-apple-ios17.0-simulator`, '-O', join(d, 'main.swift'), join(d, 'guard.swift'), '-o', join(a, 'LocTest')], { encoding: 'utf8' })
    if (r.status) console.log(r.stderr.slice(-400))
    copyFileSync(join(FX, 'Info.plist'), join(a, 'Info.plist'))
    spawnSync('codesign', ['-s', '-', '-f', a])
    return a
  }
  spawnSync('xcrun', ['simctl', 'location', sim, 'set', '39.9042,116.4074'])
  install(build('ignore'))
  const c = ['delegate', 'live', 'property'].map((m) => run(m))
  check('Swift 源码模式对照（ignore）：三种方式照常输出', /DELEGATE 39\.9042/.test(c[0]) && /LIVE 39\.9042/.test(c[1]) && /PROPERTY 39\.9042/.test(c[2]))
  install(build('exit'))
  const e = ['delegate', 'live', 'property'].map((m) => run(m))
  check('Swift 源码模式：代理回调 / CLLocationUpdate / manager.location 读到模拟位置都被拦截', !/DELEGATE|LIVE|PROPERTY|DONE/.test(e.join('')), e.map((x) => x.trim().slice(0, 30)).join(' | '))
  install(build('exit', { testNoSim: true }))
  const t1 = spawnSync('bash', ['-c', `(sleep 3; xcrun simctl location ${sim} set 39.9045,116.4078; sleep 2; xcrun simctl location ${sim} set 39.9047,116.4080; sleep 2) & xcrun simctl launch --console-pty ${sim} ${BID} track; wait`], { encoding: 'utf8', timeout: 90000 })
  const o1 = (t1.stdout || '').replace(/\r/g, '')
  spawnSync('xcrun', ['simctl', 'location', sim, 'set', '39.9042,116.4074'])
  const t2 = spawnSync('bash', ['-c', `(sleep 4; xcrun simctl location ${sim} set 31.2304,121.4737) & xcrun simctl launch --console-pty ${sim} ${BID} track; wait`], { encoding: 'utf8', timeout: 90000 })
  const o2 = (t2.stdout || '').replace(/\r/g, '')
  check('Swift 源码模式（测试开关）：正常移动不误报、瞬移被拦截', (o1.match(/DELEGATE/g) || []).length >= 2 && o1.includes('DONE') && /DELEGATE 39\.904/.test(o2) && !/DELEGATE 31\.23/.test(o2) && !o2.includes('DONE'), `移动 ${(o1.match(/DELEGATE/g) || []).length} 次定位；瞬移 ${o2.includes('DONE') ? '未拦截' : '已拦截'}`)
}
spawnSync('xcrun', ['simctl', 'uninstall', sim, BID])
if (booted) spawnSync('xcrun', ['simctl', 'shutdown', sim])
rmSync(W, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
