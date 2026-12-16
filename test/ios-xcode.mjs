// iOS Xcode 插件回归（需要 Xcode 与 iOS 模拟器）：fixtures/ios-xcode（Swift + ObjC + C）
//   原版 Release 构建运行 → 接入（xcode-plugin/lib.mjs，与 Xcode 包插件 / 客户端同一份代码）→ 普通 Release 构建（不加任何参数）：
//   Swift 整模块编译器级混淆 + 字符串加密、C / ObjC 经 omni-clang、运行时防护静态库链入；模拟器上结果与原版逐字一致；
//   密钥串 / 防护特征串不再明文；调试器附加时加固版退出、原版照常；Debug 构建不受影响；
//   只混淆关键函数（Swift 名 Signer.sign）、关闭控制流混淆两种配置；已有 OTHER_LDFLAGS 的工程接入 / 移除；移除后 pbxproj 逐字节还原
// 用法：node test/ios-xcode.mjs
import { spawnSync } from 'child_process'
import { cpSync, existsSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const { install, uninstall } = await import(join(SHIELD, 'xcode-plugin', 'lib.mjs'))
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const sh = (cmd, a, o = {}) => spawnSync(cmd, a, { encoding: 'utf8', maxBuffer: 64 << 20, ...o })
const dev = (/\(([0-9A-F-]{36})\)/.exec((sh('xcrun', ['simctl', 'list', 'devices', 'available']).stdout || '').split('\n').find((l) => /iPhone/.test(l)) || '') || [])[1]
if (!dev) {
  console.log('- 跳过（没有可用的 iOS 模拟器）')
  process.exit(0)
}
sh('xcrun', ['simctl', 'boot', dev])
sh('xcrun', ['simctl', 'bootstatus', dev, '-b'])
const BUNDLE = 'com.example.XcDemo'
const T = join(tmpdir(), 'shield-ios-xcode')
const fresh = () => {
  rmSync(T, { recursive: true, force: true })
  cpSync(join(HERE, 'fixtures', 'ios-xcode'), T, { recursive: true })
}
const build = (cfg, out) => {
  rmSync(join(T, out), { recursive: true, force: true })
  const r = sh('xcodebuild', ['-project', join(T, 'XcDemo.xcodeproj'), '-target', 'XcDemo', '-configuration', cfg, '-sdk', 'iphonesimulator', 'ARCHS=arm64', `SYMROOT=${join(T, out)}`, 'build'], { cwd: T })
  const log = r.stdout + r.stderr
  return { ok: /BUILD SUCCEEDED/.test(log), log, app: join(T, out, `${cfg}-iphonesimulator`, 'XcDemo.app') }
}
const run = (app) => {
  sh('xcrun', ['simctl', 'terminate', dev, BUNDLE])
  sh('xcrun', ['simctl', 'uninstall', dev, BUNDLE])
  sh('xcrun', ['simctl', 'install', dev, app])
  const r = sh('xcrun', ['simctl', 'launch', '--console-pty', dev, BUNDLE], { timeout: 7000 })
  sh('xcrun', ['simctl', 'terminate', dev, BUNDLE])
  return ((r.stdout || '').match(/XCDEMO[^\r\n]*/) || [''])[0]
}
const plain = (app) => (sh('strings', ['-a', join(app, 'XcDemo')]).stdout || '').split('\n').filter((l) => /SWIFT-SECRET-7781|hi-%@-%lu|\/Applications\/Cydia|MobileSubstrate/.test(l))
// 调试器附加：防护默认「退出应用」——附加后 10 秒进程是否还在
const underDebugger = (app) => {
  sh('xcrun', ['simctl', 'terminate', dev, BUNDLE])
  sh('xcrun', ['simctl', 'uninstall', dev, BUNDLE])
  sh('xcrun', ['simctl', 'install', dev, app])
  const pid = ((sh('xcrun', ['simctl', 'launch', '--wait-for-debugger', dev, BUNDLE]).stdout || '').match(/(\d+)\s*$/) || [])[1]
  if (!pid) return 'no-pid'
  const l = spawnSync('lldb', ['-p', pid, '-o', 'process continue', '-o', 'shell sleep 10', '-o', 'process status', '-o', 'quit'], { encoding: 'utf8', timeout: 40000 })
  sh('xcrun', ['simctl', 'terminate', dev, BUNDLE])
  return /exited with status/.test(l.stdout || '') ? 'exited' : 'running'
}

fresh()
const pbxOrig = readFileSync(join(T, 'XcDemo.xcodeproj', 'project.pbxproj'), 'utf8')
const o = build('Release', 'b0')
const oOut = o.ok ? run(o.app) : ''
check('原版 Release 构建运行（对照）', /XCDEMO sign=[0-9a-f]{8} c=\d+ oc=/.test(oOut), oOut)
check('原版可执行文件里密钥串明文可见（对照）', plain(o.app).length >= 2, plain(o.app).join(' | '))

const r = await install(T)
const pbx = readFileSync(join(T, 'XcDemo.xcodeproj', 'project.pbxproj'), 'utf8')
check('接入：只改 Release（工程级编译器包装 + App 目标链接防护库），真机 / 模拟器防护库已生成', r.changed === 2 && (pbx.match(/SWIFT_EXEC = /g) || []).length === 1 && /-force_load/.test(pbx) && existsSync(join(T, 'slbshield', 'lib', 'libslbguard-iphoneos.a')) && existsSync(join(T, 'slbshield', 'lib', 'libslbguard-iphonesimulator.a')), `改动 ${r.changed} 个配置`)
const h = build('Release', 'b1')
const sw = (h.log.match(/omni-swiftc: 已混淆 Swift 模块[^\n]*/) || [''])[0]
check('Release 构建（不加任何参数）：Swift 模块被混淆、字符串加密', h.ok && /字符串加密 [1-9]/.test(sw), sw || h.log.split('\n').filter((l) => /error/.test(l)).slice(0, 3).join(' | '))
const cst = existsSync(join(T, 'slbshield', 'reports', 'last-build.jsonl')) ? readFileSync(join(T, 'slbshield', 'reports', 'last-build.jsonl'), 'utf8') : ''
check('C / ObjC 经 omni-clang 编译（mix.c、OcHelper.m 有统计）', /mix\.c/.test(cst) && /OcHelper\.m/.test(cst))
const hOut = h.ok ? run(h.app) : ''
check('模拟器上运行结果与原版逐字一致', hOut === oOut && !!hOut, hOut)
check('密钥串、格式串、越狱路径、注入特征在可执行文件里都找不到', h.ok && plain(h.app).length === 0, plain(h.app).join(' | '))
check('运行时防护生效：调试器附加后加固版退出、原版照常运行', underDebugger(h.app) === 'exited' && underDebugger(o.app) === 'running')
// 防截屏（ios.screenProtect，默认关）：模拟用户截屏（Simulator「Device → Trigger Screenshot」，走系统截图服务，存进相册）
const DCIM = join(process.env.HOME, 'Library/Developer/CoreSimulator/Devices', dev, 'data/Media/DCIM')
const brightness = (f) => +(sh('python3', ['-I', '-c', `from PIL import Image, ImageStat\nprint(sum(ImageStat.Stat(Image.open(${JSON.stringify(f)}).convert('L')).mean))`]).stdout || -1)
const userShot = (app) => {
  sh('xcrun', ['simctl', 'terminate', dev, BUNDLE])
  sh('xcrun', ['simctl', 'install', dev, app])
  sh('xcrun', ['simctl', 'launch', dev, BUNDLE])
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 4000)
  const fb = join(T, 'fb.png')
  sh('xcrun', ['simctl', 'io', dev, 'screenshot', fb])
  sh('open', ['-a', 'Simulator'])
  sh('osascript', ['-e', 'tell application "Simulator" to activate', '-e', 'delay 0.5', '-e', 'tell application "System Events" to tell process "Simulator" to click menu item "Trigger Screenshot" of menu 1 of menu bar item "Device" of menu bar 1'])
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 4000)
  const f = (sh('find', [DCIM, '-name', '*.PNG', '-newer', fb]).stdout || '').trim().split('\n').filter(Boolean).pop()
  sh('xcrun', ['simctl', 'terminate', dev, BUNDLE])
  return { screen: brightness(fb), user: f ? brightness(f) : -1 }
}
const s0 = userShot(h.app)
check('防截屏默认关闭：用户截屏能截到内容（不误伤正常截图）', s0.user > 100 && s0.screen > 100, `截屏亮度 ${s0.user.toFixed(0)}`)
writeFileSync(join(T, 'slbshield', 'policy.json'), JSON.stringify({ ios: { screenProtect: true } }))
const sp = build('Release', 'bs')
const s1 = sp.ok ? userShot(sp.app) : { user: -1, screen: -1 }
check('开启 ios.screenProtect：用户截屏全黑，屏幕上照常显示（防护库按新策略自动重建）', sp.ok && /已生成运行时防护库/.test(sp.log) && s1.user >= 0 && s1.user < 5 && s1.screen > 100, `截屏亮度 ${s1.user.toFixed(0)}，屏幕亮度 ${s1.screen.toFixed(0)}`)
check('开启防截屏后功能不变（运行结果一致）', sp.ok && run(sp.app) === oOut)
writeFileSync(join(T, 'slbshield', 'policy.json'), JSON.stringify({ ios: { detections: {} } }))

const d = build('Debug', 'bd')
check('Debug 构建不加固（无混淆输出，照常运行）', d.ok && !/omni-swiftc: 已混淆/.test(d.log) && run(d.app) === oOut)

// 只混淆关键函数（Swift 名）/ 关闭控制流混淆
const cfgFile = join(T, 'slbshield', 'config.json')
const cfg = JSON.parse(readFileSync(cfgFile, 'utf8'))
writeFileSync(cfgFile, JSON.stringify({ ...cfg, nativeObfuscation: 'key', keyFunctions: ['Signer.sign'] }, null, 2))
const k = build('Release', 'bk')
const kn = +((/已混淆 Swift 模块（\d+ 个文件，(\d+) 个函数/.exec(k.log) || [])[1] || -1)
check('只混淆关键函数 Signer.sign（Swift 改编名可匹配）：只处理 1 个 Swift 函数，结果一致', k.ok && kn === 1 && run(k.app) === oOut, `函数 ${kn}`)
writeFileSync(cfgFile, JSON.stringify({ ...cfg, nativeObfuscation: 'off' }, null, 2))
const f = build('Release', 'bf')
check('关闭控制流混淆：仍做字符串加密，结果一致', f.ok && /指令替换 0、块分裂 0、虚假控制流 0/.test(f.log) && /字符串加密 [1-9]/.test(f.log) && run(f.app) === oOut && plain(f.app).length === 0)

uninstall(T)
check('移除：pbxproj 与接入前逐字节一致', readFileSync(join(T, 'XcDemo.xcodeproj', 'project.pbxproj'), 'utf8') === pbxOrig)

// 已有 OTHER_LDFLAGS 的工程：接入后保留原值并追加，移除后原值仍在
fresh()
const pf = join(T, 'XcDemo.xcodeproj', 'project.pbxproj')
const withLd = readFileSync(pf, 'utf8').replace(/(\t\t\t\tGENERATE_INFOPLIST_FILE = YES;\n)/g, '$1\t\t\t\tOTHER_LDFLAGS = "-ObjC";\n')
writeFileSync(pf, withLd)
await install(T)
const p2 = readFileSync(pf, 'utf8')
check('已有 OTHER_LDFLAGS（-ObjC）：接入后原值保留并追加防护库', /"-ObjC",\n\t\t\t\t\t"-force_load",\n\t\t\t\t\t"\$\(SLBSHIELD_GUARD_LIB\)"/.test(p2) && build('Release', 'bl').ok)
uninstall(T)
const p3 = readFileSync(pf, 'utf8')
check('移除后 -ObjC 仍在、防护库已去掉', /"-ObjC"/.test(p3) && !/SLBSHIELD/.test(p3))
rmSync(T, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
