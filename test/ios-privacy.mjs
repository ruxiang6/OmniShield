// iOS 隐私合规检测实测（IPA 加固流程里自动执行，对原包分析；需要 Xcode，不需要运行模拟器）：
//   对照：fixtures/ios-xcode 原样 + 读写 UserDefaults + 包内 PrivacyInfo.xcprivacy 声明了 UserDefaults → 不应报任何 error
//   正样本：同一工程追加——请求定位但 Info.plist 无定位用途说明、读剪贴板、读 IDFA 却没用 ATT、读写 UserDefaults 却没有隐私清单、
//          写了相机用途说明却不用相机、关闭 ATS（NSAllowsArbitraryLoads）、含友盟同名类（模拟静态链接的 SDK）
//   每一项结论都要出现在加固报告里；加固照常完成（合规问题只出报告）；注入的防护库不新增隐私清单申报项
// 用法：node test/ios-privacy.mjs
import { spawnSync } from 'child_process'
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const sh = (cmd, a, o = {}) => spawnSync(cmd, a, { encoding: 'utf8', maxBuffer: 256 << 20, ...o })
if (sh('xcodebuild', ['-version']).status !== 0) {
  console.log('- 跳过（没有 Xcode）')
  process.exit(0)
}

const MANIFEST_UD = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>NSPrivacyTracking</key><false/>
<key>NSPrivacyAccessedAPITypes</key><array><dict>
<key>NSPrivacyAccessedAPIType</key><string>NSPrivacyAccessedAPICategoryUserDefaults</string>
<key>NSPrivacyAccessedAPITypeReasons</key><array><string>CA92.1</string></array>
</dict></array></dict></plist>
`
const POSITIVE = `
import CoreLocation
import AdSupport
// 隐私合规正样本：启动时请求定位（Info.plist 无定位用途说明）、读剪贴板、读 IDFA（未用 ATT）
@objc(UMConfigure) class UMConfigureStub: NSObject { @objc static func initWithAppkey(_ k: String) {} }
enum PrivacyDemo {
  static let lm = CLLocationManager()
  static func run() -> String {
    lm.requestWhenInUseAuthorization()
    let clip = UIPasteboard.general.string ?? ""
    let idfa = ASIdentifierManager.shared().advertisingIdentifier.uuidString
    UMConfigureStub.initWithAppkey("demo")
    return "\\(clip.count) \\(idfa.count)"
  }
}
`
const T = join(tmpdir(), 'shield-ios-privacy')
const make = (name, positive) => {
  const W = join(T, name)
  rmSync(W, { recursive: true, force: true })
  cpSync(join(HERE, 'fixtures', 'ios-xcode'), W, { recursive: true })
  const ad = join(W, 'App', 'AppDelegate.swift')
  let src = readFileSync(ad, 'utf8')
  // 两个版本都读写 UserDefaults（需声明原因的 API）
  src = src.replace('window = UIWindow(', 'UserDefaults.standard.set(1, forKey: "launches"); window = UIWindow(')
  if (positive) src = src.replace('l.accessibilityIdentifier = "out"', 'l.text = (l.text ?? "") + PrivacyDemo.run(); l.accessibilityIdentifier = "out"') + POSITIVE
  writeFileSync(ad, src)
  const extra = positive ? ['INFOPLIST_KEY_NSCameraUsageDescription=用于扫描二维码'] : []
  const r = sh('xcodebuild', ['-project', join(W, 'XcDemo.xcodeproj'), '-target', 'XcDemo', '-configuration', 'Release', '-sdk', 'iphonesimulator', 'ARCHS=arm64', `SYMROOT=${join(W, 'b')}`, ...extra, 'build'], { cwd: W })
  const app = join(W, 'b', 'Release-iphonesimulator', 'XcDemo.app')
  if (!/BUILD SUCCEEDED/.test(r.stdout + r.stderr)) return { ok: false, log: (r.stdout + r.stderr).split('\n').filter((l) => /error:/.test(l)).slice(0, 3).join(' | ') }
  if (positive) sh('plutil', ['-insert', 'NSAppTransportSecurity', '-json', '{"NSAllowsArbitraryLoads":true}', join(app, 'Info.plist')])
  else writeFileSync(join(app, 'PrivacyInfo.xcprivacy'), MANIFEST_UD)
  // 打成 IPA：Payload/XcDemo.app
  const P = join(W, 'ipa')
  mkdirSync(join(P, 'Payload'), { recursive: true })
  cpSync(app, join(P, 'Payload', 'XcDemo.app'), { recursive: true, verbatimSymlinks: true })
  const ipa = join(W, `${name}.ipa`)
  sh('ditto', ['-c', '-k', '--sequesterRsrc', P, ipa])
  return { ok: existsSync(ipa), ipa, W }
}
const harden = (b) => {
  const out = b.ipa.replace(/\.ipa$/, '-shield.ipa')
  const r = sh(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', b.ipa, '--out', out, '--target', 'ios'], { env: { ...process.env, SHIELD_REPORTS_DIR: join(b.W, 'r'), SHIELD_BUILDS_DIR: join(b.W, 'bd') } })
  return { ok: r.status === 0 && existsSync(out), log: r.stdout + r.stderr }
}
const lines = (log) => log.split('\n').filter((l) => /合规：/.test(l)).map((l) => l.replace(/^.*合规：/, ''))
const has = (ls, re) => ls.find((l) => re.test(l)) || ''

const c = make('clean', false)
check('对照工程编出模拟器 App 并打成 IPA（含声明 UserDefaults 的隐私清单）', c.ok, c.log || '')
const ch = c.ok ? harden(c) : { ok: false, log: '' }
const cl = lines(ch.log)
check('对照：加固成功，报告含隐私合规结论', ch.ok && cl.length >= 3, `${cl.length} 条`)
check('对照：无个人信息接口、无缺用途说明、无 ATS 问题；隐私清单已声明 UserDefaults', /未发现调用收集个人信息的系统接口/.test(has(cl, /收集个人信息/)) && !has(cl, /缺用途说明|NSAllowsArbitraryLoads|App Tracking/) && /已声明主程序用到的需声明原因 API：UserDefaults/.test(has(cl, /PrivacyInfo/)), cl.filter((l) => /缺|ATS|PrivacyInfo/.test(l)).join(' | ').slice(0, 200))
check('注入的防护库不新增隐私清单申报项（文件存在性检查用 access，不读文件时间戳）', !!has(cl, /注入的运行时防护库不使用需声明原因的 API/))

const p = make('positive', true)
check('正样本工程编出模拟器 App 并打成 IPA', p.ok, p.log || '')
const ph = p.ok ? harden(p) : { ok: false, log: '' }
const pl = lines(ph.log)
check('正样本：加固照常成功（合规问题只出报告）', ph.ok, ph.ok ? '' : ph.log.slice(-300))
const api = has(pl, /收集个人信息的接口/)
check('个人信息接口：位置、剪贴板、IDFA 检出（归属主程序）', ['位置（主程序）', '剪贴板读取（主程序）', '广告标识 IDFA（主程序）'].every((x) => api.includes(x)), api.slice(0, 200))
check('缺用途说明：位置（NSLocationWhenInUseUsageDescription）', /位置（NSLocationWhenInUseUsageDescription）/.test(has(pl, /缺用途说明/)), has(pl, /缺用途说明/).slice(0, 160))
check('读 IDFA 未用 App Tracking Transparency', !!has(pl, /没有调用 App Tracking Transparency/))
check('写了相机用途说明却没用相机：疑似超范围', /NSCameraUsageDescription/.test(has(pl, /写了用途说明但未找到对应接口/)), has(pl, /写了用途说明/).slice(0, 160))
check('用到 UserDefaults 却没有隐私清单：提示 App Store Connect 拒收', /UserDefaults.*没有 PrivacyInfo\.xcprivacy/.test(has(pl, /PrivacyInfo/)), has(pl, /PrivacyInfo/).slice(0, 160))
check('关闭 ATS（NSAllowsArbitraryLoads = true）检出', !!has(pl, /NSAllowsArbitraryLoads = true/))
check('静态链接的第三方 SDK（友盟）按类名识别', /友盟/.test(has(pl, /第三方 SDK \d+ 个/)), has(pl, /第三方 SDK/).slice(0, 120))
rmSync(T, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
