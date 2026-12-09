// iOS 安全键盘 + 白盒（模拟器）：编译测试 App（测试宏打开按键钩子，正式包不含）→ 弹出键盘输入 → 白盒加密 → 服务端解密核对
// 说明：模拟器没有触摸注入工具，按键通过测试钩子触发（走与真实触摸相同的处理路径）；simctl 截屏直接读模拟器帧缓冲，
//       无法验证「安全层截屏为空」，该项需真机系统截屏 / 录屏验证
// 用法：node test/ios-kit.mjs [模拟器 UDID，默认取已启动的第一台]
import { execFileSync, spawnSync } from 'child_process'
import { copyFileSync, existsSync, mkdtempSync, mkdirSync, readFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const sim = process.argv[2] || (/\(([0-9A-F-]{36})\) \(Booted\)/.exec(execFileSync('xcrun', ['simctl', 'list', 'devices', 'booted'], { encoding: 'utf8' })) || [])[1]
if (!sim) {
  console.error('没有已启动的 iOS 模拟器')
  process.exit(2)
}
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const W = mkdtempSync(join(tmpdir(), 'shield-ioskit-'))
execFileSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'kit', '--out', join(W, 'kit'), '--platforms', 'ios'], { stdio: 'ignore' })
const app = join(W, 'KbDemo.app')
mkdirSync(app)
const sdk = execFileSync('xcrun', ['--sdk', 'iphonesimulator', '--show-sdk-path'], { encoding: 'utf8' }).trim()
const arch = process.arch === 'arm64' ? 'arm64' : 'x86_64'
const k = join(W, 'kit', 'ios')
const cc = spawnSync('xcrun', ['clang', '-fobjc-arc', '-DSLB_KB_TESTING', '-isysroot', sdk, '-target', `${arch}-apple-ios15.0-simulator`, '-I', k, join(HERE, 'fixtures', 'ios-kb', 'main.m'), join(k, 'SLBSecureInput.m'), join(k, 'slb_whitebox.c'), join(k, 'slb_whitebox_sm4.c'), '-framework', 'UIKit', '-framework', 'Security', '-framework', 'CoreGraphics', '-framework', 'Foundation', '-o', join(app, 'KbDemo')], { encoding: 'utf8' })
check('组件源码编译通过（ARC，iOS 15+）', cc.status === 0, cc.stderr.slice(-300))
copyFileSync(join(HERE, 'fixtures', 'ios-kb', 'Info.plist'), join(app, 'Info.plist'))
copyFileSync(join(W, 'kit', 'whitebox', 'wb.bin'), join(app, 'wb.bin'))
copyFileSync(join(W, 'kit', 'whitebox', 'wb-sm4.bin'), join(app, 'wb-sm4.bin'))
execFileSync('codesign', ['-s', '-', '--force', app], { stdio: 'ignore' })
const B = 'com.example.kbdemo'
spawnSync('xcrun', ['simctl', 'uninstall', sim, B])
execFileSync('xcrun', ['simctl', 'install', sim, app])
execFileSync('xcrun', ['simctl', 'launch', sim, B])
const container = execFileSync('xcrun', ['simctl', 'get_app_container', sim, B, 'data'], { encoding: 'utf8' }).trim()
const rf = join(container, 'Documents', 'result.json')
let r = null
for (let i = 0; i < 30 && !r; i++) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 500)
  if (existsSync(rf)) r = JSON.parse(readFileSync(rf, 'utf8'))
}
check('键盘弹出（全键盘 41 键）', r?.keys === 41, `按键 ${r?.keys}`)
check('输入长度正确（大小写 / 数字 / 符号）', r?.len === 8)
check('再次弹出布局不同', r?.diff === 1)
let o = {}
try {
  o = JSON.parse(execFileSync(process.execPath, [join(W, 'kit', 'server', 'decrypt.mjs'), r.cipher, 'CH-ios'], { encoding: 'utf8' }))
} catch (e) {
  o = { err: String(e).slice(0, 200) }
}
check('服务端解密得到原输入', o.value === 'Pa5$w0rd', JSON.stringify(o))
// 关键交易数据防篡改：AES / SM4 白盒 CMAC 由服务端核对；改金额必须失败
const F = { payee: '6222 0201 张三', amount: '1000.00', order: 'ORD&=%1', memo: '' }
const vt = (f, tok, alg) => JSON.parse(execFileSync(process.execPath, [join(W, 'kit', 'server', 'decrypt.mjs'), 'tx', JSON.stringify(f), tok || '', 'CH-9', alg], { encoding: 'utf8' }))
check('交易签名（AES 白盒 CMAC）服务端核对通过', vt(F, r?.tx, 'aes').ok === true, r?.tx)
check('交易签名（SM4 白盒 CMAC）服务端核对通过', vt(F, r?.tx4, 'sm4').ok === true, r?.tx4)
check('金额被改后核对失败', vt({ ...F, amount: '9000.00' }, r?.tx, 'aes').reason === 'tampered')
spawnSync('xcrun', ['simctl', 'uninstall', sim, B])
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
