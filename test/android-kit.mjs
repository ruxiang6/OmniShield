// 安全组件包（安全键盘 + 密钥白盒）端到端测试：生成组件包 → 编译宿主 App → 设备上用安全键盘输入 → 白盒加密 → 服务端解密核对
// 用法：ANDROID_SERIAL=emulator-5612 node test/android-kit.mjs
import { execFileSync, spawnSync } from 'child_process'
import { mkdtempSync } from 'fs'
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
const adb = (...a) => spawnSync('adb', ['-s', serial, ...a], { encoding: 'utf8', maxBuffer: 64 << 20 }).stdout || ''
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))

const W = mkdtempSync(join(tmpdir(), 'shield-kit-'))
const kit = join(W, 'kit')
const r = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'kit', '--out', kit], { encoding: 'utf8' })
check('生成安全组件包（白盒表 + 各端 SDK）', r.status === 0, r.status ? r.stdout + r.stderr : '')
const apk = join(W, 'kbdemo.apk')
execFileSync('bash', [join(HERE, 'fixtures', 'android-kb', 'build.sh'), join(kit, 'android', 'slb-kit.jar'), join(kit, 'whitebox', 'wb.bin'), apk], { stdio: 'ignore' })
const P = 'com.example.kbdemo'
adb('uninstall', P)
check('宿主 App 引用组件包编译、安装', /Success/.test(adb('install', apk)))

adb('root')
sleep(3000)
const layouts = () => [...adb('shell', 'cat', `/data/data/${P}/files/kb.txt`).matchAll(/layout (.*)/g)].map((m) => Object.fromEntries(m[1].trim().split(' ').map((x) => x.split('@')).map(([c, xy]) => [c, xy.split(',').map(Number)])))
const tapKey = (code) => {
  const L = layouts().pop()
  const p = L[String(code)]
  if (!p) throw new Error(`没有按键 ${code}`)
  adb('shell', 'input', 'tap', String(p[0]), String(p[1]))
  sleep(350)
}
const uiText = () => adb('exec-out', 'uiautomator', 'dump', '/dev/tty')
const tapText = (t) => {
  const m = new RegExp(`text="${t}"[^>]*bounds="\\[(\\d+),(\\d+)\\]\\[(\\d+),(\\d+)\\]"`).exec(uiText())
  if (!m) throw new Error(`界面上没有 ${t}`)
  adb('shell', 'input', 'tap', String((+m[1] + +m[3]) >> 1), String((+m[2] + +m[4]) >> 1))
  sleep(600)
}
const start = (extra = []) => {
  adb('shell', 'am', 'force-stop', P)
  adb('logcat', '-c')
  adb('shell', 'am', 'start', '-n', `${P}/.MainActivity`, ...extra)
  sleep(2500)
}

// 1. 全键盘（字母随机）：输入大小写、数字、符号
const ch = String(Date.now() % 1e6)
start(['--ez', 'shuffle', 'true', '--es', 'ch', ch])
tapText('键盘')
const first = layouts().pop()
const secret = 'Pa5$w0rd'
for (const c of secret) {
  if (c >= 'A' && c <= 'Z') {
    tapKey(-3)
    tapKey(c.charCodeAt(0))
    tapKey(-3)
  } else if (!/[a-z0-9]/.test(c)) {
    tapKey(-4)
    tapKey(c.charCodeAt(0))
    tapKey(-5)
  } else tapKey(c.charCodeAt(0))
}
// 截屏：键盘窗口禁止截屏（安全窗口区域为黑）
const cap = () => spawnSync('adb', ['-s', serial, 'exec-out', 'screencap'], { maxBuffer: 64 << 20 }).stdout || Buffer.alloc(0)
const raw = cap()
let capMsg
let capOk
if (raw.length < 16) {
  capOk = true
  capMsg = '键盘显示期间系统拒绝截屏（截图为空）'
} else {
  const w = raw.readUInt32LE(0)
  const h = raw.readUInt32LE(4)
  const off = raw.length - w * h * 4
  let s2 = 0
  let n = 0
  const kbTop = Math.min(...Object.values(first).map((p) => p[1])) - 40
  for (let y = kbTop; y < h - 10; y += 4)
    for (let x = 0; x < w; x += 4) {
      const o = off + (y * w + x) * 4
      s2 += raw[o] + raw[o + 1] + raw[o + 2]
      n += 3
    }
  capOk = s2 / n < 8
  capMsg = `键盘区平均亮度 ${(s2 / n).toFixed(1)}`
}
const ui = uiText()
check('无障碍 / 界面树里看不到按键与输入内容', !/text="[a-zA-Z0-9$]"/.test(ui) && !ui.includes(secret) && !/text="完成"/.test(ui))
tapKey(-2)
sleep(500)
const after = cap()
check('键盘窗口禁止截屏 / 录屏', capOk && after.length > 1000, `${capMsg}；键盘关闭后截屏 ${after.length} 字节（对照）`)
tapText('提交')
const shown = (/LEN=(\d+) CIPHER=([A-Za-z0-9+/=]+)/.exec(uiText()) || [])
check('界面只拿到密文（长度正确，无明文）', shown[1] === String(secret.length) && !uiText().includes(secret), `LEN=${shown[1]}`)
let opened = null
try {
  opened = JSON.parse(execFileSync(process.execPath, [join(kit, 'server', 'decrypt.mjs'), shown[2], `CH-${ch}`], { encoding: 'utf8' }))
} catch (e) {
  opened = { err: String(e.stderr || e) }
}
check('服务端用密钥解密得到原输入，challenge 一致', opened?.value === secret && opened?.challenge === `CH-${ch}`, JSON.stringify(opened))
const txs = /TX=([\w.]+) TX4=([\w.]+)/.exec(uiText()) || []
const F = { payee: '6222 0201 张三', amount: '1000.00', order: 'ORD&=%1', memo: '' }
const vt = (f, tok, alg) => JSON.parse(execFileSync(process.execPath, [join(kit, 'server', 'decrypt.mjs'), 'tx', JSON.stringify(f), tok || '', 'CH-9', alg], { encoding: 'utf8' }))
check('交易签名（AES / SM4 白盒 CMAC）服务端核对通过，改金额后失败', vt(F, txs[1], 'aes').ok && vt(F, txs[2], 'sm4').ok && vt({ ...F, amount: '9000.00' }, txs[1], 'aes').reason === 'tampered', `${txs[1]} ${txs[2]}`)
let replay = false
try {
  execFileSync(process.execPath, [join(kit, 'server', 'decrypt.mjs'), shown[2], 'CH-other'], { stdio: 'pipe' })
} catch {
  replay = true
}
check('challenge 不符（重放）时服务端拒绝', replay)

// 2. 每次弹出布局不同
tapText('键盘')
const second = layouts().pop()
const pos = (L) => '0123456789'.split('').map((d) => L[d.charCodeAt(0)]?.join(',')).join(' ')
check('数字 / 字母位置每次弹出随机', pos(first) !== pos(second) && Object.keys(first).length > 40)

// 3. 纯数字键盘（交易密码）；再对宿主 App 做整包加固后重复一遍（组件与加固叠加）
const numberFlow = (label) => {
  start(['--ei', 'mode', '1', '--es', 'ch', 'n'])
  tapText('键盘')
  const nl = layouts().pop() || {}
  check(`${label}数字键盘：10 个数字 + 删除 + 完成`, Object.keys(nl).length === 12)
  for (const c of '8061') tapKey(c.charCodeAt(0))
  tapKey(-1)
  tapKey('7'.charCodeAt(0))
  tapKey(-2)
  tapText('提交')
  const n2 = (/CIPHER=([A-Za-z0-9+/=]+)/.exec(uiText()) || [])[1]
  const o2 = n2 ? JSON.parse(execFileSync(process.execPath, [join(kit, 'server', 'decrypt.mjs'), n2], { encoding: 'utf8' })) : {}
  check(`${label}数字键盘输入 + 删除后解密结果正确`, o2.value === '8067', JSON.stringify(o2))
}
numberFlow('')
const hard = join(W, 'kbdemo-shield.apk')
const hr = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', apk, '--out', hard], { encoding: 'utf8' })
check('宿主 App 整包加固', hr.status === 0, hr.status ? hr.stdout.split('\n').filter((l) => l.includes('✖')).join(' ') : '')
adb('uninstall', P)
adb('install', hard)
numberFlow('加固后：')
adb('uninstall', P)
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
