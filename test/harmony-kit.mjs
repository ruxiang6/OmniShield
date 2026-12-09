// 鸿蒙安全键盘 + 白盒：在模拟器上点开安全键盘、在随机布局上输入、提交，服务端解密核对；键盘显示期间截屏应为黑
// 用法：node test/harmony-kit.mjs <已装入 KbTest 页面并编译好的工程目录> <组件包目录>
//   （工程准备：core/kits/keyboard/harmony/*.ets 与 WhiteBox.ets 放进 entry/src/main/ets/slbkit/，wb.bin 放进 rawfile，见 README「安全组件包」）
import { execFileSync, spawnSync } from 'child_process'
import { readdirSync, readFileSync, statSync } from 'fs'
import { join } from 'path'

const [proj, kit] = process.argv.slice(2)
const HDC = '/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/toolchains/hdc'
const target = (spawnSync(HDC, ['list', 'targets'], { encoding: 'utf8' }).stdout || '').split('\n').find((l) => l.trim() && !l.includes('Empty'))
if (!target) {
  console.error('没有连接的鸿蒙设备 / 模拟器')
  process.exit(2)
}
const h = (...a) => spawnSync(HDC, ['-t', target.trim(), ...a], { encoding: 'utf8', maxBuffer: 64 << 20 }).stdout || ''
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const find = (d, f) => {
  for (const e of readdirSync(d)) {
    const p = join(d, e)
    if (statSync(p).isDirectory()) {
      const r = find(p, f)
      if (r) return r
    } else if (f(p)) return p
  }
  return null
}
const hap = find(join(proj, 'entry', 'build'), (p) => p.endsWith('.hap'))
const bundle = /"bundleName"\s*:\s*"([^"]+)"/.exec(readFileSync(join(proj, 'AppScope', 'app.json5'), 'utf8'))[1]
h('uninstall', bundle)
check('安装', /successfully/.test(h('install', hap)))
h('shell', `aa start -a EntryAbility -b ${bundle}`)
sleep(5000)
const dump = () => {
  h('shell', 'uitest dumpLayout -p /data/local/tmp/kb.json')
  return h('shell', 'cat /data/local/tmp/kb.json')
}
const click = (x, y) => {
  h('shell', `uitest uiInput click ${x} ${y}`)
  sleep(500)
}
const layout = () => Object.fromEntries(((/"text":"KB ([^"]*)"/.exec(dump()) || [])[1] || '').trim().split(' ').filter(Boolean).map((x) => x.split('@')).map(([c, p]) => [c, p.split(',').map(Number)]))
const bounds = (id) => {
  const m = new RegExp(`"bounds":"\\[(\\d+),(\\d+)\\]\\[(\\d+),(\\d+)\\]"[^{}]*?"id":"${id}"`).exec(dump())
  return m && [(+m[1] + +m[3]) >> 1, (+m[2] + +m[4]) >> 1, +m[4]]
}
const sb = bounds('kbSubmit')
click(sb[0], sb[2] + 70)
let L = layout()
const first = L
check('点击输入框弹出安全键盘（界面树里没有按键文字）', Object.keys(L).length > 40 && !/"text":"[a-z0-9]"/.test(dump()))
h('shell', 'snapshot_display -f /data/local/tmp/kb.jpeg')
h('file', 'recv', '/data/local/tmp/kb.jpeg', '/tmp/shield-hm-kb.jpeg')
let mean = -1
try {
  mean = +execFileSync('python3', ['-I', '-c', "from PIL import Image,ImageStat;im=Image.open('/tmp/shield-hm-kb.jpeg').convert('L');print(ImageStat.Stat(im).mean[0])"], { encoding: 'utf8' }).trim()
} catch {}
check('键盘显示期间截屏为黑（窗口隐私模式）', mean >= 0 && mean < 5, `平均亮度 ${mean.toFixed(1)}`)
const key = (code) => {
  const p = L[String(code)]
  if (!p) throw new Error(`没有按键 ${code}`)
  click(p[0], p[1])
  L = layout()
}
const secret = 'Pa5$w0rd'
for (const c of secret) {
  const code = c.charCodeAt(0)
  if (c >= 'A' && c <= 'Z') {
    key(-3)
    key(code)
    key(-3)
  } else if (!/[a-z0-9]/.test(c)) {
    key(-4)
    key(code)
    key(-5)
  } else key(code)
}
key(-2)
sleep(800)
const pos = (x) => '0123456789'.split('').map((d) => (x[d.charCodeAt(0)] || []).join(',')).join(' ')
click(sb[0], sb[1])
sleep(800)
const d = dump()
const m = /LEN=(\d+) CIPHER=([A-Za-z0-9+/=]+)/.exec(d) || []
check('提交后界面只拿到密文', m[1] === String(secret.length) && !d.includes(secret), `LEN=${m[1]}`)
let o = {}
try {
  o = JSON.parse(execFileSync(process.execPath, [join(kit, 'server', 'decrypt.mjs'), m[2], 'CH-hm'], { encoding: 'utf8' }))
} catch (e) {
  o = { err: String(e.stderr || e).slice(0, 200) }
}
check('服务端解密得到原输入（大小写 / 数字 / 符号）', o.value === secret, JSON.stringify(o))
click(sb[0], sb[2] + 70)
check('每次弹出布局不同', pos(first) !== pos(layout()))
h('uninstall', bundle)
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
