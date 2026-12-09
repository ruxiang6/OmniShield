// 鸿蒙冷启动耗时对比（I-02）：原版与加固版各冷启动 N 次，取系统日志里「StartAbility」到「start to foreground」的间隔（含进程创建与 onCreate，
// 运行时防护的启动检测就在 onCreate 里），报告中位数与增幅
// 用法：node test/harmony-coldstart.mjs <原版工程目录> <加固版工程目录> [次数，默认 10]
import { spawnSync } from 'child_process'
import { readdirSync, readFileSync, statSync } from 'fs'
import { join } from 'path'

const [orig, hard, times = '10'] = process.argv.slice(2)
const HDC = '/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/toolchains/hdc'
const target = (spawnSync(HDC, ['list', 'targets'], { encoding: 'utf8' }).stdout || '').split('\n').find((l) => l.trim() && !l.includes('Empty'))
if (!orig || !hard || !target) {
  console.error('用法：harmony-coldstart.mjs <原版工程> <加固版工程> [次数]，并连接鸿蒙设备 / 模拟器')
  process.exit(2)
}
const h = (...a) => spawnSync(HDC, ['-t', target.trim(), ...a], { encoding: 'utf8', maxBuffer: 64 << 20 }).stdout || ''
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
const find = (d, f, out = []) => {
  for (const e of readdirSync(d)) {
    const p = join(d, e)
    if (statSync(p).isDirectory()) {
      if (!/oh_modules|\.hvigor/.test(e)) find(p, f, out)
    } else if (f(p)) out.push(p)
  }
  return out
}
const bundle = /"bundleName"\s*:\s*"([^"]+)"/.exec(readFileSync(join(orig, 'AppScope', 'app.json5'), 'utf8'))[1]
const ts = (line) => {
  const m = /^\d\d-\d\d (\d\d):(\d\d):(\d\d)\.(\d\d\d)/.exec(line)
  return m ? ((+m[1] * 60 + +m[2]) * 60 + +m[3]) * 1000 + +m[4] : NaN
}
function measure(dir) {
  const pkgs = find(dir, (p) => /\/outputs\//.test(p) && /\.(hsp|hap)$/.test(p)).sort((a, b) => (a.endsWith('.hsp') ? -1 : 1) - (b.endsWith('.hsp') ? -1 : 1))
  h('uninstall', bundle)
  for (const p of pkgs) h('install', p)
  // 首次启动（安装后编译 / 建基线）不计
  h('shell', `aa start -a EntryAbility -b ${bundle}`)
  sleep(8000)
  const res = []
  for (let i = 0; i < +times; i++) {
    h('shell', `aa force-stop ${bundle}`)
    sleep(2500)
    h('shell', 'hilog -r')
    h('shell', `aa start -a EntryAbility -b ${bundle}`)
    sleep(4000)
    const log = h('shell', 'hilog -x').split('\n')
    const a = log.find((l) => l.includes('StartAbility') && l.includes(`${bundle}/EntryAbility`))
    const b = log.find((l) => l.includes(`Ability is ${bundle}/EntryAbility, start to foreground`))
    if (a && b) res.push(ts(b) - ts(a))
  }
  h('uninstall', bundle)
  res.sort((x, y) => x - y)
  return { med: res[res.length >> 1], all: res }
}
const o = measure(orig)
const s = measure(hard)
console.log(`原版   中位数 ${o.med} ms  ${JSON.stringify(o.all)}`)
console.log(`加固版 中位数 ${s.med} ms  ${JSON.stringify(s.all)}`)
console.log(`增加 ${s.med - o.med} ms（${(((s.med - o.med) / o.med) * 100).toFixed(1)}%）`)
