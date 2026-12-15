// 鸿蒙服务卡片加固实测：工程（含 FormExtensionAbility + 卡片页面）原版与加固版各走一遍真实添加流程
//   桌面长按应用图标 → 卡片 → 预览（onAddForm 返回的数据经卡片页面渲染）→ 添加至桌面 → 点卡片（postCardAction 跳转应用）
//   核对：两版卡片显示内容一致、点击后应用被拉起；加固版 widgets.abc / modules.abc 中卡片的字符串与函数名不再明文出现
// 用法：node test/harmony-card.mjs <含服务卡片的鸿蒙工程目录> <加固产物目录>（需连接鸿蒙模拟器 / 设备）
import { spawnSync } from 'child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync } from 'fs'
import { join } from 'path'

const [orig, hard] = process.argv.slice(2)
const DEVECO = '/Applications/DevEco-Studio.app/Contents'
const HDC = join(DEVECO, 'sdk/default/openharmony/toolchains/hdc')
const target = (spawnSync(HDC, ['list', 'targets'], { encoding: 'utf8' }).stdout || '').split('\n').find((l) => l.trim() && !l.includes('Empty'))
if (!orig || !hard || !target) {
  console.error('用法：harmony-card.mjs <原工程> <加固产物目录>，并连接鸿蒙设备 / 模拟器')
  process.exit(2)
}
const h = (...a) => spawnSync(HDC, ['-t', target.trim(), ...a], { encoding: 'utf8', maxBuffer: 64 << 20 }).stdout || ''
const sh = (c) => h('shell', c)
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const find = (d, f, out = []) => {
  if (!existsSync(d)) return out
  for (const e of readdirSync(d)) {
    const p = join(d, e)
    if (statSync(p).isDirectory()) {
      if (!/oh_modules|\.hvigor/.test(e)) find(p, f, out)
    } else if (f(p)) out.push(p)
  }
  return out
}
const dump = () => {
  sh('uitest dumpLayout -p /data/local/tmp/card.json')
  const out = []
  try {
    const walk = (n) => {
      const a = n.attributes || {}
      if (a.text) out.push({ t: a.text, b: a.bounds })
      for (const c of n.children || []) walk(c)
    }
    walk(JSON.parse(sh('cat /data/local/tmp/card.json')))
  } catch {}
  return out
}
const center = (b) => {
  const [x1, y1, x2, y2] = b.match(/-?\d+/g).map(Number)
  return [(x1 + x2) >> 1, (y1 + y2) >> 1]
}
const tap = (text) => {
  const n = dump().find((x) => x.t === text)
  if (!n) return false
  const [x, y] = center(n.b)
  sh(`uitest uiInput click ${x} ${y}`)
  return true
}
const app = JSON.parse(readFileSync(join(orig, 'AppScope/resources/base/element/string.json'), 'utf8')).string.find((s) => s.name === 'app_name').value
const bundle = /"bundleName"\s*:\s*"([^"]+)"/.exec(readFileSync(join(orig, 'AppScope/app.json5'), 'utf8'))[1]

const flow = (dir) => {
  const hap = find(join(dir, 'entry/build'), (p) => /\/outputs\//.test(p) && p.endsWith('.hap'))[0]
  h('uninstall', bundle)
  h('install', hap)
  sh('hilog -r')
  sh('uitest uiInput keyEvent Home')
  sleep(1500)
  // 先回到桌面第一页，再逐页往后找应用图标
  for (let i = 0; i < 4; i++) {
    sh('uitest uiInput swipe 150 1400 1100 1400 800')
    sleep(600)
  }
  let icon = null
  for (let i = 0; i < 5 && !icon; i++) {
    icon = dump().find((x) => x.t === app)
    if (!icon) {
      sh('uitest uiInput swipe 1100 1400 150 1400 800')
      sleep(1200)
    }
  }
  if (!icon) return { err: '桌面上找不到应用图标' }
  // 界面数据里只有图标下方的文字标签：长按要按在标签正上方的图标上
  const [ix] = center(icon.b)
  const iy = Number(icon.b.match(/-?\d+/g)[1]) - 70
  // 长按菜单偶尔不弹出：没出来就重试
  let menu = false
  for (let i = 0; i < 3 && !menu; i++) {
    sh(`uitest uiInput longClick ${ix} ${iy}`)
    sleep(1500)
    menu = dump().some((x) => x.t === '卡片')
    if (!menu) {
      sh('uitest uiInput keyEvent Back')
      sleep(800)
    }
  }
  if (!tap('卡片')) return { err: '长按菜单里没有「卡片」' }
  sleep(2500)
  const preview = dump().map((x) => x.t).filter((t) => t !== app && !/^\d|:/.test(t))
  if (!tap('添加至桌面')) return { err: '卡片预览里没有「添加至桌面」', preview }
  sleep(2500)
  const desk = dump().map((x) => x.t)
  // 点卡片（卡片上的余额文字）→ 应用被拉起
  const bal = dump().find((x) => /^余额 /.test(x.t))
  let opened = false
  if (bal) {
    const [bx, by] = center(bal.b)
    sh(`uitest uiInput click ${bx} ${by}`)
    sleep(3000)
    opened = new RegExp(bundle.replace(/\./g, '\\.')).test(sh('aa dump -l'))
  }
  const log = sh('hilog -x').split('\n').filter((l) => /CARD_ADD|CARD_UPDATE/.test(l)).map((l) => l.replace(/^.*?(CARD_\w+)/, '$1'))
  h('uninstall', bundle)
  return { preview, desk, opened, log }
}
const a = flow(orig)
const b = flow(hard)
for (const [tag, r] of [['原版', a], ['加固版', b]]) {
  check(`${tag}：卡片预览显示 onAddForm 的数据（我的账户 / 余额）`, !r.err && r.preview.includes('我的账户') && r.preview.some((t) => /^余额 155\.00 元$/.test(t)), r.err || r.preview.join(' | '))
  check(`${tag}：添加至桌面后卡片显示，点击卡片拉起应用`, !r.err && r.desk.includes('我的账户') && r.opened, r.err || `桌面：${r.desk.filter((t) => /账户|余额|详情/.test(t)).join(' | ')}；拉起 ${r.opened}`)
}
check('加固版卡片内容与原版一致', !a.err && !b.err && JSON.stringify(a.preview) === JSON.stringify(b.preview), `${(a.preview || []).join('|')} ⇄ ${(b.preview || []).join('|')}`)
// 静态：卡片的字符串与函数名
const DIS = find(join(DEVECO, 'sdk'), (p) => /\/ark_disasm$/.test(p))[0]
const scan = (dir, abc) => {
  const hap = find(join(dir, 'entry/build'), (p) => /\/outputs\//.test(p) && p.endsWith('.hap'))[0]
  const d = join('/tmp', 'card-scan-' + Math.random().toString(36).slice(2))
  mkdirSync(d, { recursive: true })
  spawnSync('unzip', ['-q', '-o', hap, '-d', d])
  spawnSync(DIS, [join(d, 'ets', abc), join(d, 'x.txt')])
  const t = existsSync(join(d, 'x.txt')) ? readFileSync(join(d, 'x.txt'), 'utf8') : ''
  rmSync(d, { recursive: true, force: true })
  return t
}
const ow = scan(orig, 'widgets.abc')
const hw = scan(hard, 'widgets.abc')
const om = scan(orig, 'modules.abc')
const hm = scan(hard, 'modules.abc')
check('卡片页面（widgets.abc）：原版可见的字符串在加固版中找不到', /CARD-SECRET-UI/.test(ow) && /点击查看详情/.test(ow) && !/CARD-SECRET-UI|点击查看详情|账户卡片/.test(hw))
check('卡片后台（FormExtensionAbility）：原版可见的密钥串与函数名在加固版中找不到', /CARD-SECRET-ABILITY/.test(om) && /balanceText/.test(om) && !/CARD-SECRET-ABILITY|balanceText/.test(hm))
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
