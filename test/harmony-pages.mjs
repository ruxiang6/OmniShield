// 鸿蒙逐页渲染比对：原版与加固版分别安装，逐个打开 main_pages.json 里的每个页面，核对进程不崩溃、界面截图一致。
// 用途：成员方法名混淆会改 ArkUI 的 @Builder 方法名，这类问题只在渲染时暴露（编译能过），自检页覆盖不到业务页面。
// 做法：测试副本里 EntryAbility 从启动参数 slbpage 读取要加载的页面（aa start --ps slbpage pages/X）；原工程不受影响。
// 用法：node test/harmony-pages.mjs <工程目录> [策略 json]
import { spawnSync } from 'child_process'
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const [proj, policy] = process.argv.slice(2)
const DEVECO = '/Applications/DevEco-Studio.app/Contents'
const HDC = join(DEVECO, 'sdk/default/openharmony/toolchains/hdc')
const target = (spawnSync(HDC, ['list', 'targets'], { encoding: 'utf8' }).stdout || '').split('\n').find((l) => l.trim() && !l.includes('Empty'))
if (!proj || !target) {
  console.error('用法：harmony-pages.mjs <工程目录> [策略 json]，并连接鸿蒙设备 / 模拟器')
  process.exit(2)
}
const h = (...a) => spawnSync(HDC, ['-t', target.trim(), ...a], { encoding: 'utf8', maxBuffer: 64 << 20 }).stdout || ''
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
const env = { ...process.env, DEVECO_SDK_HOME: join(DEVECO, 'sdk'), NODE_HOME: join(DEVECO, 'tools', 'node'), PATH: `${join(DEVECO, 'tools', 'node', 'bin')}:${join(DEVECO, 'tools', 'ohpm', 'bin')}:${process.env.PATH}` }
const hvigor = (dir) => spawnSync(join(DEVECO, 'tools/node/bin/node'), [join(DEVECO, 'tools/hvigor/bin/hvigorw.js'), '--mode', 'module', '-p', 'product=default', '-p', 'buildMode=release', 'assembleHap', '--no-daemon'], { cwd: dir, env, encoding: 'utf8', maxBuffer: 256 << 20 })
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
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))

const W = join(tmpdir(), 'shield-pages')
rmSync(W, { recursive: true, force: true })
cpSync(proj, W, { recursive: true, filter: (s) => !/(^|\/)(build|\.hvigor|oh_modules)(\/|$)/.test(s.slice(proj.length)) })
spawnSync(join(DEVECO, 'tools/ohpm/bin/ohpm'), ['install', '--all'], { cwd: W, env, encoding: 'utf8' })
// EntryAbility：按启动参数加载页面
const ea = find(join(W, 'entry', 'src', 'main', 'ets'), (p) => /EntryAbility\.ets$/.test(p))[0]
let eat = readFileSync(ea, 'utf8')
eat = eat.replace(/onCreate\(want: Want, launchParam: AbilityConstant\.LaunchParam\): void \{/, (m) => `${m}\n    const pg = want.parameters ? want.parameters['slbpage'] : undefined;\n    AppStorage.setOrCreate<string>('slbpage', typeof pg === 'string' ? pg : '');`)
eat = eat.replace(/windowStage\.loadContent\('([^']+)'/, (m, def) => `windowStage.loadContent(AppStorage.get<string>('slbpage') || '${def}'`)
writeFileSync(ea, eat)
const pages = JSON.parse(readFileSync(join(W, 'entry', 'src', 'main', 'resources', 'base', 'profile', 'main_pages.json'), 'utf8')).src
const bundle = /"bundleName"\s*:\s*"([^"]+)"/.exec(readFileSync(join(W, 'AppScope', 'app.json5'), 'utf8'))[1]

const b = hvigor(W)
if (b.status !== 0) {
  console.error('原版编译失败\n' + (b.stdout + b.stderr).slice(-2000))
  process.exit(1)
}
const O = W + '-shield'
rmSync(O, { recursive: true, force: true })
const r = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', W, '--out', O, ...(policy ? ['--policy', policy] : [])], { encoding: 'utf8', maxBuffer: 64 << 20 })
if (r.status !== 0) {
  console.error('加固失败\n' + (r.stdout + r.stderr).slice(-2000))
  process.exit(1)
}
const shots = join(W, 'shots')
mkdirSync(shots, { recursive: true })
const tour = (dir, tag) => {
  const pkgs = find(dir, (p) => /\/outputs\//.test(p) && /\.(hsp|hap)$/.test(p))
  h('uninstall', bundle)
  for (const p of pkgs) h('install', p)
  const res = {}
  for (const pg of pages) {
    h('shell', `aa force-stop ${bundle}`)
    h('shell', 'hilog -r')
    h('shell', `aa start -a EntryAbility -b ${bundle} --ps slbpage ${pg}`)
    sleep(5000)
    const alive = h('shell', `pidof ${bundle}`).trim().length > 0
    const crash = /JS ERROR|jscrash|Error message|TypeError|is not callable|is not a function/i.test(h('shell', `hilog -x -T JsApp,ArkRuntime,ACE -L E`))
    const f = join(shots, `${tag}-${pg.replace(/\W/g, '_')}.jpeg`)
    h('shell', 'snapshot_display -f /data/local/tmp/slbpg.jpeg')
    h('file', 'recv', '/data/local/tmp/slbpg.jpeg', f)
    res[pg] = { alive, crash, shot: existsSync(f) ? f : null }
  }
  h('uninstall', bundle)
  return res
}
const a = tour(W, 'orig')
const c = tour(O, 'shield')
// 截图比对：缩小到 1/4 后逐像素比较，差异超过阈值的像素占比
const cmp = spawnSync('python3', ['-I', '-c', `
import json,sys
from PIL import Image, ImageChops
pairs=json.loads(sys.argv[1]); out={}
for k,(x,y) in pairs.items():
    if not x or not y: out[k]=None; continue
    A=Image.open(x).convert('L'); B=Image.open(y).convert('L')
    A=A.resize((A.width//4,A.height//4)); B=B.resize((A.width,A.height))
    d=ImageChops.difference(A,B).point(lambda v: 255 if v>24 else 0)
    out[k]=round(100*sum(1 for v in d.getdata() if v)/(A.width*A.height),2)
print(json.dumps(out))
`, JSON.stringify(Object.fromEntries(pages.map((p) => [p, [a[p].shot, c[p].shot]])))], { encoding: 'utf8' })
const diffs = JSON.parse(cmp.stdout || '{}')
const repFile = (/报告[：:]\s*(\S+\.html)/.exec(r.stdout) || [])[1]
const rep = r.stdout + (repFile && existsSync(repFile) ? readFileSync(repFile, 'utf8') : '')
const mm = /成员方法名混淆：(\d+)/.exec(rep)
console.log(`加固：成员方法名混淆 ${mm ? mm[1] : '?'} 个；页面 ${pages.length} 个`)
for (const pg of pages) {
  const d = diffs[pg]
  check(`${pg}：原版 ${a[pg].alive ? '运行' : '退出'} / 加固 ${c[pg].alive ? '运行' : '退出'}，截图差异 ${d ?? '—'}%`, c[pg].alive === a[pg].alive && !c[pg].crash && d !== null && d <= 3, c[pg].crash ? '加固版有 JS 错误日志' : '')
}
console.log(`截图：${shots}`)
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
