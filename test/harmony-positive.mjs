// 鸿蒙运行期防护正样本（D-03 注入 / D-14 变速）+ 误报对照。工程副本里加 fixtures/harmony-positive 的测试代码：
//   注入：原生库名含 gadget（/proc/self/maps 可见）、线程名 gum-js-loop、监听 127.0.0.1:27042 —— Frida 注入的三个痕迹
//   变速：Date.now 加速 2 倍（JS 层变速器 hook 的对象）
//   对照：同一工程不加测试代码，运行 60 秒不应命中注入 / 变速
// 说明：/proc 下文件大小为 0，曾因 readTextSync 读出空串导致这些检测从未生效（2026-12-14 修复为按块读取）；/proc/net/tcp 应用无权读取，端口检测改为连接探测
// 用法：node test/harmony-positive.mjs <鸿蒙工程目录>（需连接鸿蒙模拟器 / 设备）
import { spawnSync } from 'child_process'
import { copyFileSync, cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const FX = join(HERE, 'fixtures', 'harmony-positive')
const proj = process.argv[2]
const DEVECO = '/Applications/DevEco-Studio.app/Contents'
const HDC = join(DEVECO, 'sdk/default/openharmony/toolchains/hdc')
const target = (spawnSync(HDC, ['list', 'targets'], { encoding: 'utf8' }).stdout || '').split('\n').find((l) => l.trim() && !l.includes('Empty'))
if (!proj || !target) {
  console.error('用法：harmony-positive.mjs <鸿蒙工程目录>，并连接鸿蒙设备 / 模拟器')
  process.exit(2)
}
const h = (...a) => spawnSync(HDC, ['-t', target.trim(), ...a], { encoding: 'utf8', maxBuffer: 64 << 20 }).stdout || ''
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
const env = { ...process.env, DEVECO_SDK_HOME: join(DEVECO, 'sdk') }
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const bundle = /"bundleName"\s*:\s*"([^"]+)"/.exec(readFileSync(join(proj, 'AppScope', 'app.json5'), 'utf8'))[1]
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

const prepare = (name, inject) => {
  const W = join(tmpdir(), `shield-pos-${name}`)
  rmSync(W, { recursive: true, force: true })
  cpSync(proj, W, { recursive: true, filter: (s) => !/(^|\/)(build|\.hvigor|oh_modules)(\/|$)/.test(s.slice(proj.length)) })
  if (inject) {
    const cpp = join(W, 'entry', 'src', 'main', 'cpp')
    mkdirSync(join(cpp, 'types', 'libgadgetsim'), { recursive: true })
    copyFileSync(join(FX, 'gadgetsim.cpp'), join(cpp, 'gadgetsim.cpp'))
    copyFileSync(join(FX, 'CMakeLists.txt'), join(cpp, 'CMakeLists.txt'))
    copyFileSync(join(FX, 'index.d.ts'), join(cpp, 'types', 'libgadgetsim', 'index.d.ts'))
    writeFileSync(join(cpp, 'types', 'libgadgetsim', 'oh-package.json5'), '{ "name": "libgadgetsim.so", "types": "./index.d.ts", "version": "1.0.0" }\n')
    writeFileSync(join(W, 'entry', 'build-profile.json5'), '{\n  "apiType": "stageMode",\n  "buildOption": { "externalNativeOptions": { "path": "./src/main/cpp/CMakeLists.txt", "abiFilters": ["arm64-v8a"] } },\n  "targets": [ { "name": "default" } ]\n}\n')
    const op = join(W, 'entry', 'oh-package.json5')
    writeFileSync(op, readFileSync(op, 'utf8').replace(/"dependencies"\s*:\s*\{\s*\}/, '"dependencies": { "libgadgetsim.so": "file:./src/main/cpp/types/libgadgetsim" }'))
    const ea = find(join(W, 'entry', 'src', 'main', 'ets'), (p) => /EntryAbility\.ets$/.test(p))[0]
    copyFileSync(join(FX, 'Accel.ts'), join(dirname(ea), 'Accel.ts'))
    let t = readFileSync(ea, 'utf8')
    t = `import gadget from 'libgadgetsim.so';\nimport { accel } from './Accel';\n` + t
    t = t.replace(/onCreate\([^)]*\)[^{]*\{/, (m) => `${m}\n    gadget.start();\n    accel();`)
    writeFileSync(ea, t)
  }
  spawnSync(join(DEVECO, 'tools/ohpm/bin/ohpm'), ['install', '--all'], { cwd: W, env, encoding: 'utf8' })
  const pol = join(W + '.json')
  writeFileSync(pol, JSON.stringify({ harmony: { debug: true, detections: { injection: { action: 'report' }, debugger: { action: 'report' }, speed: { action: 'report' }, emulator: { action: 'ignore' } } } }))
  const out = W + '-shield'
  rmSync(out, { recursive: true, force: true })
  const r = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', W, '--out', out, '--policy', pol], { encoding: 'utf8', maxBuffer: 64 << 20 })
  if (r.status !== 0) throw new Error(`加固失败：${(r.stdout + r.stderr).slice(-1500)}`)
  return find(out, (p) => /\/outputs\//.test(p) && /\.hap$/.test(p))[0]
}
const run = (hap, secs) => {
  h('uninstall', bundle)
  h('install', hap)
  h('shell', 'hilog -r')
  h('shell', `aa start -a EntryAbility -b ${bundle}`)
  sleep(secs * 1000)
  const log = h('shell', 'hilog -x').split('\n').filter((l) => l.includes('SLBShield'))
  const alive = h('shell', `pidof ${bundle}`).trim().length > 0
  h('uninstall', bundle)
  return { log: log.join('\n'), alive }
}
const hit = (log, re) => (log.match(new RegExp(`hit ${re}[^\\n]*`)) || [''])[0]

const clean = run(prepare('clean', false), 60)
check('对照（未注入）：运行 60 秒无注入命中', clean.alive && !/hit 1 /.test(clean.log), hit(clean.log, '1 ') || '无')
check('对照（未注入）：无变速命中（应用时间与内核时间走速一致）', !/hit 13 /.test(clean.log), (clean.log.match(/speed ratio [\d.]+/) || ['未到比对间隔'])[0])
const pos = run(prepare('inject', true), 60)
check('注入：maps 中的注入库（gadget）命中', /hit 1 gadget/.test(pos.log), hit(pos.log, '1 gadget'))
check('注入：Frida 线程名 gum-js-loop 命中', /hit 1 thread:gum-js-loop/.test(pos.log), hit(pos.log, '1 thread'))
check('注入：本机 27042 端口监听命中', /hit 1 port:27042/.test(pos.log), hit(pos.log, '1 port'))
check('变速：Date.now 2 倍速命中（比值约 2）', /hit 13 ratio:(1\.9|2\.0)/.test(pos.log), hit(pos.log, '13 '))
check('处置为上报：命中后应用照常运行', pos.alive)
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
