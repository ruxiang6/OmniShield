// 加固前后性能对比命令实测（shield perf，需 ANDROID_SERIAL 指定模拟器 / 真机）：
//   A. 演示应用 原版 vs 默认加固：报告含 7 项考核（界面一致、冷启动、包体、启动期 / 稳定期 CPU、内存、稳定性）与数据表；json 与 md 一致；
//      退出码 = 是否全部达标；内存增幅不再出现 JIT 代码缓存被整块读入的异常（修复前 +118 MB）
//   B. 加固时把模拟器检测设为「退出」：perf 明确报出「进程被防护退出」，不输出无意义的数字
//   C.（本机有 NewPipe 样本时）应用自带 SQLite：加固报告说明已自动关闭 SQLite 落盘加密；连续 4 次冷启动都停在主界面（修复前第 2 次起进错误页）
// 用法：ANDROID_SERIAL=emulator-5572 node test/android-perf.mjs
import { spawnSync } from 'child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { homedir, tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..', 'shield.mjs')
const serial = process.env.ANDROID_SERIAL
if (!serial) {
  console.error('请设置 ANDROID_SERIAL')
  process.exit(2)
}
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const W = mkdtempSync(join(tmpdir(), 'shield-perf-'))
const env = { ...process.env, SHIELD_BUILDS_DIR: join(W, 'b'), SHIELD_REPORTS_DIR: join(W, 'r') }
const sh = (a) => spawnSync(process.execPath, [SHIELD, ...a], { encoding: 'utf8', env, maxBuffer: 64 << 20, timeout: 3600000 })
const demo = join(W, 'demo.apk')
writeFileSync(demo, spawnSync('git', ['-C', join(HERE, '..'), 'show', 'HEAD:./test/fixtures/android-demo/build/demo.apk'], { maxBuffer: 64 << 20 }).stdout)
const harden = (src, out, pol) => {
  const p = out + '.json'
  writeFileSync(p, JSON.stringify(pol))
  const r = sh(['harden', src, '--out', out, '--target', 'android', '--policy', p])
  return { ok: r.status === 0 && existsSync(out), log: r.stdout + r.stderr }
}

// A
const h = join(W, 'demo-h.apk')
check('演示应用默认加固', harden(demo, h, {}).ok)
const md = join(W, 'perf.md')
const r = sh(['perf', demo, h, '--serial', serial, '--rounds', '2', '--starts', '4', '--cpu-sec', '10', '--steady-after', '20', '--monkey', '200', '--out', md])
const text = existsSync(md) ? readFileSync(md, 'utf8') : ''
const json = existsSync(md.replace(/\.md$/, '.json')) ? JSON.parse(readFileSync(md.replace(/\.md$/, '.json'), 'utf8')) : null
check('报告含 7 项考核与数据表，md / json 一致', !!json && json.verdicts.length === 7 && ['启动后界面与原版一致', '冷启动增量', '包体增量', '启动期 CPU 增幅', '稳定期 CPU 增幅', '内存（PSS）增幅', '稳定性（崩溃 / 无响应）'].every((x) => text.includes(x)) && /\| 冷启动中位数/.test(text), json ? json.verdicts.map((v) => `${v.item}:${v.ok ? '✔' : '✖'}`).join(' ') : r.stderr.slice(-300))
check('退出码与「是否全部达标」一致；有超标项时附来源与调整建议', !!json && (r.status === 0) === json.ok && (json.ok || /## 超标项的来源与可选调整/.test(text)), `退出码 ${r.status}`)
const ui = json && json.verdicts.find((v) => v.item === '启动后界面与原版一致')
check('加固版启动后界面与原版一致', !!ui && ui.ok, ui ? String(ui.value) : '')
const mem = json && json.rows[1].pssMB - json.rows[0].pssMB
check('内存增量正常（不再把 JIT 代码缓存整块读进内存；修复前演示应用 +118 MB）', json && mem < 30, json ? `${json.rows[0].pssMB} → ${json.rows[1].pssMB} MB` : '')

// B
const hx = join(W, 'demo-exit.apk')
harden(demo, hx, { android: { detections: { emulator: { action: 'exit' } } } })
const rb = sh(['perf', demo, hx, '--serial', serial, '--rounds', '1', '--starts', '3', '--cpu-sec', '5', '--steady-after', '12', '--monkey', '50'])
check('检测处置为「退出」时：明确报出进程被防护退出，不输出数字', rb.status !== 0 && /进程不在（可能被防护退出/.test(rb.stdout + rb.stderr), (rb.stdout + rb.stderr).split('\n').filter((l) => /✖/.test(l)).join(' ').slice(0, 160))

// C
const np = join(homedir(), '.slb-shield/samples/NewPipe_v0.29.3.apk')
if (existsSync(np)) {
  const nh = join(W, 'np-h.apk')
  const hr = harden(np, nh, {})
  check('NewPipe（自带 SQLite）：加固报告说明已自动关闭 SQLite 落盘加密', hr.ok && /应用自带 SQLite（libsqliteJni\.so、androidx 内置 SQLite 驱动）[^\n]*已自动关闭/.test(hr.log))
  const adb = (...a) => spawnSync('adb', ['-s', serial, ...a], { encoding: 'utf8' }).stdout || ''
  const P = 'org.schabi.newpipe'
  adb('uninstall', P)
  adb('install', '-r', '-g', nh)
  const tops = []
  for (let i = 0; i < 4; i++) {
    adb('shell', 'am', 'start', '-S', '-W', '-n', `${P}/.MainActivity`)
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 3500)
    tops.push((/(?:topResumedActivity|mResumedActivity)[^\n]*?\/([\w.$]+)/.exec(adb('shell', 'dumpsys', 'activity', 'activities')) || [])[1] || '?')
  }
  adb('uninstall', P)
  check('NewPipe 加固版连续 4 次冷启动都停在主界面（修复前第 2 次起进错误页 file is not a database）', tops.every((t) => t === '.MainActivity'), tops.join(' '))
} else console.log('- 跳过 C（本机没有 NewPipe 样本）')
rmSync(W, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
