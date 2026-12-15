// 鸿蒙崩溃堆栈还原（H-07）端到端：工程入口页为 fixtures/harmony-kit/StackTest.ets（多层调用后抛异常、界面显示 e.stack）
//   原版：用原版编译器 sourceMaps 得到「真值」；加固版：设备上取堆栈 → shield restack → 与真值逐帧比对
// 用法：node test/harmony-restack.mjs <已编译的原工程目录>
import { execFileSync, spawnSync } from 'child_process'
import { createRequire } from 'module'
import { existsSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const proj = process.argv[2]
const HDC = '/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/toolchains/hdc'
const target = (spawnSync(HDC, ['list', 'targets'], { encoding: 'utf8' }).stdout || '').split('\n').find((l) => l.trim() && !l.includes('Empty'))
if (!proj || !target) {
  console.error('用法：harmony-restack.mjs <工程目录>，并连接鸿蒙设备 / 模拟器')
  process.exit(2)
}
const h = (...a) => spawnSync(HDC, ['-t', target.trim(), ...a], { encoding: 'utf8', maxBuffer: 64 << 20 }).stdout || ''
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
const { PROJECT_ROOT } = await import('../core/util.mjs')
const { SourceMapConsumer } = createRequire(join(PROJECT_ROOT, 'package.json'))('source-map-js')
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const bundle = /"bundleName"\s*:\s*"([^"]+)"/.exec(readFileSync(join(proj, 'AppScope', 'app.json5'), 'utf8'))[1]
const hapOf = (d) => join(d, 'entry', 'build', 'default', 'outputs', 'default', 'entry-default-unsigned.hap')
const stackOf = (hap) => {
  h('uninstall', bundle)
  h('install', hap)
  h('shell', `aa start -a EntryAbility -b ${bundle}`)
  sleep(6000)
  h('shell', 'uitest dumpLayout -p /data/local/tmp/st.json')
  return ((/"text":"STACK([^"]*)"/.exec(h('shell', 'cat /data/local/tmp/st.json')) || [])[1] || '').replace(/\\n/g, '\n')
}
const FRAME = /at\s+([^\s(]+)\s+\(([^()|\s]+\|[^()|\s]+\|[^()|\s]+\|[^():]+\.ts):(\d+):(\d+)\)/g
// 真值：原版堆栈经原版 sourceMaps
const maps = JSON.parse(readFileSync(join(proj, 'entry/build/default/cache/default/default@CompileArkTS/esmodule/release/sourceMaps.map'), 'utf8'))
const truth = [...stackOf(hapOf(proj)).matchAll(FRAME)].map(([, fn, key, l, c]) => {
  const m = maps[key]
  const sc = new SourceMapConsumer({ ...m, sources: Array.isArray(m.sources) ? m.sources : JSON.parse(String(m.sources).replace(/'/g, '"')), names: [] })
  let p = sc.originalPositionFor({ line: +l, column: Math.max(0, +c - 1) })
  if (!p.line) p = sc.originalPositionFor({ line: +l, column: Math.max(0, +c - 1), bias: SourceMapConsumer.LEAST_UPPER_BOUND })
  return `${fn}:${p.line}`
})
check('原版堆栈可解析（真值）', truth.length >= 3, truth.join(' '))
const out = join(tmpdir(), 'shield-restack-out')
rmSync(out, { recursive: true, force: true })
const r = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', proj, '--out', out], { encoding: 'utf8' })
const id = (/build=([\w-]+)/.exec(r.stdout) || [])[1]
check('加固', r.status === 0 && existsSync(hapOf(out)), id)
const raw = stackOf(hapOf(out))
const f = join(tmpdir(), 'shield-restack.txt')
writeFileSync(f, raw)
const restored = [...execFileSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'restack', id, f], { encoding: 'utf8' }).matchAll(/at\s+(\S+)\s+\([^:]+:(\d+)([^)]*)\)/g)].map(([, n, l, note]) => ({ n, l, note }))
check('加固版堆栈里函数名被混淆（看不到原函数名）', !/at (validateAmount|computeFee|submitOrder) /.test(raw) && / at /.test(raw), raw.split('\n').filter((x) => x.includes(' at ')).slice(0, 2).join(' | '))
truth.forEach((t, i) => {
  const [n, l] = t.split(':')
  const x = restored[i] || {}
  const exact = x.n === n && x.l === l
  const fnOnly = x.n === n && /函数所在行/.test(x.note || '')
  check(`第 ${i + 1} 帧还原：${n} 第 ${l} 行`, exact || fnOnly, `${x.n}:${x.l}${x.note || ''}`)
})
h('uninstall', bundle)
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
