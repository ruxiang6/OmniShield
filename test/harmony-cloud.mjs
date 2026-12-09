// 鸿蒙云手机识别回归（D-19）：同一工程按不同策略加固、编译、在模拟器 / 设备上运行，读测试构建的诊断日志
//   1. 真实输入：读到传感器 / 摄像头 / 电量 / 型号等信号，模拟器上不误判为云手机
//   2. 测试构建（harmony.debug + testCloud）用云手机特征替换输入：cgroup 容器特征、型号关键词、弱特征组合各自命中
//   3. 处置 exit：命中后进程退出
// 用法：node test/harmony-cloud.mjs <鸿蒙工程目录>（需已连接鸿蒙模拟器 / 设备）
import { cpSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
import { spawnSync } from 'child_process'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const DEVECO = '/Applications/DevEco-Studio.app/Contents'
const HDC = join(DEVECO, 'sdk/default/openharmony/toolchains/hdc')
const proj = process.argv[2]
const target = (spawnSync(HDC, ['list', 'targets'], { encoding: 'utf8' }).stdout || '').split('\n').find((l) => l.trim() && !l.includes('Empty'))
if (!proj || !existsSync(join(proj || '', 'AppScope', 'app.json5')) || !target) {
  console.error('用法：harmony-cloud.mjs <鸿蒙工程目录>，并连接鸿蒙模拟器 / 设备')
  process.exit(2)
}
const h = (...a) => spawnSync(HDC, ['-t', target.trim(), ...a], { encoding: 'utf8', maxBuffer: 64 << 20 }).stdout || ''
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
const env = { ...process.env, DEVECO_SDK_HOME: join(DEVECO, 'sdk'), NODE_HOME: join(DEVECO, 'tools', 'node'), PATH: `${join(DEVECO, 'tools', 'node', 'bin')}:${join(DEVECO, 'tools', 'ohpm', 'bin')}:${process.env.PATH}` }
const bundle = /"bundleName"\s*:\s*"([^"]+)"/.exec(readFileSync(join(proj, 'AppScope', 'app.json5'), 'utf8'))[1]
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const W = mkdtempSync(join(tmpdir(), 'shield-hmcloud-'))
const find = (d, f, out = []) => {
  for (const e of readdirSync(d)) {
    const p = join(d, e)
    if (statSync(p).isDirectory()) {
      if (!/oh_modules|\.hvigor/.test(e)) find(p, f, out)
    } else if (f(p)) out.push(p)
  }
  return out
}
cpSync(proj, join(W, 'src'), { recursive: true, filter: (s) => !/(^|\/)(build|\.hvigor|oh_modules)(\/|$)/.test(s.slice(proj.length)) })

function variant(name, harmony) {
  const pol = join(W, `${name}.json`)
  writeFileSync(pol, JSON.stringify({ harmony }))
  const out = join(W, name)
  const r = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', join(W, 'src'), '--target', 'harmony', '--out', out, '--policy', pol], { encoding: 'utf8', maxBuffer: 64 << 20 })
  if (r.status) return { err: '加固失败 ' + r.stdout.split('\n').filter((l) => l.includes('✖')).join(' ') }
  const b = spawnSync(join(DEVECO, 'tools/node/bin/node'), [join(DEVECO, 'tools/hvigor/bin/hvigorw.js'), '--mode', 'module', '-p', 'product=default', '-p', 'buildMode=release', 'assembleHap', '--no-daemon'], { cwd: out, env, encoding: 'utf8', maxBuffer: 256 << 20 })
  const hap = find(out, (p) => /\/outputs\//.test(p) && p.endsWith('.hap'))[0]
  if (!hap) return { err: '编译失败 ' + (b.stdout || '').split('\n').filter((l) => /ERROR/.test(l)).slice(0, 3).join(' ') }
  h('uninstall', bundle)
  h('install', hap)
  h('shell', 'hilog -r')
  h('shell', `aa start -a EntryAbility -b ${bundle}`)
  sleep(10000)
  const log = h('shell', 'hilog -x').split('\n').filter((l) => l.includes('SLBShield'))
  const alive = h('shell', `pidof ${bundle}`).trim().length > 0
  return { log: log.join('\n'), alive }
}

const dets = (extra = {}) => ({ debug: true, detections: { cloudPhone: { action: 'report' }, ...extra } })
// 1. 真实输入
const r0 = variant('real', dets())
const sig = (r0.log || '').match(/cloud sensors=\d+ cams=-?\d+ soc=\d+ plugged=\w+/)
check('真实输入：读到传感器 / 摄像头 / 电量信号', !!sig, r0.err || (sig ? sig[0] : '没有诊断日志'))
check('真实输入：模拟器 / 真机不误判为云手机', !!sig && !/hit 14 /.test(r0.log), (r0.log.match(/hit 14 [^\n]*/) || ['无命中'])[0])
// 2. 云手机特征替换输入
for (const [tc, want, label] of [['cgroup', 'cgroup:kubepods', '进程 cgroup 容器特征'], ['model', 'model:redroid', '设备型号云手机关键词'], ['weak', 's0c0b100', '弱特征组合（无传感器 + 无摄像头 + 恒满电充电）']]) {
  const r = variant(tc, { ...dets(), testCloud: tc })
  check(`测试输入：${label} 命中`, new RegExp(`hit 14 ${want}`).test(r.log || ''), r.err || (r.log.match(/hit 14 [^\n]*/) || ['未命中'])[0])
}
// 3. 处置 exit
const rx = variant('exit', { debug: true, testCloud: 'model', detections: { cloudPhone: { action: 'exit' }, emulator: { action: 'ignore' } } })
check('处置 exit：命中后进程退出', /hit 14 model:redroid -> 5/.test(rx.log || '') && !rx.alive, rx.err || `进程${rx.alive ? '仍在' : '已退出'}`)
h('uninstall', bundle)
rmSync(W, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
