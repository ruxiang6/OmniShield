// 鸿蒙兼容矩阵（I-05 / I-07）：同一份自检工程，依次把 compatibleSdkVersion 设为各 API 版本，原版与加固版分别编译、安装运行、比对自检结果
// 用法：node test/harmony-matrix.mjs <自检工程目录> [输出 md] [版本列表，如 10,12,18]
import { spawnSync } from 'child_process'
import { cpSync, existsSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const [proj, outMd = join(SHIELD, 'docs', '鸿蒙兼容矩阵.md'), list] = process.argv.slice(2)
const VERS = { 10: '4.0.0', 11: '4.1.0', 12: '5.0.0', 13: '5.0.1', 14: '5.0.2', 15: '5.0.3', 16: '5.0.4', 17: '5.0.5', 18: '5.1.0', 19: '5.1.1', 20: '6.0.0', 21: '6.0.1', 22: '6.0.2' }
const apis = (list ? list.split(',') : Object.keys(VERS)).map(Number)
const DEVECO = '/Applications/DevEco-Studio.app/Contents'
const HDC = join(DEVECO, 'sdk/default/openharmony/toolchains/hdc')
const target = (spawnSync(HDC, ['list', 'targets'], { encoding: 'utf8' }).stdout || '').split('\n').find((l) => l.trim() && !l.includes('Empty'))
if (!proj || !target) {
  console.error('用法：harmony-matrix.mjs <自检工程目录>，并连接鸿蒙设备 / 模拟器')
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
const bundle = /"bundleName"\s*:\s*"([^"]+)"/.exec(readFileSync(join(proj, 'AppScope', 'app.json5'), 'utf8'))[1]
const runSelftest = (dir) => {
  const pkgs = find(dir, (p) => /\/outputs\//.test(p) && /\.(hsp|hap)$/.test(p)).sort((a, b) => (a.endsWith('.hsp') ? -1 : 1) - (b.endsWith('.hsp') ? -1 : 1))
  if (!pkgs.length) return null
  h('uninstall', bundle)
  for (const p of pkgs) h('install', p)
  h('shell', `aa start -a EntryAbility -b ${bundle}`)
  sleep(10000)
  // 通知权限等系统弹窗：点「允许」后再取
  h('shell', 'uitest dumpLayout -p /data/local/tmp/mx.json')
  let d = h('shell', 'cat /data/local/tmp/mx.json')
  if (!/SELFTEST /.test(d) && /允许/.test(d)) {
    h('shell', 'uitest uiInput keyEvent Back')
    sleep(2000)
    h('shell', 'uitest dumpLayout -p /data/local/tmp/mx.json')
    d = h('shell', 'cat /data/local/tmp/mx.json')
  }
  h('uninstall', bundle)
  return ((/SELFTEST ([^"]*)/.exec(d) || [])[1] || '').split(' ; ').filter(Boolean)
}
const rows = []
for (const api of apis) {
  const W = join(tmpdir(), `shield-mx-${api}`)
  rmSync(W, { recursive: true, force: true })
  cpSync(proj, W, { recursive: true, filter: (s) => !/(^|\/)(build|\.hvigor|oh_modules)(\/|$)/.test(s.slice(proj.length)) })
  spawnSync(join(DEVECO, 'tools/ohpm/bin/ohpm'), ['install', '--all'], { cwd: W, env, encoding: 'utf8' })
  const bp = join(W, 'build-profile.json5')
  let bpt = readFileSync(bp, 'utf8').replace(/"compatibleSdkVersion"\s*:\s*"[^"]*"/, `"compatibleSdkVersion": "${VERS[api]}(${api})"`)
  // 归一化 OHMUrl 只允许 API 12 及以上：低版本工程按系统要求关闭
  if (api < 12) bpt = bpt.replace(/"useNormalizedOHMUrl"\s*:\s*true/, '"useNormalizedOHMUrl": false')
  writeFileSync(bp, bpt)
  const t0 = Date.now()
  const b = hvigor(W)
  const row = { api, build: b.status === 0 }
  if (row.build) {
    const a = runSelftest(W)
    const out = W + '-shield'
    rmSync(out, { recursive: true, force: true })
    const r = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', W, '--out', out, ...(process.env.MX_POLICY ? ['--policy', process.env.MX_POLICY] : [])], { encoding: 'utf8', maxBuffer: 64 << 20 })
    row.harden = r.status === 0
    row.rollback = (r.stdout.match(/自动退回 (\d+) 处/g) || []).map((x) => +x.match(/\d+/)[0]).reduce((x, y) => x + y, 0)
    const c = row.harden ? runSelftest(out) : null
    row.items = a ? a.length : 0
    row.diff = a && c ? a.filter((x, i) => x !== c[i] && !/^diskcheck=/.test(x)).length : -1
    row.disk = c ? (c.find((x) => x.startsWith('diskcheck=')) || '') : ''
    // 调试：MX_SHOW=正则 打印原版 / 加固版的指定项；MX_KEEP=1 保留加固产物（便于检查包内是否残留明文）
    if (process.env.MX_SHOW && a && c) for (const [t, l] of [['原版', a], ['加固', c]]) for (const x of l.filter((y) => new RegExp(process.env.MX_SHOW).test(y))) console.log(`  ${t} ${x}`)
    if (process.env.MX_KEEP) console.log(`  保留加固产物 ${out}`)
    else rmSync(out, { recursive: true, force: true })
  }
  rmSync(W, { recursive: true, force: true })
  row.sec = Math.round((Date.now() - t0) / 1000)
  rows.push(row)
  console.log(JSON.stringify(row))
}
const md = `# 鸿蒙兼容矩阵（自动生成：test/harmony-matrix.mjs）

> 生成时间：${new Date().toISOString().slice(0, 16).replace('T', ' ')}。
> 方法：同一份自检工程（${rows[0]?.items || 26} 项语言特性 / 系统能力，含 HAR、原生模块、首选项、关系型数据库），把 compatibleSdkVersion 依次设为各 API 版本，原版与加固版各自编译、安装、运行，逐项比对自检结果。
> 环境：DevEco Studio / SDK 6.0.2（API 22），运行在 HarmonyOS 6.0.2 模拟器。**只有一个运行时版本**：本表证明的是「按各 API 版本编译的工程加固后行为不变」；更早系统版本的真机运行需补测。

| compatibleSdkVersion | 原版编译 | 加固（自动退回处数） | 自检项 | 加固前后差异 | 数据库落盘 | 耗时 |
|---|---|---|---|---|---|---|
${rows.map((r) => `| ${VERS[r.api]}(${r.api}) | ${r.build ? '通过' : '失败'} | ${r.build ? (r.harden ? `通过（${r.rollback}）` : '失败') : '—'} | ${r.items ?? '—'} | ${r.diff === 0 ? '0（一致）' : r.diff > 0 ? `${r.diff} 项不同` : '—'} | ${r.disk || '—'} | ${r.sec}s |`).join('\n')}
`
writeFileSync(outMd, md)
console.log(`\n矩阵已写入 ${outMd}`)
