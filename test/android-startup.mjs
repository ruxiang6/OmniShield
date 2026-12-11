// 安卓冷启动耗时（游戏招标 GM-161 / GM-005）：同一演示应用 原版 / 默认加固 / 加固 + 代码虚拟化 + Java2C，
//   三个版本轮流测 3 轮、每轮 am start -S -W 冷启动 8 次（丢弃每轮第 1 次）取中位数与 P90（TotalTime：进程创建到首帧），输出表格（可写入 md）
// 用法：ANDROID_SERIAL=emulator-5640 node test/android-startup.mjs [输出 md]
import { execFileSync, spawnSync } from 'child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const serial = process.env.ANDROID_SERIAL
if (!serial) {
  console.error('请设置 ANDROID_SERIAL')
  process.exit(2)
}
const adb = (...a) => spawnSync('adb', ['-s', serial, ...a], { encoding: 'utf8' }).stdout || ''
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
const W = mkdtempSync(join(tmpdir(), 'shield-startup-'))
const PKG = 'com.example.shielddemo'
const SRC = join(HERE, 'fixtures', 'android-demo', 'build', 'demo.apk')
execFileSync('bash', [join(HERE, 'fixtures', 'android-demo', 'build.sh')], { stdio: 'ignore' })
const harden = (name, pol) => {
  const p = join(W, `${name}.json`)
  writeFileSync(p, JSON.stringify(pol))
  const out = join(W, `${name}.apk`)
  const r = spawnSync(process.execPath, [join(HERE, '..', 'shield.mjs'), 'harden', SRC, '--out', out, '--policy', p], { encoding: 'utf8', env: { ...process.env, SHIELD_BUILDS_DIR: join(W, 'builds') } })
  if (r.status) throw new Error(`加固失败 ${name}`)
  return out
}
const variants = [
  ['原版', SRC],
  ['默认加固（DEX 加密 + 原生核心 + 全部检测）', harden('def', {})],
  ['加固 + 代码虚拟化 + Java2C（Calc 类）', harden('vm', { android: { vmp: { include: ['com.example.shielddemo.Calc'] } } })]
]
// 三个版本轮流测（同包名不能共存，每轮重装），共 ROUNDS 轮、每轮冷启动 N 次（丢弃第 1 次预热）：抵消模拟器 / 宿主机负载随时间的波动
const N = 8
const ROUNDS = 3
const times = variants.map(() => [])
for (let r = 0; r < ROUNDS; r++) {
  variants.forEach(([, apk], vi) => {
    adb('uninstall', PKG)
    adb('install', '-r', apk)
    for (let i = 0; i < N; i++) {
      const o = adb('shell', 'am', 'start', '-S', '-W', '-n', `${PKG}/.MainActivity`)
      const m = /TotalTime:\s*(\d+)/.exec(o)
      if (m && i > 0) times[vi].push(+m[1])
      sleep(1500)
    }
    adb('shell', 'am', 'force-stop', PKG)
  })
}
const rows = variants.map(([name], vi) => {
  const t = times[vi].sort((a, b) => a - b)
  return { name, med: t[t.length >> 1], p90: t[Math.floor(t.length * 0.9)], n: t.length }
})
adb('uninstall', PKG)
rmSync(W, { recursive: true, force: true })
const base = rows[0].med
const dev = `${adb('shell', 'getprop', 'ro.product.model').trim()} / Android ${adb('shell', 'getprop', 'ro.build.version.release').trim()}`
const md = `# 安卓冷启动耗时（GM-161，自动生成：test/android-startup.mjs）

> 生成时间：${new Date().toISOString().slice(0, 16).replace('T', ' ')}；设备：${dev}（arm64，Apple 芯片硬件虚拟化模拟器）；三个版本轮流测 ${ROUNDS} 轮、每轮冷启动 ${N} 次（丢弃每轮第 1 次），共 ${rows[0].n} 个样本，TotalTime（进程创建到首帧）单位 ms。

| 版本 | 中位数 | P90 | 相对原版 |
|---|---|---|---|
${rows.map((r) => `| ${r.name} | ${r.med} | ${r.p90} | ${r === rows[0] ? '—' : `${r.med - base >= 0 ? '+' : ''}${r.med - base} ms（${(((r.med - base) / base) * 100).toFixed(0)}%）`} |`).join('\n')}

说明：演示应用业务很轻，原版启动本身很快，加固的固定开销（解密载荷、原生核心初始化、启动期检测）在比例上会被放大；业务越重的真实应用，比例越小。真机上绝对时间不同，相对开销大致一致。
`
console.log(md)
if (process.argv[2]) writeFileSync(process.argv[2], md)
const ok = rows.every((r) => r.n >= (N - 2) * ROUNDS && r.med > 0)
console.log(`${ok ? '✔' : '✖'} 三个版本都测到有效数据`)
process.exit(ok ? 0 : 1)
