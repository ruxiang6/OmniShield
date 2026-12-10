// SO 加固性能损耗（B-08）：同一个计算库（CRC32 / 快排 / 矩阵乘 / 递归斐波那契 / 字符串处理）分别为
//   原版、代码加壳、代码加壳（关反调试）、加壳 + 函数虚拟化（全部 bench_* 函数），在设备上由测试程序 dlopen 并计时；
//   各版本交替运行 7 轮取中位数（消除先后顺序 / 频率爬升偏差），计算结果须与原版一致；输出表格（可写入 md）
// 用法：ANDROID_SERIAL=emulator-5610 node test/so-perf.mjs [输出 md]
import { execFileSync, spawnSync } from 'child_process'
import { mkdtempSync, readFileSync, writeFileSync, rmSync, readdirSync } from 'fs'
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
const SDK = process.env.ANDROID_HOME || '/opt/homebrew/share/android-commandlinetools'
const NB = join(SDK, 'ndk', readdirSync(join(SDK, 'ndk')).sort().pop(), 'toolchains/llvm/prebuilt/darwin-x86_64/bin')
const W = mkdtempSync(join(tmpdir(), 'shield-soperf-'))
const F = join(HERE, 'fixtures', 'so-perf')
execFileSync(join(NB, 'aarch64-linux-android23-clang'), ['-O2', '-shared', '-fPIC', '-fstack-protector-strong', '-Wl,--build-id=sha1', join(F, 'bench.c'), '-o', join(W, 'plain.so')])
execFileSync(join(NB, 'aarch64-linux-android23-clang'), ['-O2', join(F, 'main.c'), '-o', join(W, 'drv')])
const { packSo } = await import('../core/elf/sopack.mjs')
const src = readFileSync(join(W, 'plain.so'))
writeFileSync(join(W, 'pack.so'), packSo(src, null, { antiDebug: true, integrity: true }).buf)
writeFileSync(join(W, 'packnoad.so'), packSo(src, null, { antiDebug: false, integrity: true }).buf)
const vm = packSo(src, null, { antiDebug: true, integrity: true, vmp: (n) => n.startsWith('bench_') })
writeFileSync(join(W, 'vmp.so'), vm.buf)
const D = '/data/local/tmp/shield-soperf'
adb('shell', 'rm', '-rf', D)
adb('shell', 'mkdir', '-p', D)
const variants = ['plain.so', 'pack.so', 'packnoad.so', 'vmp.so']
for (const f of ['drv', ...variants]) adb('push', join(W, f), `${D}/${f}`)
adb('shell', 'chmod', '755', `${D}/drv`)
const KEYS = ['load', 'crc', 'sort', 'mat', 'fib', 'str']
const runs = Object.fromEntries(variants.map((f) => [f, []]))
for (let i = 0; i < 7; i++) {
  for (const f of variants) {
    const o = adb('shell', `cd ${D} && ./drv ./${f}`).trim()
    try {
      runs[f].push(JSON.parse(o.split('\n').pop()))
    } catch {
      runs[f].push({ err: o })
    }
  }
}
const res = {}
for (const f of variants) {
  const med = (k) => {
    const v = runs[f].map((r) => r[k]).filter((x) => typeof x === 'number').sort((a, b) => a - b)
    return v[v.length >> 1]
  }
  res[f] = Object.fromEntries([...KEYS.map((k) => [k, med(k)]), ['chk', runs[f][0].chk]])
}
adb('shell', 'rm', '-rf', D)
rmSync(W, { recursive: true, force: true })
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
check('各版本计算结果一致', !!res['plain.so'].chk && variants.every((f) => res[f].chk === res['plain.so'].chk), variants.map((f) => res[f].chk).join(' / '))
const NAME = { load: 'dlopen（含解密）', crc: 'CRC32 1MB × 20', sort: '快排 20 万 × 10', mat: '矩阵乘 96×96 × 10', fib: '递归 fib(30)', str: '字符串处理 1MB × 20' }
const cell = (f, k) => `${res[f][k]?.toFixed(2)} | ${res['plain.so'][k] ? (res[f][k] / res['plain.so'][k]).toFixed(2) + '×' : '—'}`
const dev = `${adb('shell', 'getprop', 'ro.product.model').trim()} / Android ${adb('shell', 'getprop', 'ro.build.version.release').trim()}`
const md = `# SO 加固性能损耗（B-08，自动生成：test/so-perf.mjs）

> 生成时间：${new Date().toISOString().slice(0, 16).replace('T', ' ')}；设备：${dev}（arm64，Apple 芯片硬件虚拟化模拟器）；各版本交替运行 7 轮取中位数，单位 ms；各版本计算结果一致。

| 项目 | 原版 | 代码加壳 | 倍数 | 加壳（关反调试） | 倍数 | 加壳 + 函数虚拟化（${vm.vm?.funcs.length || 0} 个函数） | 倍数 |
|---|---|---|---|---|---|---|---|
${KEYS.map((k) => `| ${NAME[k]} | ${res['plain.so'][k]?.toFixed(2)} | ${cell('pack.so', k)} | ${cell('packnoad.so', k)} | ${cell('vmp.so', k)} |`).join('\n')}
`
console.log('\n' + md)
if (process.argv[2]) writeFileSync(process.argv[2], md)
console.log(`${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
