// OmniShield 开源版冒烟测试：开源版（核心能力为商业版占位实现）能跑通基础加固、降级正确、报告如实说明
//   1. 版本标识为 oss
//   2. 安卓：编出演示 APK → 基础加固成功、签名校验通过；报告说明原生防护核心 / 代码虚拟化为商业版能力、SO 加壳跳过；
//      设了 ANDROID_SERIAL 时装到模拟器运行，输出与原版一致
//   3. H5：基础混淆照常；要求 JS 虚拟化时说明为商业版能力
//   4. LLVM 编译器包装：C 程序照常编译运行，提示未做混淆
// 用法：[ANDROID_SERIAL=模拟器] node test/oss-smoke.mjs [开源副本目录，默认本仓库]
import { spawnSync } from 'child_process'
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join, resolve } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const ROOT = resolve(process.argv[2] || join(HERE, '..'))
const SHIELD = join(ROOT, 'shield.mjs')
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const W = mkdtempSync(join(tmpdir(), 'oss-smoke-'))
const env = { ...process.env, SHIELD_BUILDS_DIR: join(W, 'b'), SHIELD_REPORTS_DIR: join(W, 'r') }
const sh = (cmd, a, o = {}) => spawnSync(cmd, a, { encoding: 'utf8', env, maxBuffer: 64 << 20, ...o })

const { EDITION } = await import(join(ROOT, 'core', 'edition.mjs'))
check('版本标识为开源版（oss）', EDITION === 'oss', EDITION)

// 安卓
const fx = join(ROOT, 'test', 'fixtures', 'android-demo')
sh('bash', [join(fx, 'build.sh')])
const apk = join(fx, 'build', 'demo.apk')
if (existsSync(apk)) {
  const out = join(W, 'demo-oss.apk')
  const r = sh(process.execPath, [SHIELD, 'harden', apk, '--out', out, '--target', 'android'])
  const log = r.stdout + r.stderr
  check('安卓基础加固成功（DEX 加壳、字符串加密、运行时防护、重签名）', r.status === 0 && existsSync(out), log.split('\n').filter((l) => /✖/.test(l)).join(' ').slice(0, 200))
  check('报告如实说明：原生防护核心为商业版能力、SO 加壳跳过', /原生防护核心[^\n]*商业版能力/.test(log) && /未加壳：SO 加壳 \/ 虚拟化：商业版能力/.test(log))
  const pol = join(W, 'vmp.json')
  writeFileSync(pol, JSON.stringify({ android: { vmp: { include: ['com.example.shielddemo.Calc'] } } }))
  const v = sh(process.execPath, [SHIELD, 'harden', apk, '--out', join(W, 'demo-vmp.apk'), '--target', 'android', '--policy', pol])
  check('要求代码虚拟化：加固照常完成，说明代码虚拟化为商业版能力', v.status === 0 && /代码虚拟化 \/ Java2C：商业版能力/.test(v.stdout + v.stderr))
  const serial = process.env.ANDROID_SERIAL
  if (serial && r.status === 0) {
    const adb = (...a) => spawnSync('adb', ['-s', serial, ...a], { encoding: 'utf8' }).stdout || ''
    const runApk = (p) => {
      adb('uninstall', 'com.example.shielddemo')
      adb('install', '-r', p)
      adb('shell', 'am', 'start', '-n', 'com.example.shielddemo/.MainActivity')
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 8000)
      adb('shell', 'uiautomator', 'dump', '/sdcard/oss.xml')
      return (adb('shell', 'cat', '/sdcard/oss.xml').match(/SHIELD_DEMO_OK[^"]*/) || [''])[0]
    }
    const a = runApk(apk)
    const b = runApk(out)
    adb('uninstall', 'com.example.shielddemo')
    check('开源版加固的 APK 在模拟器上运行，输出与原版一致', a.length > 0 && a === b, b.slice(0, 80))
  }
} else check('安卓演示 APK 编译', false, '需要 Android SDK（ANDROID_HOME）与 JDK')

// H5
const h5 = join(ROOT, 'test', 'fixtures', 'h5')
if (existsSync(h5)) {
  const r = sh(process.execPath, [SHIELD, 'harden', h5, '--out', join(W, 'h5-out'), '--target', 'web'])
  check('H5 基础混淆照常', r.status === 0 && existsSync(join(W, 'h5-out')), (r.stdout + r.stderr).split('\n').filter((l) => /✖/.test(l)).join(' ').slice(0, 160))
  const pol = join(W, 'web.json')
  writeFileSync(pol, JSON.stringify({ web: { vmp: { all: true } } }))
  const v = sh(process.execPath, [SHIELD, 'harden', h5, '--out', join(W, 'h5-vmp'), '--target', 'web', '--policy', pol])
  check('要求 JS 虚拟化：照常完成，说明为商业版能力', v.status === 0 && /JS 代码虚拟化：商业版能力/.test(v.stdout + v.stderr + (existsSync(join(W, 'r')) ? readdirSync(join(W, 'r')).map((f) => readFileSync(join(W, 'r', f), 'utf8')).join('') : '')))
}

// LLVM 编译器包装
const c = join(W, 'hello.c')
writeFileSync(c, '#include <stdio.h>\nint add(int a,int b){return a*b+a;}\nint main(){printf("OSS_OK %d\\n", add(6,7));return 0;}\n')
// omni-clang 只在「单文件只编译（-c）」时做 IR 混淆，编译加链接一步完成时直接透传：先 -c 再链接
const cc = sh(process.execPath, [join(ROOT, 'bin', 'omni-clang.mjs'), '-O1', '-c', c, '-o', join(W, 'hello.o')])
sh('clang', [join(W, 'hello.o'), '-o', join(W, 'hello')])
const run = existsSync(join(W, 'hello')) ? sh(join(W, 'hello'), []) : { stdout: '' }
check('omni-clang：照常编译运行，并提示 LLVM 混淆为商业版能力', /OSS_OK 48/.test(run.stdout) && /LLVM 编译器级混淆：商业版能力/.test(cc.stderr), (cc.stderr || '').slice(0, 160))

rmSync(W, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
