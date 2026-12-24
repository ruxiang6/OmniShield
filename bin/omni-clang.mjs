#!/usr/bin/env node
// OmniShield 编译器级混淆包装（BK-041 / 046 / 047 / 048）：把它设成 CC / CXX（Xcode：CC = 路径/omni-clang；NDK：CC=… 或 CMake CMAKE_C_COMPILER_LAUNCHER 不适用，直接替换编译器）
//   源码 → clang -S -emit-llvm → 改写 IR（指令替换 / 基本块分裂 / 虚假控制流 / 间接跳转）→ 同一个 clang 只做代码生成
//   环境变量：OMNI_CC 真实编译器（默认 clang / clang++；Xcode 下用 xcrun）、OMNI_OBF=sub,split,bcf,ind（默认全部）、
//             OMNI_OBF_FUNCS=函数名通配，逗号分隔（默认全部）、OMNI_OBF_RATIO=0.6、OMNI_OBF_OFF=1 关闭（直接透传）
import { spawnSync } from 'child_process'
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { basename, dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const { obfuscateIR } = await import(join(HERE, '..', 'core', 'llvmobf.mjs'))
let args = process.argv.slice(2)
// 选项（CMake 启动器模式下环境变量不可控，用参数传）：--omni-obf=sub,split,bcf,ind --omni-ratio=0.6 --omni-funcs=通配 --omni-stats=统计文件
//   --omni-fallback：混淆或代码生成失败时这个文件按原样编译（统计里记 fallback），不让整个构建失败（安卓 Gradle 插件用）
const omni = {}
while (args.length && args[0].startsWith('--omni-')) {
  const [k, v = ''] = args.shift().slice(7).split(/=(.*)/s)
  omni[k] = v
}
// CMake 编译器启动器模式（CMAKE_<LANG>_COMPILER_LAUNCHER / <LANG>_COMPILER_LAUNCHER 属性）：第一个参数是真正的编译器
let launcherCc = null
if (args.length && /(^|[\\/])(clang|clang\+\+|[\w.-]*-clang|[\w.-]*-clang\+\+|gcc|g\+\+|cc|c\+\+)(-\d+)?(\.exe|\.cmd)?$/i.test(args[0]) && !args[0].startsWith('-')) launcherCc = args.shift()
const cxx = launcherCc ? /\+\+(-\d+)?(\.exe|\.cmd)?$/i.test(launcherCc) : /\+\+$/.test(basename(process.argv[1]))
const real = launcherCc ? [launcherCc] : (process.env.OMNI_CC || (cxx ? 'clang++' : 'clang')).split(' ')
const run = (a) => spawnSync(real[0], [...real.slice(1), ...a], { stdio: 'inherit' }).status ?? 1
const SRC = /\.(c|cc|cpp|cxx|c\+\+|m|mm)$/i
const srcs = args.filter((a) => SRC.test(a) && !a.startsWith('-'))
const compileOnly = args.includes('-c') && !args.some((a) => ['-E', '-S', '-M', '-MM', '-emit-llvm', '-fsyntax-only'].includes(a))
const archs = args.filter((a, i) => args[i - 1] === '-arch')
if (process.env.OMNI_OBF_OFF || omni.off !== undefined || !compileOnly || srcs.length !== 1 || archs.length > 1) {
  if (archs.length > 1 && compileOnly) process.stderr.write('omni-clang: 一次编多个架构，本文件未混淆（请按架构分别编译）\n')
  process.exit(run(args))
}
await (await import(join(HERE, '..', 'core', 'compile-gate.mjs'))).compileGate('omni-clang', [...real, ...args])
const oi = args.indexOf('-o')
const out = oi >= 0 ? args[oi + 1] : basename(srcs[0]).replace(SRC, '.o')
const T = mkdtempSync(join(tmpdir(), 'omni-cc-'))
// process.exit 不会执行 finally：退出前自己删临时目录（否则每编译一个文件留一份 omni-cc-*）
const exit = (c) => {
  rmSync(T, { recursive: true, force: true })
  process.exit(c)
}
const ll = join(T, 'in.ll')
try {
  // 1. 源码 → IR（依赖文件等照常生成）
  const a1 = args.filter((a, i) => a !== '-c' && i !== oi && i !== oi + 1)
  let st = run([...a1, '-S', '-emit-llvm', '-o', ll])
  if (st) exit(st)
  // 测试用：模拟代码生成阶段出错（验证加固流程的整体回退 / 单文件回退）
  if (process.env.OMNI_TEST_FAIL) {
    process.stderr.write('LLVM ERROR: omni-clang test failure (OMNI_TEST_FAIL)\n')
    if (omni.fallback !== undefined) {
      if (omni.stats) appendFileSync(omni.stats, JSON.stringify({ src: srcs[0], fallback: true, reason: 'OMNI_TEST_FAIL' }) + '\n')
      exit(run(args))
    }
    exit(1)
  }
  // 2. 改写
  const passes = new Set((omni.obf || process.env.OMNI_OBF || 'sub,split,bcf,ind,str').split(',').map((x) => x.trim()).filter(Boolean))
  const include = (omni.funcs || process.env.OMNI_OBF_FUNCS || '').split(',').map((x) => x.trim()).filter(Boolean)
  const fallback = (why) => {
    // 回退：按原样编译这个文件（原参数，不经 IR 改写）
    process.stderr.write(`omni-clang: ${srcs[0]} 混淆失败，按原样编译（${String(why).split('\n')[0].slice(0, 200)}）\n`)
    if (omni.stats) appendFileSync(omni.stats, JSON.stringify({ src: srcs[0], fallback: true, reason: String(why).split('\n')[0].slice(0, 200) }) + '\n')
    exit(run(args))
  }
  let r
  try {
    r = obfuscateIR(readFileSync(ll, 'utf8'), { passes, include, ratio: +(omni.ratio || process.env.OMNI_OBF_RATIO || 0.6) })
  } catch (e) {
    if (omni.fallback !== undefined) fallback(e.message)
    throw e
  }
  // ObjC ARC 的「保持存活」标记调用（llvm.objc.clang.arc.use / noop.use）本应由优化流水线里的 ObjCARCContract 删除；
  // 代码生成阶段关闭了 IR 优化（否则混淆会被还原），这里直接去掉（运行时本就不做任何事）
  writeFileSync(ll, r.ir.replace(/^\s*(?:(?:tail|notail|musttail)\s+)?call void \(\.\.\.\) @llvm\.objc\.clang\.arc\.(?:noop\.)?use\([^\n]*\n/gm, ''))
  // 目标三元组取自 IR 并显式传给代码生成（Xcode 把 -target 放在响应文件里；不传时 clang 会按本机默认平台改写模块三元组，生成 macOS 目标文件）
  const triple = (/^target triple = "([^"]+)"/m.exec(r.ir) || [])[1]
  if (process.env.OMNI_OBF_VERBOSE) process.stderr.write(`omni-clang: ${srcs[0]} ${JSON.stringify(r.stats)}\n`)
  if (r.note) process.stderr.write(`omni-clang: ${r.note}\n`)
  const statsLine = JSON.stringify({ src: srcs[0], ...r.stats })
  // 3. 只做代码生成（不再跑 IR 优化，否则会把混淆还原）；有间接跳转时关掉尾合并 / 尾复制（被取地址的块经尾复制后地址会算错），并关掉 arm64 -O0 默认的 GlobalISel（间接跳转目标块里的 PHI 实测会残留到机器码阶段导致后端崩溃）
  const keep = []
  for (let i = 0; i < args.length; i++) {
    const a = args[i]
    if (/^-O/.test(a) || /^-(g|m|f(PIC|pic|PIE|pie))/.test(a) || a === '-target' || a === '-arch' || a === '-isysroot') {
      keep.push(a)
      if (a === '-target' || a === '-arch' || a === '-isysroot') keep.push(args[++i])
    } else if (/^--target=|^-mmacosx-version-min|^-miphoneos-version-min|^-mios-simulator-version-min/.test(a)) keep.push(a)
  }
  // 间接跳转（ind）：苹果 clang 在 -O1 及以上代码生成会把指向原有块的间接跳转折叠回直接跳转，所以开了 ind 时代码生成用 -O0
  // （IR 已经是 -O2 优化过的，-O0 只影响寄存器分配与指令选择，性能有一定下降）；OMNI_OBF_CODEGEN 可覆盖
  const cg = omni.codegen || process.env.OMNI_OBF_CODEGEN || (passes.has('ind') ? '-O0' : null)
  if (cg) for (let i = keep.length - 1; i >= 0; i--) if (/^-O/.test(keep[i])) keep.splice(i, 1)
  if (cg) keep.push(cg)
  st = run([...keep.filter((a) => !/^-M/.test(a)), ...(triple ? ['-target', triple] : []), '-Wno-override-module', '-Xclang', '-disable-llvm-passes', ...(passes.has('ind') ? ['-mllvm', '-global-isel=false', '-mllvm', '-enable-tail-merge=false', '-mllvm', '-disable-tail-duplicate', '-mllvm', '-disable-early-taildup', '-mllvm', '-tail-dup-placement=false'] : []), '-c', ll, '-o', out])
  if (st && omni.fallback !== undefined) fallback(`代码生成失败（退出码 ${st}）`)
  // 统计在成功后再写（失败回退的文件只记 fallback）
  if (omni.stats) appendFileSync(omni.stats, statsLine + '\n')
  exit(st)
} finally {
  rmSync(T, { recursive: true, force: true })
}
