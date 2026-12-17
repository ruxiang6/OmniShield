#!/usr/bin/env node
// OmniShield Swift 编译器级混淆包装：用法同 swiftc（命令行 / 脚本 / CI 构建）
//   Swift 源码 → swiftc -wmo -emit-ir（整模块一份 IR，Swift 自己的 LLVM 流水线已完成协程降级等）→ 改写 IR（指令替换 / 基本块分裂 / 虚假控制流 / 间接跳转）
//   → clang 只做代码生成得到目标文件 → 需要可执行文件 / 动态库时再交给 swiftc 链接（Swift 运行库等照常带上）
//   同时要 .swiftmodule 等产物（-emit-module）时，先原样跑一遍 swiftc 生成这些产物，再用混淆后的目标文件覆盖代码产物
//   环境变量：OMNI_SWIFTC 真实 swiftc（默认 xcrun swiftc）、OMNI_CC 代码生成用的 clang（默认 xcrun clang，须与 swiftc 同一工具链）、
//             OMNI_OBF / OMNI_OBF_FUNCS / OMNI_OBF_RATIO / OMNI_OBF_OFF / OMNI_OBF_VERBOSE / OMNI_OBF_CODEGEN 同 omni-clang
//   不支持：Xcode 逐文件编译（-output-file-map / -frontend 调用）——这类调用原样透传、不混淆，并提示
import { spawnSync } from 'child_process'
import { appendFileSync, copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { basename, dirname, join, resolve } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const { obfuscateIR } = await import(join(HERE, '..', 'core', 'llvmobf.mjs'))
const swiftc = (process.env.OMNI_SWIFTC || 'xcrun swiftc').split(' ')
const clang = (process.env.OMNI_CC || 'xcrun clang').split(' ')
const rawArgs = process.argv.slice(2)
// 响应文件（@路径，Xcode 用它传源文件列表 *.SwiftFileList）：展开后识别源文件；原样编译时仍用原参数
const args = rawArgs.flatMap((a) => {
  if (!a.startsWith('@')) return [a]
  try {
    return readFileSync(a.slice(1), 'utf8').split(/\r?\n/).map((x) => x.trim().replace(/^"(.*)"$/, '$1')).filter(Boolean)
  } catch {
    return [a]
  }
})
const sh = (cmd, a) => spawnSync(cmd[0], [...cmd.slice(1), ...a], { stdio: 'inherit' }).status ?? 1
const srcs = args.filter((a) => /\.swift$/.test(a) && !a.startsWith('-'))
const NOCODE = ['-typecheck', '-parse', '-emit-module-only', '-emit-sil', '-emit-silgen', '-emit-ir', '-emit-bc', '-emit-assembly', '-dump-ast', '-dump-parse', '-print-ast', '-frontend', '-output-file-map', '-emit-imported-modules', '-version', '--version']
// Xcode Release 构建：整模块优化 + -output-file-map + 每个源文件一个 .o（-num-threads 多线程代码生成）
//   → 先原样编译（模块、头文件、诊断、进度输出等 Xcode 需要的产物照常生成），再生成整模块混淆后的目标文件：
//     写进第一个源文件的 .o，其余源文件的 .o 换成空目标文件（链接时全部符号来自混淆后的那一份）
const XCODE = args.includes('-output-file-map') && args.includes('-c') && args.some((a) => a === '-whole-module-optimization' || a === '-wmo') && !args.includes('-frontend')
if (process.env.OMNI_OBF_OFF || !srcs.length || (!XCODE && args.some((a) => NOCODE.includes(a)))) {
  if (!process.env.OMNI_OBF_OFF && (args.includes('-output-file-map') || args.includes('-frontend'))) process.stderr.write('omni-swiftc: 非整模块（Debug 增量）编译调用，原样透传、不混淆\n')
  process.exit(sh(swiftc, rawArgs))
}
await (await import(join(HERE, '..', 'core', 'compile-gate.mjs'))).compileGate('omni-swiftc', args)
const oi = args.indexOf('-o')
const compileOnly = args.includes('-c') || args.includes('-emit-object')
const lib = args.includes('-emit-library')
const out = oi >= 0 ? args[oi + 1] : compileOnly ? basename(srcs[0]).replace(/\.swift$/, '.o') : lib ? 'libmain.dylib' : 'main'
const T = mkdtempSync(join(tmpdir(), 'omni-swiftc-'))
try {
  // 0. 同时要模块等产物（或 Xcode 模式）：先原样编一遍（产物照常生成，代码产物随后被覆盖）
  if (XCODE || args.some((a) => /^-emit-(module|objc-header|dependencies|tbd)/.test(a))) {
    const st0 = sh(swiftc, rawArgs)
    if (st0) process.exit(st0)
  }
  // 1. 整模块 IR
  const drop = new Set(['-c', '-emit-object', '-emit-library', '-emit-executable', '-wmo', '-whole-module-optimization', '-incremental', '-enable-batch-mode', '-emit-module', '-emit-objc-header', '-emit-dependencies', '-emit-tbd', '-static', '-parseable-output', '-serialize-diagnostics', '-emit-const-values', '-enable-incremental-file-hashing', '-use-frontend-parseable-output', '-save-temps', '-emit-module-source-info', '-explicit-module-build'])
  const dropWithVal = new Set(['-o', '-emit-module-path', '-emit-objc-header-path', '-emit-tbd-path', '-num-threads', '-j', '-output-file-map', '-const-gather-protocols-file', '-emit-module-interface-path', '-emit-private-module-interface-path', '-emit-abi-descriptor-path', '-index-store-path', '-pch-output-dir'])
  const base = []
  for (let i = 0; i < args.length; i++) {
    const a = args[i]
    // -Xfrontend 成对传的选项（Xcode：-Xfrontend -const-gather-protocols-file -Xfrontend <路径>）：整对去掉
    if (a === '-Xfrontend' && (drop.has(args[i + 1]) || dropWithVal.has(args[i + 1]))) {
      i += dropWithVal.has(args[i + 1]) && args[i + 2] === '-Xfrontend' ? 3 : 1
      continue
    }
    if (dropWithVal.has(a)) { i++; continue }
    if (drop.has(a) || /^-emit-(module|objc-header|tbd)-path=/.test(a) || /^-j\d+$/.test(a)) continue
    base.push(a)
  }
  const ll = join(T, 'module.ll')
  const flags = base.filter((a) => !srcs.includes(a))
  let st = sh(swiftc, [...flags, '-wmo', '-emit-ir', ...srcs, '-o', ll])
  if (st) process.exit(st)
  // 2. 改写
  const passes = new Set((process.env.OMNI_OBF || 'sub,split,bcf,ind,str').split(',').map((x) => x.trim()).filter(Boolean))
  const include = (process.env.OMNI_OBF_FUNCS || '').split(',').map((x) => x.trim()).filter(Boolean)
  const r = obfuscateIR(readFileSync(ll, 'utf8'), { passes, include, ratio: +(process.env.OMNI_OBF_RATIO || 0.6) })
  // ObjC ARC 的「保持存活」标记调用（llvm.objc.clang.arc.use / noop.use）本应由优化流水线里的 ObjCARCContract 删除；
  // 代码生成阶段关闭了 IR 优化（否则混淆会被还原），这里直接去掉（运行时本就不做任何事）
  writeFileSync(ll, r.ir.replace(/^\s*(?:(?:tail|notail|musttail)\s+)?call void \(\.\.\.\) @llvm\.objc\.clang\.arc\.(?:noop\.)?use\([^\n]*\n/gm, ''))
  // 目标三元组取自 IR 并显式传给代码生成（Xcode 把 -target 放在响应文件里；不传时 clang 会按本机默认平台改写模块三元组，生成 macOS 目标文件）
  const triple = (/^target triple = "([^"]+)"/m.exec(r.ir) || [])[1]
  if (process.env.OMNI_OBF_VERBOSE) process.stderr.write(`omni-swiftc: ${srcs.length} 个文件 ${JSON.stringify(r.stats)}\n`)
  // 3. 代码生成（目标三元组取自 IR；不再跑 IR 优化；有间接跳转时 -O0、关 GlobalISel 并关尾合并 / 尾复制，原因同 omni-clang）
  const obj = XCODE ? join(T, 'module.o') : compileOnly ? out : join(T, 'module.o')
  const cg = process.env.OMNI_OBF_CODEGEN || (passes.has('ind') ? '-O0' : '-O2')
  st = sh(clang, [...(triple ? ['-target', triple] : []), '-Wno-override-module', '-Xclang', '-disable-llvm-passes', cg, ...(args.includes('-g') ? ['-g'] : []), ...(passes.has('ind') ? ['-mllvm', '-global-isel=false', '-mllvm', '-enable-tail-merge=false', '-mllvm', '-disable-tail-duplicate', '-mllvm', '-disable-early-taildup', '-mllvm', '-tail-dup-placement=false'] : []), '-c', ll, '-o', obj])
  if (!st && XCODE) {
    // 按 output-file-map 写回各源文件的 .o：第一个放混淆后的整模块目标文件，其余放空目标文件
    const map = JSON.parse(readFileSync(args[args.indexOf('-output-file-map') + 1], 'utf8'))
    const objs = srcs.map((f) => (map[f] || map[resolve(f)] || {}).object).filter(Boolean)
    if (!objs.length) process.exit(st)
    const ti = args.indexOf('-target')
    const empty = join(T, 'empty.o')
    writeFileSync(join(T, 'empty.c'), '')
    st = sh(clang, [...(ti >= 0 ? ['-target', args[ti + 1]] : []), '-c', join(T, 'empty.c'), '-o', empty])
    if (!st) {
      copyFileSync(obj, objs[0])
      for (const o of objs.slice(1)) copyFileSync(empty, o)
      if (process.env.OMNI_OBF_STATS) appendFileSync(process.env.OMNI_OBF_STATS, JSON.stringify({ module: args[args.indexOf('-module-name') + 1] || '', files: srcs.length, ...r.stats }) + '\n')
      if (r.note) process.stderr.write(`omni-swiftc: ${r.note}\n`)
      else process.stderr.write(`omni-swiftc: 已混淆 Swift 模块（${srcs.length} 个文件，${r.stats.funcs} 个函数：指令替换 ${r.stats.sub}、块分裂 ${r.stats.split}、虚假控制流 ${r.stats.bcf}、间接跳转 ${r.stats.ind}、字符串加密 ${r.stats.str}）\n`)
    }
    process.exit(st)
  }
  if (st || compileOnly) process.exit(st)
  // 4. 链接（swiftc 负责带上 Swift 运行库、自动链接选项）
  const linkFlags = flags.filter((a, i) => !/^-(O|Onone|Osize|Ounchecked|g|module-name|parse-as-library|enable-testing|swift-version)$/.test(a) && !/^-(O|Onone|Osize)$/.test(flags[i - 1] || '') && !(flags[i - 1] === '-module-name' || flags[i - 1] === '-swift-version'))
  st = sh(swiftc, [...linkFlags, ...(lib ? ['-emit-library'] : []), obj, '-o', out])
  process.exit(st)
} finally {
  rmSync(T, { recursive: true, force: true })
}
