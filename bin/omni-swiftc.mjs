#!/usr/bin/env node
// OmniShield Swift 编译器级混淆包装：用法同 swiftc（命令行 / 脚本 / CI 构建）
//   Swift 源码 → swiftc -wmo -emit-ir（整模块一份 IR，Swift 自己的 LLVM 流水线已完成协程降级等）→ 改写 IR（指令替换 / 基本块分裂 / 虚假控制流 / 间接跳转）
//   → clang 只做代码生成得到目标文件 → 需要可执行文件 / 动态库时再交给 swiftc 链接（Swift 运行库等照常带上）
//   同时要 .swiftmodule 等产物（-emit-module）时，先原样跑一遍 swiftc 生成这些产物，再用混淆后的目标文件覆盖代码产物
//   环境变量：OMNI_SWIFTC 真实 swiftc（默认 xcrun swiftc）、OMNI_CC 代码生成用的 clang（默认 xcrun clang，须与 swiftc 同一工具链）、
//             OMNI_OBF / OMNI_OBF_FUNCS / OMNI_OBF_RATIO / OMNI_OBF_OFF / OMNI_OBF_VERBOSE / OMNI_OBF_CODEGEN 同 omni-clang
//   不支持：Xcode 逐文件编译（-output-file-map / -frontend 调用）——这类调用原样透传、不混淆，并提示
import { spawnSync } from 'child_process'
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { basename, dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const { obfuscateIR } = await import(join(HERE, '..', 'core', 'llvmobf.mjs'))
const swiftc = (process.env.OMNI_SWIFTC || 'xcrun swiftc').split(' ')
const clang = (process.env.OMNI_CC || 'xcrun clang').split(' ')
const args = process.argv.slice(2)
const sh = (cmd, a) => spawnSync(cmd[0], [...cmd.slice(1), ...a], { stdio: 'inherit' }).status ?? 1
const srcs = args.filter((a) => /\.swift$/.test(a) && !a.startsWith('-'))
const NOCODE = ['-typecheck', '-parse', '-emit-module-only', '-emit-sil', '-emit-silgen', '-emit-ir', '-emit-bc', '-emit-assembly', '-dump-ast', '-dump-parse', '-print-ast', '-frontend', '-output-file-map', '-emit-imported-modules', '-version', '--version']
if (process.env.OMNI_OBF_OFF || !srcs.length || args.some((a) => NOCODE.includes(a))) {
  if (args.includes('-output-file-map') || args.includes('-frontend')) process.stderr.write('omni-swiftc: Xcode 逐文件编译调用未混淆（请用整模块命令行构建，见 docs/编译器级混淆.md）\n')
  process.exit(sh(swiftc, args))
}
const oi = args.indexOf('-o')
const compileOnly = args.includes('-c') || args.includes('-emit-object')
const lib = args.includes('-emit-library')
const out = oi >= 0 ? args[oi + 1] : compileOnly ? basename(srcs[0]).replace(/\.swift$/, '.o') : lib ? 'libmain.dylib' : 'main'
const T = mkdtempSync(join(tmpdir(), 'omni-swiftc-'))
try {
  // 0. 同时要模块等产物：先原样编一遍（产物照常生成，代码产物随后被覆盖）
  if (args.some((a) => /^-emit-(module|objc-header|dependencies|tbd)/.test(a))) {
    const st0 = sh(swiftc, args)
    if (st0) process.exit(st0)
  }
  // 1. 整模块 IR
  const drop = new Set(['-c', '-emit-object', '-emit-library', '-emit-executable', '-wmo', '-whole-module-optimization', '-incremental', '-enable-batch-mode', '-emit-module', '-emit-objc-header', '-emit-dependencies', '-emit-tbd', '-static'])
  const dropWithVal = new Set(['-o', '-emit-module-path', '-emit-objc-header-path', '-emit-tbd-path', '-num-threads', '-j'])
  const base = []
  for (let i = 0; i < args.length; i++) {
    const a = args[i]
    if (dropWithVal.has(a)) { i++; continue }
    if (drop.has(a) || /^-emit-(module|objc-header|tbd)-path=/.test(a) || /^-j\d+$/.test(a)) continue
    base.push(a)
  }
  const ll = join(T, 'module.ll')
  const flags = base.filter((a) => !srcs.includes(a))
  let st = sh(swiftc, [...flags, '-wmo', '-emit-ir', ...srcs, '-o', ll])
  if (st) process.exit(st)
  // 2. 改写
  const passes = new Set((process.env.OMNI_OBF || 'sub,split,bcf,ind').split(',').map((x) => x.trim()).filter(Boolean))
  const include = (process.env.OMNI_OBF_FUNCS || '').split(',').map((x) => x.trim()).filter(Boolean)
  const r = obfuscateIR(readFileSync(ll, 'utf8'), { passes, include, ratio: +(process.env.OMNI_OBF_RATIO || 0.6) })
  writeFileSync(ll, r.ir)
  if (process.env.OMNI_OBF_VERBOSE) process.stderr.write(`omni-swiftc: ${srcs.length} 个文件 ${JSON.stringify(r.stats)}\n`)
  // 3. 代码生成（目标三元组取自 IR；不再跑 IR 优化；有间接跳转时 -O0、关 GlobalISel 并关尾合并 / 尾复制，原因同 omni-clang）
  const obj = compileOnly ? out : join(T, 'module.o')
  const cg = process.env.OMNI_OBF_CODEGEN || (passes.has('ind') ? '-O0' : '-O2')
  st = sh(clang, ['-Wno-override-module', '-Xclang', '-disable-llvm-passes', cg, ...(args.includes('-g') ? ['-g'] : []), ...(passes.has('ind') ? ['-mllvm', '-global-isel=false', '-mllvm', '-enable-tail-merge=false', '-mllvm', '-disable-tail-duplicate', '-mllvm', '-disable-early-taildup', '-mllvm', '-tail-dup-placement=false'] : []), '-c', ll, '-o', obj])
  if (st || compileOnly) process.exit(st)
  // 4. 链接（swiftc 负责带上 Swift 运行库、自动链接选项）
  const linkFlags = flags.filter((a, i) => !/^-(O|Onone|Osize|Ounchecked|g|module-name|parse-as-library|enable-testing|swift-version)$/.test(a) && !/^-(O|Onone|Osize)$/.test(flags[i - 1] || '') && !(flags[i - 1] === '-module-name' || flags[i - 1] === '-swift-version'))
  st = sh(swiftc, [...linkFlags, ...(lib ? ['-emit-library'] : []), obj, '-o', out])
  process.exit(st)
} finally {
  rmSync(T, { recursive: true, force: true })
}
