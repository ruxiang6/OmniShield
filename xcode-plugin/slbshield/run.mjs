// SLB-Shield Xcode 构建入口（slbshield/bin/clang、slbshield/bin/swiftc 调用）：node run.mjs <clang|swiftc> <编译器参数…>；node run.mjs --prepare 预先生成运行时防护库
//   按 slbshield/config.json 决定混淆方式（all / key / off + 字符串加密），交给引擎里的 omni-clang / omni-swiftc；
//   第一次编译某个平台（真机 / 模拟器）时生成运行时防护静态库 lib/libslbguard-<平台>.a（防护代码本身也经字符串加密与控制流混淆），
//   策略 / 配置 / 引擎更新后自动重新生成。
import { spawnSync } from 'child_process'
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'fs'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HOME = dirname(fileURLToPath(import.meta.url))
const ENGINE = join(HOME, 'engine')
const [tool, ...args] = process.argv.slice(2)
const xcrun = (a) => spawnSync('xcrun', a, { encoding: 'utf8' })
const realTool = () => (xcrun(['-f', tool === 'swiftc' ? 'swiftc' : 'clang']).stdout || '').trim() || tool
const pass = () => process.exit(spawnSync(realTool(), args, { stdio: 'inherit' }).status ?? 1)

let cfg = {}
try {
  cfg = JSON.parse(readFileSync(join(HOME, 'config.json'), 'utf8'))
} catch {}
// 准备运行时防护库（真机 + 模拟器）：Xcode 规划构建时就要求链接输入文件存在；新检出的工程里没有时（旧版本接入的工程忽略了 lib/），
// CI 在 xcodebuild 前执行：node slbshield/run.mjs --prepare
if (tool === '--prepare') {
  if (cfg.guard !== false) for (const p of ['iphoneos', 'iphonesimulator']) ensureGuard(p, args[0] || '12.0')
  console.log(`✔ 运行时防护库已就绪：${join(HOME, 'lib')}`)
  process.exit(0)
}
if (tool === '--build-guard') {
  await buildGuard(args[0], args[1])
  process.exit(0)
}
if (cfg.enable === false || !existsSync(ENGINE)) pass()

// 目标平台：从参数（含 @响应文件）里的 -target 三元组判断
const flat = args.flatMap((a) => {
  if (!a.startsWith('@')) return [a]
  try {
    return readFileSync(a.slice(1), 'utf8').split(/\s+/).map((x) => x.replace(/^"(.*)"$/, '$1')).filter(Boolean)
  } catch {
    return [a]
  }
})
const ti = flat.findIndex((a) => a === '-target' || a.startsWith('--target='))
const triple = ti < 0 ? '' : flat[ti].startsWith('--target=') ? flat[ti].slice(9) : flat[ti + 1] || ''
const platform = /-ios[\d.]*-simulator$/.test(triple) ? 'iphonesimulator' : /-ios[\d.]*$/.test(triple) ? 'iphoneos' : null
const minOS = (/-ios([\d.]+)/.exec(triple) || [])[1] || '13.0'
if (cfg.guard !== false && platform) ensureGuard(platform, minOS)

const mode = cfg.nativeObfuscation || 'all'
const passes = [...(mode === 'off' ? [] : ['sub', 'split', 'bcf', 'ind']), ...(cfg.strings === false ? [] : ['str'])]
if (!passes.length) pass()
const funcs = mode === 'key' ? (cfg.keyFunctions || []).join(',') : ''
mkdirSync(join(HOME, 'reports'), { recursive: true })
const stats = join(HOME, 'reports', 'last-build.jsonl')
const env = { ...process.env, OMNI_OBF: passes.join(','), OMNI_OBF_FUNCS: funcs, OMNI_OBF_STATS: stats }
if (tool === 'swiftc') {
  process.exit(spawnSync(process.execPath, [join(ENGINE, 'bin', 'omni-swiftc.mjs'), ...args], { stdio: 'inherit', env }).status ?? 1)
}
const extra = [`--omni-obf=${passes.join(',')}`, ...(funcs ? [`--omni-funcs=${funcs}`] : []), `--omni-stats=${stats}`]
process.exit(spawnSync(process.execPath, [join(ENGINE, 'bin', 'omni-clang.mjs'), ...extra, realTool(), ...args], { stdio: 'inherit', env }).status ?? 1)

/** 运行时防护静态库：过期才重新生成；并发编译时用目录锁，只有一个进程生成，其余等待 */
function ensureGuard(platform, minOS) {
  const lib = join(HOME, 'lib', `libslbguard-${platform}.a`)
  const deps = [join(HOME, 'config.json'), join(HOME, cfg.policy || 'policy.json'), join(ENGINE, 'platforms', 'ios', 'guard.mjs')].filter(existsSync)
  // 以生成成功后写的戳记文件判断是否过期（库文件本身可能是接入时放的占位）
  const stamp = join(HOME, 'lib', `.stamp-${platform}`)
  const fresh = () => existsSync(lib) && existsSync(stamp) && deps.every((d) => statSync(d).mtimeMs <= statSync(stamp).mtimeMs)
  if (fresh()) return
  const lock = join(HOME, 'lib', `.lock-${platform}`)
  mkdirSync(join(HOME, 'lib'), { recursive: true })
  let mine = false
  try {
    mkdirSync(lock)
    mine = true
  } catch {
    for (let i = 0; i < 600 && existsSync(lock); i++) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 200)
    if (fresh()) return
  }
  try {
    const r = spawnSync(process.execPath, [join(HOME, 'run.mjs'), '--build-guard', platform, minOS], { encoding: 'utf8', env: { ...process.env, SLBSHIELD_BUILD_GUARD: '1' } })
    if (r.status !== 0) process.stderr.write(`SLB-Shield：运行时防护库生成失败（本次构建不带防护）：${(r.stderr || r.stdout).slice(-600)}\n`)
    else process.stderr.write(r.stderr || '')
  } finally {
    if (mine) rmSync(lock, { recursive: true, force: true })
  }
}

/** 生成运行时防护静态库：按策略生成 ObjC 防护代码 → 每个架构用 omni-clang（字符串加密 + 控制流混淆）编译 → 合成通用静态库（原子替换） */
async function buildGuard(platform, minOS) {
  const { loadPolicy } = await import(join(ENGINE, 'core', 'util.mjs'))
  const { objcGuard } = await import(join(ENGINE, 'platforms', 'ios', 'guard.mjs'))
  const polFile = join(HOME, cfg.policy || 'policy.json')
  const policy = loadPolicy(existsSync(polFile) ? polFile : undefined)
  const buildId = `${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-xcode-${process.pid.toString(16)}`
  const work = join(HOME, 'build', `guard-${platform}`)
  rmSync(work, { recursive: true, force: true })
  mkdirSync(work, { recursive: true })
  writeFileSync(join(work, 'SlbGuard.m'), objcGuard(policy, buildId))
  const sdk = (xcrun(['--sdk', platform, '--show-sdk-path']).stdout || '').trim()
  const clang = (xcrun(['-f', 'clang']).stdout || '').trim()
  const archs = platform === 'iphonesimulator' ? ['arm64', 'x86_64'] : ['arm64']
  const libs = []
  for (const a of archs) {
    const o = join(work, `${a}.o`)
    const t = `${a}-apple-ios${minOS}${platform === 'iphonesimulator' ? '-simulator' : ''}`
    const r = spawnSync(process.execPath, [join(ENGINE, 'bin', 'omni-clang.mjs'), '--omni-obf=sub,split,bcf,ind,str', clang, '-target', t, '-isysroot', sdk, '-fobjc-arc', '-fmodules', '-O2', '-c', join(work, 'SlbGuard.m'), '-o', o], { encoding: 'utf8' })
    if (r.status !== 0) throw new Error(`编译防护代码失败（${t}）：${(r.stderr || '').slice(-400)}`)
    const l = join(work, `${a}.a`)
    const lt = xcrun(['libtool', '-static', '-o', l, o])
    if (lt.status !== 0) throw new Error(`libtool 失败：${lt.stderr}`)
    libs.push(l)
  }
  const tmp = join(HOME, 'lib', `.libslbguard-${platform}.a.tmp`)
  mkdirSync(join(HOME, 'lib'), { recursive: true })
  const lp = libs.length > 1 ? xcrun(['lipo', '-create', ...libs, '-output', tmp]) : spawnSync('cp', [libs[0], tmp])
  if (lp.status !== 0) throw new Error(`lipo 失败：${lp.stderr}`)
  renameSync(tmp, join(HOME, 'lib', `libslbguard-${platform}.a`))
  writeFileSync(join(HOME, 'lib', `.stamp-${platform}`), buildId + '\n')
  process.stderr.write(`SLB-Shield：已生成运行时防护库（${platform}：${archs.join(' / ')}，构建号 ${buildId}）\n`)
}
