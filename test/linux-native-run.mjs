// Linux 原生加固真机运行验证：Lima 虚拟机（Ubuntu，Apple 虚拟化），arm64 原生运行，x86_64 经 Rosetta for Linux 运行
//   样本：独立环境静态 / PIE 程序、共享库（被主程序链接）、glibc 动态程序 + 函数虚拟化、Lua 5.4 全量（函数虚拟化）
//   检查：加固产物在 Linux 上运行结果与原版一致；篡改代码段 → 拒绝运行；strace 附加 → 拒绝运行
// 前置：limactl create --name shield-linux --vm-type vz --rosetta --mount-only /tmp/shield-lima:w template:default
// 用法：node test/linux-native-run.mjs [Lua 源码目录，默认 /tmp/x64corpus/src/lua-5.4.7]
import { execFileSync, spawnSync } from 'child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync, copyFileSync, chmodSync } from 'fs'
import { join, dirname } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const VM = process.env.SHIELD_LIMA || 'shield-linux'
const T = '/tmp/shield-lima/run'
const Z = join(process.env.HOME || '', '.slb-shield', 'toolchains', 'zig-macos-aarch64-0.13.0', 'zig')
const LLD = execFileSync('bash', ['-c', `ls ${process.env.ANDROID_HOME || '/opt/homebrew/share/android-commandlinetools'}/build-tools/*/lld | tail -1`], { encoding: 'utf8' }).trim()
const LUA = process.argv[2] || '/tmp/x64corpus/src/lua-5.4.7'
if (spawnSync('limactl', ['shell', VM, 'true']).status !== 0 || !existsSync(Z)) {
  console.log(`- 跳过（没有运行中的 Lima 虚拟机 ${VM} 或 zig 交叉编译器）`)
  process.exit(0)
}
process.env.SHIELD_BUILDS_DIR = join(T, 'builds')
const { hardenElf } = await import('../platforms/desktop/elf.mjs')
const { parse } = await import('../core/elf/sopack.mjs')
rmSync(T, { recursive: true, force: true })
mkdirSync(T, { recursive: true })
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const sh = (...a) => execFileSync(a[0], a.slice(1), { stdio: 'pipe', encoding: 'utf8', maxBuffer: 64 << 20 })
const vm = (cmd) => spawnSync('limactl', ['shell', '--workdir', T, VM, 'sh', '-c', cmd], { encoding: 'utf8', timeout: 120000 })
const quiet = { info() {}, ok() {}, warn() {}, bad() {}, step() {} }
const harden = async (f, include) => {
  const { log } = await import('../core/util.mjs')
  const save = { ...log }
  Object.assign(log, quiet)
  try {
    await hardenElf(join(T, f), { desktop: { native: { antiDebug: true, integrity: true, vmp: include ? { include, maxFunctions: 100000 } : undefined } } }, { out: join(T, f + '.shield') })
  } finally {
    Object.assign(log, save)
  }
}
// 在加密的代码段中间改一个字节
const tamper = (f) => {
  const b = readFileSync(join(T, f + '.shield'))
  const e = parse(b)
  const x = e.sh.find((s) => s.n === '.text')
  const off = x.offset + (x.size >> 1)
  b[off] ^= 0x5a
  writeFileSync(join(T, f + '.tamper'), b)
  chmodSync(join(T, f + '.tamper'), 0o755)
}

const SEL = ['x86_64', 'aarch64']
const E = join(HERE, 'fixtures', 'linux-elf')
const cases = [] // { f, run, arch, lib? }
for (const a of SEL) {
  const tgt = a === 'x86_64' ? 'x86_64-linux-musl' : 'aarch64-linux-gnu.2.28'
  const ff = ['-target', `${a}-linux-none`, '-O2', '-ffreestanding', '-fno-stack-protector', '-nostdlib']
  sh(Z, 'cc', '-Wl,--build-id=sha1', ...ff, '-static', '-fno-pic', '-no-pie', '-o', join(T, `hello-static-${a}`), join(E, 'hello.c'))
  sh(Z, 'cc', '-Wl,--build-id=sha1', ...ff, '-static-pie', '-fPIE', '-o', join(T, `hello-pie-${a}`), join(E, 'hello.c'))
  cases.push({ f: `hello-static-${a}`, arch: a }, { f: `hello-pie-${a}`, arch: a })
  // 共享库 + 链接它的主程序
  mkdirSync(join(T, `lib-${a}`), { recursive: true })
  // 共享库用 clang + lld（与发行版工具链一样带 build-id；zig 链接共享库时会忽略 --build-id）
  sh('clang', '-target', `${a}-linux-gnu`, '-O2', '-fPIC', '-ffreestanding', '-c', join(E, 'lib.c'), '-o', join(T, `l-${a}.o`))
  sh(LLD, '-flavor', 'gnu', '--build-id=sha1', '-shared', '-soname', 'libslbtest.so', '-o', join(T, `lib-${a}`, 'libslbtest.so'), join(T, `l-${a}.o`))
  writeFileSync(join(T, 'libmain.c'), '#include <stdio.h>\n#include <stdint.h>\nuint32_t slb_lib_hash(const char*);\nint main(int c,char**v){printf("LIB_OK %08x %08x\\n",slb_lib_hash("hello"),slb_lib_hash(v[0]+0==0?"":"world"));return 0;}\n')
  if (a === 'aarch64') {
    sh(Z, 'cc', '-Wl,--build-id=sha1', '-target', tgt, '-O2', '-o', join(T, `libmain-${a}`), join(T, 'libmain.c'), join(T, `lib-${a}`, 'libslbtest.so'), '-Wl,--build-id=sha1')
    cases.push({ f: `lib-${a}/libslbtest.so`, arch: a, lib: true, run: `./libmain-${a}` })
  }
  // glibc / musl 程序 + 函数虚拟化
  sh(Z, 'cc', '-Wl,--build-id=sha1', '-target', tgt, '-O2', '-o', join(T, `vmtest-${a}`), join(HERE, 'fixtures', 'mac-native', 'vmtest.c'))
  cases.push({ f: `vmtest-${a}`, arch: a, vmp: ['slb_*'] })
}
// Lua 5.4 全量
const haveLua = existsSync(join(LUA, 'src', 'lapi.c'))
if (haveLua) {
  writeFileSync(join(T, 't.lua'), `local t = {} for i = 1, 3000 do t[i] = (i * 7919) % 211 end table.sort(t)
local s = 0 for i, v in ipairs(t) do s = (s * 31 + v * i) % 1000000007 end
local function fib(n) return n < 2 and n or fib(n - 1) + fib(n - 2) end
local str = ('The quick brown fox'):upper():gsub('O', '0')
print(s, fib(22), str, string.format('%.6f %x %q', math.pi, 255, 'a\\nb'), #('x'):rep(1000), math.floor(-3.5), 7 // 2, 2 ^ 10, pcall(error, 'boom'))
local co = coroutine.wrap(function (a) local b = coroutine.yield(a + 1) return b * 2 end) print(co(1), co(21))
print(select('#', string.byte('hello', 1, -1)), ('%5.2f|%-5d|%s'):format(3.14159, 42, {} ~= nil), os.time{year=2020, month=1, day=1, hour=0} ~= nil)`)
  const srcs = readdirSync(join(LUA, 'src')).filter((f) => f.endsWith('.c') && f !== 'luac.c').map((f) => join(LUA, 'src', f))
  for (const a of SEL) {
    const tgt = a === 'x86_64' ? 'x86_64-linux-musl' : 'aarch64-linux-gnu.2.28'
    sh(Z, 'cc', '-Wl,--build-id=sha1', '-target', tgt, '-O2', '-DLUA_USE_POSIX', '-o', join(T, `lua-${a}`), ...srcs, '-lm')
    cases.push({ f: `lua-${a}`, arch: a, vmp: ['luaV_*', 'luaH_*', 'luaS_*', 'luaO_*', 'str_*', 'tconcat', 'sort*', 'auxsort'], run: `./lua-${a}.X t.lua` })
  }
}

for (const c of cases) {
  try {
    await harden(c.f, c.vmp)
  } catch (e) {
    check(`${c.f}：加固`, false, e.message)
    continue
  }
  // 共享库：每个版本放进单独目录用 LD_LIBRARY_PATH 加载（不在共享目录里原地覆盖同一文件——虚拟机页缓存会读到旧内容）
  const libDir = (suffix) => {
    const d = `libv${suffix || '.orig'}-${c.arch}`
    mkdirSync(join(T, d), { recursive: true })
    copyFileSync(join(T, c.f + suffix), join(T, d, 'libslbtest.so'))
    return d
  }
  const cmd = (suffix) => (c.lib ? `LD_LIBRARY_PATH=${libDir(suffix)} ${c.run}` : c.run ? c.run.replace('.X', suffix) : `./${c.f}${suffix}`)
  const run = (suffix) => vm(cmd(suffix))
  const o = run('')
  const h = run('.shield')
  const okRun = o.status === 0 && h.status === 0 && o.stdout === h.stdout && o.stdout.length > 4
  tamper(c.f)
  const t = run('.tamper')
  const tOk = t.status !== 0 && t.stdout !== o.stdout
  const s = vm(`strace -f -o /dev/null env ${cmd('.shield')}`)
  const sOk = s.status !== 0 && s.stdout !== o.stdout
  check(`${c.f}（${c.arch === 'x86_64' ? 'x86_64，Rosetta' : 'arm64 原生'}${c.vmp ? '，函数虚拟化' : ''}）：运行结果与原版一致；篡改代码段被拦截；strace 附加被拦截`, okRun && tOk && sOk, `${okRun ? '一致' : `不一致（原 ${o.status} ${o.stdout.trim().slice(0, 60)} / 加固 ${h.status} ${(h.stdout + h.stderr).trim().slice(0, 80)}）`}；篡改 ${tOk ? '拦截' : `未拦截（${t.status}）`}；strace ${sOk ? '拦截' : `未拦截（${s.status}）`}`)
}
if (!haveLua) console.log('- 跳过 Lua（没有源码目录）')
rmSync(T, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
