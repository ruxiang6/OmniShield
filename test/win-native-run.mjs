// Windows 原生加固运行验证（无 Windows 真机时的替代）：Lima 虚拟机里的 Wine 10（x86_64，经 Rosetta 运行）
//   样本：独立环境 exe（带 TLS 回调）/ 带 CFG 的 exe / DLL + LoadLibrary 加载方 / mingw 程序 + 函数虚拟化 / Lua 5.4 全量 + 函数虚拟化 / 32 位 exe
//   检查：hardenPe 加固后在 Wine 里运行结果与原版一致；篡改代码段 → 拒绝运行
//   说明：Wine 是 Windows API 的重新实现，不是真 Windows——PEB / 调试器相关行为与真机不同，反调试不在这里验证
// 前置：Lima 虚拟机 shield-linux（见 test/linux-native-run.mjs）+ amd64 多架构（含 universe）+ apt install wine:amd64 libz-mingw-w64
// 用法：node test/win-native-run.mjs [Lua 源码目录，默认 /tmp/x64corpus/src/lua-5.4.7]
import { execFileSync, spawnSync } from 'child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync, copyFileSync } from 'fs'
import { join, dirname } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const VM = process.env.SHIELD_LIMA || 'shield-linux'
const T = '/tmp/shield-lima/win'
const Z = join(process.env.HOME || '', '.slb-shield', 'toolchains', 'zig-macos-aarch64-0.13.0', 'zig')
const SDK = process.env.ANDROID_HOME || '/opt/homebrew/share/android-commandlinetools'
const NB = join(SDK, 'ndk', readdirSync(join(SDK, 'ndk')).sort().pop(), 'toolchains/llvm/prebuilt/darwin-x86_64/bin')
const LUA = process.argv[2] || '/tmp/x64corpus/src/lua-5.4.7'
if (spawnSync('limactl', ['shell', VM, 'sh', '-c', 'command -v wine64 || command -v wine']).status !== 0 || !existsSync(Z)) {
  console.log(`- 跳过（Lima 虚拟机 ${VM} 未运行 / 没有 Wine，或没有 zig）`)
  process.exit(0)
}
process.env.SHIELD_BUILDS_DIR = join(T, 'builds')
const { hardenPe } = await import('../platforms/desktop/pe.mjs')
const { parsePe } = await import('../platforms/desktop/pe.mjs')
const { log } = await import('../core/util.mjs')
rmSync(T, { recursive: true, force: true })
mkdirSync(T, { recursive: true })
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const sh = (...a) => execFileSync(a[0], a.slice(1), { stdio: 'pipe', encoding: 'utf8', maxBuffer: 64 << 20 })
const WINE = 'WINEDEBUG=-all WINEPREFIX=$HOME/.shield-wine64 $(command -v wine64 || command -v wine)'
const wine = (dir, cmd) => {
  const r = spawnSync('limactl', ['shell', '--workdir', join(T, dir), VM, 'sh', '-c', `${WINE} ${cmd}`], { encoding: 'utf8', timeout: 180000 })
  return { status: r.status, out: (r.stdout || '').replace(/\r/g, '') }
}
// 首次运行初始化 Wine 前缀：Debian / Ubuntu 把 user32 依赖的 zlib1.dll 拆到 libz-mingw-w64，需先放进 system32，否则 user32 / gdi32 等加载失败
spawnSync('limactl', ['shell', VM, 'sh', '-c', `P=$HOME/.shield-wine64; [ -f $P/system.reg ] || { mkdir -p $P/drive_c/windows/system32; cp /usr/x86_64-w64-mingw32/lib/zlib1.dll $P/drive_c/windows/system32/ 2>/dev/null; ${WINE} wineboot -i; }`], { timeout: 900000 })
const quiet = async (fn) => {
  const save = { ...log }
  for (const k of ['info', 'ok', 'warn', 'bad', 'step']) log[k] = () => {}
  try {
    return await fn()
  } finally {
    Object.assign(log, save)
  }
}
const tamper = (src, dst) => {
  const b = readFileSync(src)
  const p = parsePe(b)
  const s = p.secs.find((x) => x.name === '.text')
  b[s.raw + (Math.min(s.rawSize, s.vsize) >> 1)] ^= 0x5a // 取有效大小的中间：文件对齐填充区不会被加载
  writeFileSync(dst, b)
}
const W = join(HERE, 'fixtures', 'win-pe')
const cases = [] // { dir, exe, target（被加固的文件）, vmp, run（命令，{X} 换成加固 / 篡改后的文件名）}
mkdirSync(join(T, 'free'))
// 1. 独立环境 exe（TLS 回调）+ CFG 版
writeFileSync(join(T, 'free', 'k32.def'), 'LIBRARY kernel32.dll\nEXPORTS\nGetStdHandle\nWriteFile\nExitProcess\n')
sh(join(NB, 'llvm-dlltool'), '-m', 'i386:x86-64', '-d', join(T, 'free', 'k32.def'), '-l', join(T, 'free', 'kernel32.lib'))
const wcc = ['-target', 'x86_64-pc-windows-msvc', '-O2', '-ffreestanding', '-fno-stack-protector', '-fno-builtin', '-mno-stack-arg-probe']
sh('clang', ...wcc, '-c', join(W, 'hello.c'), '-o', join(T, 'free', 'hello.obj'))
sh(join(NB, 'lld-link'), '/nologo', '/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib', '/dynamicbase', `/out:${join(T, 'free', 'hello.exe')}`, join(T, 'free', 'hello.obj'), join(T, 'free', 'kernel32.lib'))
sh('clang', ...wcc, '-Xclang', '-cfguard', '-DSLB_CFG', '-c', join(W, 'hello.c'), '-o', join(T, 'free', 'hello-cfg.obj'))
spawnSync(join(NB, 'lld-link'), ['/nologo', '/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib', '/dynamicbase', '/guard:cf', `/out:${join(T, 'free', 'hello-cfg.exe')}`, join(T, 'free', 'hello-cfg.obj'), join(T, 'free', 'kernel32.lib')])
cases.push({ dir: 'free', target: 'hello.exe', label: '独立环境 exe（TLS 回调）' }, { dir: 'free', target: 'hello-cfg.exe', label: '带 CFG 的 exe' })
// 32 位
writeFileSync(join(T, 'free', 'k32-x86.def'), 'LIBRARY kernel32.dll\nEXPORTS\nGetStdHandle@4\nWriteFile@20\nExitProcess@4\n')
sh(join(NB, 'llvm-dlltool'), '-m', 'i386', '-k', '-d', join(T, 'free', 'k32-x86.def'), '-l', join(T, 'free', 'kernel32-x86.lib'))
const w32 = ['-target', 'i686-pc-windows-msvc', '-O2', '-ffreestanding', '-fno-stack-protector', '-fno-builtin', '-mno-stack-arg-probe']
sh('clang', ...w32, '-c', join(W, 'hello.c'), '-o', join(T, 'free', 'hello32.obj'))
sh(join(NB, 'lld-link'), '/nologo', '/machine:x86', '/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib', '/dynamicbase', '/safeseh:no', `/out:${join(T, 'free', 'hello32.exe')}`, join(T, 'free', 'hello32.obj'), join(T, 'free', 'kernel32-x86.lib'))
cases.push({ dir: 'free', target: 'hello32.exe', label: '32 位 exe', x86: true })
// 2. DLL + 加载方（mingw）
mkdirSync(join(T, 'dll'))
sh('clang', ...wcc, '-c', join(W, 'lib.c'), '-o', join(T, 'dll', 'lib.obj'))
sh(join(NB, 'lld-link'), '/nologo', '/dll', '/entry:_DllMainCRTStartup', '/nodefaultlib', '/dynamicbase', `/out:${join(T, 'dll', 'slbtest.dll')}`, join(T, 'dll', 'lib.obj'))
writeFileSync(join(T, 'dll', 'loader.c'), '#include <windows.h>\n#include <stdio.h>\ntypedef unsigned (*F)(const char*);\nint main(int c,char**v){HMODULE h=LoadLibraryA(v[1]);if(!h){printf("LOADFAIL %lu\\n",GetLastError());return 3;}F f=(F)GetProcAddress(h,"slb_dll_hash");printf("DLL_OK %08x %08x\\n",f("hello"),f("OmniShield"));return 0;}\n')
sh(Z, 'cc', '-target', 'x86_64-windows-gnu', '-O2', join(T, 'dll', 'loader.c'), '-o', join(T, 'dll', 'loader.exe'))
cases.push({ dir: 'dll', target: 'slbtest.dll', label: 'DLL（LoadLibrary 加载）', run: 'loader.exe {X}' })
// 3. mingw 程序 + 函数虚拟化
mkdirSync(join(T, 'vm'))
sh(Z, 'cc', '-target', 'x86_64-windows-gnu', '-O2', join(HERE, 'fixtures', 'mac-native', 'vmtest.c'), '-o', join(T, 'vm', 'vmtest.exe'))
cases.push({ dir: 'vm', target: 'vmtest.exe', label: 'mingw 程序 + 函数虚拟化', vmp: ['slb_*'] })
// 4. Lua 5.4
if (existsSync(join(LUA, 'src', 'lapi.c'))) {
  mkdirSync(join(T, 'lua'))
  const srcs = readdirSync(join(LUA, 'src')).filter((f) => f.endsWith('.c') && f !== 'luac.c').map((f) => join(LUA, 'src', f))
  sh(Z, 'cc', '-target', 'x86_64-windows-gnu', '-O2', '-o', join(T, 'lua', 'lua.exe'), ...srcs)
  writeFileSync(join(T, 'lua', 't.lua'), `local t = {} for i = 1, 3000 do t[i] = (i * 7919) % 211 end table.sort(t)
local s = 0 for i, v in ipairs(t) do s = (s * 31 + v * i) % 1000000007 end
local function fib(n) return n < 2 and n or fib(n - 1) + fib(n - 2) end
local str = ('The quick brown fox'):upper():gsub('O', '0')
print(s, fib(22), str, string.format('%.6f %x %q', math.pi, 255, 'a\\nb'), #('x'):rep(1000), math.floor(-3.5), 7 // 2, 2 ^ 10, pcall(error, 'boom'))
local co = coroutine.wrap(function (a) local b = coroutine.yield(a + 1) return b * 2 end) print(co(1), co(21))`)
  cases.push({ dir: 'lua', target: 'lua.exe', label: 'Lua 5.4 全量 + 函数虚拟化', vmp: ['luaV_*', 'luaH_*', 'luaS_*', 'luaO_*', 'str_*', 'tconcat', 'sort*', 'auxsort'], run: '{X} t.lua' })
} else console.log('- 跳过 Lua（没有源码目录）')

for (const c of cases) {
  const d = join(T, c.dir)
  const shield = c.target.replace(/(\.\w+)$/, '-shield$1')
  const tamp = c.target.replace(/(\.\w+)$/, '-tamper$1')
  let rec
  try {
    rec = await quiet(() => hardenPe(join(d, c.target), { desktop: { native: { antiDebug: true, integrity: true, vmp: c.vmp ? { include: c.vmp, maxFunctions: 100000 } : undefined } } }, { out: join(d, shield) }))
  } catch (e) {
    check(`${c.label}：加固`, false, e.message)
    continue
  }
  tamper(join(d, shield), join(d, tamp))
  const cmd = (f) => (c.run ? c.run.replace('{X}', f) : f)
  const o = wine(c.dir, cmd(c.target))
  if (c.x86 && (o.status !== 0 || !o.out.trim())) {
    console.log(`- 跳过 ${c.label}（这套 Wine 不能运行 32 位程序：原版也跑不起来）`)
    continue
  }
  const h = wine(c.dir, cmd(shield))
  const t = wine(c.dir, cmd(tamp))
  const vmN = rec?.platforms?.vmFuncs ?? null
  const okRun = o.status === 0 && h.status === 0 && o.out === h.out && o.out.trim().length > 3
  const tOk = t.out !== o.out
  check(`${c.label}：Wine 中运行结果与原版一致；篡改代码段被拦截`, okRun && tOk, `${okRun ? '一致' : `不一致（原 ${o.status} ${o.out.trim().slice(0, 60)} / 加固 ${h.status} ${h.out.trim().slice(0, 60)}）`}；篡改${tOk ? '拦截' : `未拦截（${t.status}）`}${vmN ? `；虚拟化 ${vmN} 个函数` : ''}`)
}
rmSync(T, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
