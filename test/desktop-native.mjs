// 桌面原生程序加固回归（不需要 Windows / Linux 真机）：
//   Linux ELF / Windows PE：本机交叉编译样本 → 加固 → 静态复检（工具解析、按产物参数还原与原文件逐字节一致、明文消失、完整性哈希、入口 / TLS / CFG / 导入）
//   macOS Mach-O：本机直接运行（arm64 + Rosetta x86_64）：结果一致、篡改代码 / 注入库 / 改资源 / 调试器附加均被拦截
import { execFileSync, spawnSync } from 'child_process'
import { mkdirSync, readFileSync, rmSync, writeFileSync, chmodSync, existsSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'
import { createHash } from 'crypto'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const T = join(tmpdir(), 'shield-desktop-native')
rmSync(T, { recursive: true, force: true })
mkdirSync(T, { recursive: true })
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const SDK = process.env.ANDROID_HOME || '/opt/homebrew/share/android-commandlinetools'
const NB = join(SDK, 'ndk', execFileSync('ls', [join(SDK, 'ndk')], { encoding: 'utf8' }).trim().split('\n').pop(), 'toolchains/llvm/prebuilt/darwin-x86_64/bin')
const LLD = execFileSync('bash', ['-c', `ls ${SDK}/build-tools/*/lld | tail -1`], { encoding: 'utf8' }).trim()
const RES = execFileSync('clang', ['-print-resource-dir'], { encoding: 'utf8' }).trim()
const sh = (...a) => execFileSync(a[0], a.slice(1), { stdio: 'pipe', encoding: 'utf8' })
const shield = (...a) => spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), ...a], { encoding: 'utf8' })

// ── Linux ELF ──
const { packSo, unpackForVerify } = await import('../core/elf/sopack.mjs')
const E = join(HERE, 'fixtures', 'linux-elf')
const elfs = []
for (const a of ['x86_64', 'aarch64']) {
  const cc = ['-target', `${a}-linux-gnu`, '-O2', '-ffreestanding', '-fno-stack-protector', '-nostdinc', '-isystem', `${RES}/include`]
  sh('clang', ...cc, '-fno-pic', '-c', join(E, 'hello.c'), '-o', join(T, `h-${a}.o`))
  sh(LLD, '-flavor', 'gnu', '--build-id=sha1', '-static', '-o', join(T, `hello-static-${a}`), join(T, `h-${a}.o`))
  sh('clang', ...cc, '-fPIE', '-c', join(E, 'hello.c'), '-o', join(T, `hp-${a}.o`))
  sh(LLD, '-flavor', 'gnu', '--build-id=sha1', '-pie', '--no-dynamic-linker', '-o', join(T, `hello-pie-${a}`), join(T, `hp-${a}.o`))
  sh('clang', ...cc, '-fPIC', '-c', join(E, 'lib.c'), '-o', join(T, `l-${a}.o`))
  sh(LLD, '-flavor', 'gnu', '--build-id=sha1', '-shared', '-soname', 'libslbtest.so', '-o', join(T, `libslbtest-${a}.so`), join(T, `l-${a}.o`))
  elfs.push(`hello-static-${a}`, `hello-pie-${a}`, `libslbtest-${a}.so`)
}
for (const f of elfs) {
  const src = readFileSync(join(T, f))
  const r = packSo(src, null, { antiDebug: true, integrity: true, desktop: true })
  if (r.skip) {
    check(`ELF ${f}`, false, r.skip)
    continue
  }
  writeFileSync(join(T, f + '.shield'), r.buf)
  let rd = ''
  try {
    rd = execFileSync(join(NB, 'llvm-readelf'), ['-lhdS', join(T, f + '.shield')], { encoding: 'utf8' })
  } catch {}
  const sec = execFileSync(join(NB, 'llvm-readelf'), ['-S', join(T, f)], { encoding: 'utf8' })
  const u = unpackForVerify(r.buf)
  const same = u.ranges.every((x) => {
    const m = [...sec.matchAll(/\]\s+(\S+)\s+PROGBITS\s+([0-9a-f]+)\s+([0-9a-f]+)/g)].find((mm) => parseInt(mm[2], 16) === x.vaddr)
    return m && src.subarray(parseInt(m[3], 16), parseInt(m[3], 16) + x.size).equals(x.plain)
  })
  const hidden = !r.buf.includes(Buffer.from(f.startsWith('lib') ? 'LINUX-SO-SECRET' : 'LINUX-ELF-SECRET'))
  const hashOk = createHash('sha256').update(u.ranges[0].plain).digest('hex') === u.textHash
  const entryOk = f.startsWith('lib') ? /\(INIT\)/.test(rd) : u.entry >= u.segVaddr && u.origEntry === Number(src.readBigUInt64LE(24))
  check(`ELF ${f}：加壳 + 静态复检`, !!rd && !/LOAD.*RWE/.test(rd) && same && hidden && hashOk && entryOk && (u.flags & 10) === 10, `还原${same ? '一致' : '不一致'} 明文${hidden ? '已隐藏' : '可见'} 哈希${hashOk ? '对' : '错'} 入口${entryOk ? '对' : '错'}`)
}

// ELF x86_64 函数虚拟化（静态）：入口跳板 → 注入段解释器入口，函数表与参数块正确，其余代码还原一致
{
  const Z = join(process.env.HOME || '', '.slb-shield', 'toolchains', 'zig-macos-aarch64-0.13.0', 'zig')
  const { funcSymbols } = await import('../core/elf/sovmp.mjs')
  const { parse } = await import('../core/elf/sopack.mjs')
  if (existsSync(Z)) {
    sh(Z, 'cc', '-target', 'x86_64-linux-gnu', '-O2', '-o', join(T, 'vmtest-x64.elf'), join(HERE, 'fixtures', 'mac-native', 'vmtest.c'))
    const src = readFileSync(join(T, 'vmtest-x64.elf'))
    const r = packSo(src, null, { antiDebug: true, integrity: true, desktop: true, vmp: (n) => n.startsWith('slb_') })
    const u = unpackForVerify(r.buf)
    const e = parse(r.buf)
    const ph = e.ph.filter((x) => x.type === 1)
    const v2o = (v) => { const x = ph.find((q) => v >= q.vaddr && v < q.vaddr + q.filesz); return x ? v - x.vaddr + x.offset : -1 }
    const fns = funcSymbols(src, parse(src))
    const vm = r.buf.indexOf(Buffer.from('SPMV'))
    let wired = vm > 0 && v2o(Number(r.buf.readBigUInt64LE(vm + 8))) === vm
    for (const [id, n] of (r.vm?.funcs || []).entries()) {
      const f = fns.get(n)
      const t = u.ranges[0]
      const b = t.plain.subarray(f.vaddr - t.vaddr, f.vaddr - t.vaddr + 16)
      const k = b.readUInt32BE(0) === 0xf30f1efa ? 4 : 0
      const tgt = f.vaddr + k + 10 + b.readInt32LE(k + 6)
      const tab = v2o(Number(r.buf.readBigUInt64LE(vm + 16)))
      wired &&= b[k] === 0x68 && b.readInt32LE(k + 1) === id && r.buf.readUInt32BE(v2o(tgt)) === 0xf30f1efa && r.buf[v2o(tgt) + 4] === 0x9c && Number(r.buf.readBigUInt64LE(tab + id * 24)) === f.vaddr
    }
    check(`ELF x86_64：函数虚拟化 ${r.vm?.funcs.length || 0} 个函数，入口跳板 / 函数表 / 参数块正确（静态）`, (r.vm?.funcs.length || 0) >= 4 && wired && u.textHash === createHash('sha256').update(u.ranges[0].plain).digest('hex'))
  } else console.log('- 跳过 ELF x86_64 虚拟化检查（没有 zig 交叉编译器）')
}

// ── Windows PE ──
const { packPe, unpackPeForVerify, parsePe, peFunctions } = await import('../platforms/desktop/pe.mjs')
const W = join(HERE, 'fixtures', 'win-pe')
writeFileSync(join(T, 'k32.def'), 'LIBRARY kernel32.dll\nEXPORTS\nGetStdHandle\nWriteFile\nExitProcess\n')
sh(join(NB, 'llvm-dlltool'), '-m', 'i386:x86-64', '-d', join(T, 'k32.def'), '-l', join(T, 'kernel32.lib'))
const wcc = ['-target', 'x86_64-pc-windows-msvc', '-O2', '-ffreestanding', '-fno-stack-protector', '-fno-builtin', '-mno-stack-arg-probe']
sh('clang', ...wcc, '-c', join(W, 'hello.c'), '-o', join(T, 'hello.obj'))
sh(join(NB, 'lld-link'), '/nologo', '/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib', '/dynamicbase', `/out:${join(T, 'hello.exe')}`, join(T, 'hello.obj'), join(T, 'kernel32.lib'))
sh('clang', ...wcc, '-Xclang', '-cfguard', '-DSLB_CFG', '-c', join(W, 'hello.c'), '-o', join(T, 'hello-cfg.obj'))
spawnSync(join(NB, 'lld-link'), ['/nologo', '/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib', '/dynamicbase', '/guard:cf', `/out:${join(T, 'hello-cfg.exe')}`, join(T, 'hello-cfg.obj'), join(T, 'kernel32.lib')])
sh('clang', ...wcc, '-c', join(W, 'lib.c'), '-o', join(T, 'lib.obj'))
sh(join(NB, 'lld-link'), '/nologo', '/dll', '/entry:_DllMainCRTStartup', '/nodefaultlib', '/dynamicbase', `/out:${join(T, 'slbtest.dll')}`, join(T, 'lib.obj'))
// 32 位（x86）样本：stdcall 修饰名的 kernel32 导入库
writeFileSync(join(T, 'k32-x86.def'), 'LIBRARY kernel32.dll\nEXPORTS\nGetStdHandle@4\nWriteFile@20\nExitProcess@4\n')
sh(join(NB, 'llvm-dlltool'), '-m', 'i386', '-k', '-d', join(T, 'k32-x86.def'), '-l', join(T, 'kernel32-x86.lib'))
const w32 = ['-target', 'i686-pc-windows-msvc', '-O2', '-ffreestanding', '-fno-stack-protector', '-fno-builtin', '-mno-stack-arg-probe']
sh('clang', ...w32, '-c', join(W, 'hello.c'), '-o', join(T, 'hello32.obj'))
sh(join(NB, 'lld-link'), '/nologo', '/machine:x86', '/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib', '/dynamicbase', '/safeseh:no', `/out:${join(T, 'hello32.exe')}`, join(T, 'hello32.obj'), join(T, 'kernel32-x86.lib'))
sh('clang', ...w32, '-c', join(W, 'lib.c'), '-o', join(T, 'lib32.obj'))
sh(join(NB, 'lld-link'), '/nologo', '/machine:x86', '/dll', '/entry:_DllMainCRTStartup@12', '/nodefaultlib', '/dynamicbase', '/safeseh:no', `/out:${join(T, 'slbtest32.dll')}`, join(T, 'lib32.obj'))
for (const [f, secret] of [['hello.exe', 'WIN-PE-SECRET'], ['hello-cfg.exe', 'WIN-PE-SECRET'], ['slbtest.dll', 'WIN-DLL-SECRET'], ['hello32.exe', 'WIN-PE-SECRET'], ['slbtest32.dll', 'WIN-DLL-SECRET']]) {
  const src = readFileSync(join(T, f))
  const r = packPe(src, { antiDebug: true, integrity: true })
  if (r.skip) {
    check(`PE ${f}`, false, r.skip)
    continue
  }
  const out = join(T, f + '.shield')
  writeFileSync(out, r.buf)
  let ro = ''
  try {
    ro = execFileSync(join(NB, 'llvm-readobj'), ['--sections', '--coff-imports', '--coff-exports', '--coff-tls-directory', '--coff-load-config', '--coff-basereloc', out], { encoding: 'utf8', maxBuffer: 64 << 20 })
  } catch {}
  const u = unpackPeForVerify(r.buf)
  const p0 = parsePe(src)
  const tlsField = r.tlsHooked ? r.tlsField : -1
  const PSZ = r.arch === 'x86' ? 4 : 8
  const same = u.ranges.every((x) => {
    const a = Buffer.from(src.subarray(p0.off(x.rva), p0.off(x.rva) + x.size))
    const b = Buffer.from(x.plain)
    if (tlsField >= x.rva && tlsField < x.rva + x.size) {
      a.fill(0, tlsField - x.rva, tlsField - x.rva + PSZ)
      b.fill(0, tlsField - x.rva, tlsField - x.rva + PSZ)
    }
    return a.equals(b)
  })
  const cfgSame = !f.includes('cfg') || ((ro.match(/GuardFidTable \[([\s\S]*?)\]/) || [])[1] || '').trim() === ((execFileSync(join(NB, 'llvm-readobj'), ['--coff-load-config', join(T, f)], { encoding: 'utf8' }).match(/GuardFidTable \[([\s\S]*?)\]/) || [])[1] || '').trim()
  const ok = /Name: \.slb/.test(ro) && same && !r.buf.includes(Buffer.from(secret)) && u.hashOf() === u.textHash && u.oep === p0.entry && u.canaryOk && cfgSame && (f.endsWith('.dll') ? /slb_dll_hash/.test(ro) : /WriteFile/.test(ro))
  check(`PE ${f}（${r.arch}）：加壳 + 静态复检${r.tlsHooked ? '（接管 TLS 回调）' : ''}`, ok, `跳过表 ${r.skips} 段，还原${same ? '一致' : '不一致'}，CFG 表${cfgSame ? '原样' : '被改'}`)
}

// PE x64 函数虚拟化（静态）：按导出名选择，入口跳板 → .slb 解释器入口，函数表正确，其余代码还原一致
{
  const src = readFileSync(join(T, 'slbtest.dll'))
  const r = packPe(src, { antiDebug: true, integrity: true, vmp: (n) => n.startsWith('slb_') })
  const u = unpackPeForVerify(r.buf)
  const p = parsePe(r.buf)
  const p0 = parsePe(src)
  const fns = peFunctions(src, p0)
  const vm = r.buf.indexOf(Buffer.from('SPMV'), p.secs.find((x) => x.name === '.slb').raw)
  let wired = vm > 0 && p.off(Number(r.buf.readBigUInt64LE(vm + 8))) === vm
  for (const [id, n] of (r.vm?.funcs || []).entries()) {
    const f = fns.get(n)
    const t = u.ranges[0]
    const b = t.plain.subarray(f.rva - t.rva, f.rva - t.rva + 16)
    const k = b.readUInt32BE(0) === 0xf30f1efa ? 4 : 0
    const tgt = f.rva + k + 10 + b.readInt32LE(k + 6)
    wired &&= b[k] === 0x68 && r.buf.readUInt32BE(p.off(tgt)) === 0xf30f1efa && Number(r.buf.readBigUInt64LE(p.off(Number(r.buf.readBigUInt64LE(vm + 16))) + id * 24)) === f.rva
  }
  check(`PE x64：函数虚拟化 ${r.vm?.funcs.length || 0} 个导出函数，入口跳板 / 函数表 / 参数块正确（静态）`, (r.vm?.funcs.length || 0) >= 1 && wired && u.hashOf() === u.textHash && u.canaryOk, (r.vm?.skipped || []).join(' '))
}

// ── macOS Mach-O（本机运行） ──
if (process.platform === 'darwin') {
  const M = join(HERE, 'fixtures', 'mac-native')
  const bin = join(T, 'hello')
  sh('clang', '-O2', '-arch', 'arm64', '-arch', 'x86_64', join(M, 'hello.c'), '-o', bin)
  const want = sh(bin).trim()
  const r = shield('harden', bin, '--target', 'desktop', '--out', join(T, 'mo', 'hello'))
  const hb = join(T, 'mo', 'hello')
  check('Mach-O：加固（注入防护库 + 重签名）', r.status === 0 && existsSync(hb), r.status ? r.stdout.split('\n').filter((l) => l.includes('✖')).join(' ') : '')
  if (existsSync(hb)) {
    const run = (cmd, args = [], env = {}) => spawnSync(cmd, args, { encoding: 'utf8', env: { ...process.env, ...env } })
    const a = run(hb)
    const x = run('arch', ['-x86_64', hb])
    check('Mach-O：arm64 / x86_64（Rosetta）运行结果与原版一致', a.status === 0 && a.stdout.trim() === want && x.status === 0 && x.stdout.trim() === want, `${a.status}/${x.status}`)
    writeFileSync(join(T, 'inj.c'), 'void __attribute__((constructor)) x(void){}\n')
    sh('clang', '-arch', 'x86_64', '-arch', 'arm64e', '-dynamiclib', join(T, 'inj.c'), '-o', join(T, 'frida-agent.dylib'))
    const inj = run(hb, [], { DYLD_INSERT_LIBRARIES: join(T, 'frida-agent.dylib') })
    check('Mach-O：注入库（DYLD_INSERT_LIBRARIES）被拦截', inj.status === 77, `退出 ${inj.status}`)
    // 篡改 arm64 切片 __text 一个字节后重签名
    const b = Buffer.from(readFileSync(hb))
    const n = b.readUInt32BE(4)
    let base = 0
    for (let i = 0; i < n; i++) if (b.readUInt32BE(8 + i * 20) === 0x0100000c) base = b.readUInt32BE(8 + i * 20 + 8)
    const ol = sh('otool', '-arch', 'arm64', '-l', hb)
    const toff = +/sectname __text[\s\S]*?offset (\d+)/.exec(ol)[1]
    b[base + toff + 8] ^= 1
    const tb = join(T, 'mo', 'hello-tamper')
    writeFileSync(tb, b)
    chmodSync(tb, 0o755)
    spawnSync('codesign', ['-f', '-s', '-', tb])
    const t = run(tb)
    check('Mach-O：代码被篡改（重签名后）启动即终止', t.status === 77, `退出 ${t.status}`)
    const dbg = spawnSync('lldb', ['--batch', '-o', 'run', '--', hb], { encoding: 'utf8' })
    check('Mach-O：调试器附加被拒绝', /exited with status = 45/.test(dbg.stdout), (dbg.stdout.match(/exited with status = \d+/) || [''])[0])
  }
  // arm64 函数虚拟化：选中函数翻译成虚拟指令、解释器编进防护库，arm64 / x86_64 结果均与原版一致
  const vb = join(T, 'vmtest')
  sh('clang', '-O2', '-arch', 'arm64', '-arch', 'x86_64', '-Wl,-headerpad,0x100', join(M, 'vmtest.c'), '-o', vb)
  const vwant = sh(vb)
  writeFileSync(join(T, 'vmp.json'), JSON.stringify({ desktop: { native: { vmp: { include: ['slb_*'] } } } }))
  const vr = shield('harden', vb, '--target', 'desktop', '--out', join(T, 'vo', 'vmtest'), '--policy', join(T, 'vmp.json'))
  const vn = (vr.stdout.match(/函数虚拟化（arm64）：(\d+) 个函数/) || [])[1]
  const vn64 = (vr.stdout.match(/函数虚拟化（x86_64）：(\d+) 个函数/) || [])[1]
  const va = spawnSync(join(T, 'vo', 'vmtest'), { encoding: 'utf8' })
  const vx = spawnSync('arch', ['-x86_64', join(T, 'vo', 'vmtest')], { encoding: 'utf8' })
  check(`Mach-O：arm64 / x86_64 函数虚拟化后结果与原版一致（${vn || 0} / ${vn64 || 0} 个函数，x86_64 在 Rosetta 运行）`, +vn >= 4 && +vn64 >= 4 && va.status === 0 && va.stdout === vwant && vx.stdout === vwant, `${va.status} ${va.stdout.trim().slice(0, 60)} | ${vx.stdout.trim().slice(0, 40)}`)
  // x86_64 SSE：自动向量化 + SSE4 内建函数，全部函数必须能虚拟化且结果一致
  const xb = join(T, 'x64sse')
  sh('clang', '-O3', '-msse4.2', '-arch', 'x86_64', '-Wl,-headerpad,0x100', join(M, 'x64sse.c'), '-o', xb)
  const xwant = spawnSync('arch', ['-x86_64', xb], { encoding: 'utf8' }).stdout
  const xr = shield('harden', xb, '--target', 'desktop', '--out', join(T, 'xo', 'x64sse'), '--policy', join(T, 'vmp.json'))
  const xn = (xr.stdout.match(/函数虚拟化（x86_64）：(\d+) 个函数/) || [])[1]
  const xa = spawnSync('arch', ['-x86_64', join(T, 'xo', 'x64sse')], { encoding: 'utf8' })
  check(`Mach-O：x86_64 含 SSE 的函数虚拟化后结果一致（${xn || 0} 个函数，无跳过）`, +xn >= 24 && !/未虚拟化/.test(xr.stdout) && xa.status === 0 && xa.stdout === xwant && !!xwant, `${xa.status} ${xa.stdout.trim().replace(/\n/g, ' ')}`)
  // 向量指令（NEON）：-O3 自动向量化 + 内建函数，全部函数必须能虚拟化且结果一致
  const wb = join(T, 'vectest')
  sh('clang', '-O3', '-arch', 'arm64', '-Wl,-headerpad,0x100', join(M, 'vectest.c'), '-o', wb)
  const wwant = sh(wb)
  const wr = shield('harden', wb, '--target', 'desktop', '--out', join(T, 'wo', 'vectest'), '--policy', join(T, 'vmp.json'))
  const wn = (wr.stdout.match(/函数虚拟化（arm64）：(\d+) 个函数/) || [])[1]
  const wa = spawnSync(join(T, 'wo', 'vectest'), { encoding: 'utf8' })
  check(`Mach-O：含向量指令的函数虚拟化后结果一致（${wn || 0} 个函数，无跳过）`, +wn >= 26 && !/未虚拟化/.test(wr.stdout) && wa.status === 0 && wa.stdout === wwant, `${wa.status} ${wa.stdout.trim().replace(/\n/g, ' ')}`)
}

rmSync(T, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
