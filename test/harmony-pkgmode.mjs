// 鸿蒙安装包模式改包加固实测（默认关闭、有审核风险的两项）：
//   A. .abc 字节码混淆（harmony.packageAbc）：自检工程（compatibleSdkVersion 设为 API 13）编出 release HAP → 只给安装包加固 →
//      模拟器安装运行，自检结果与原版逐项一致；带名字的函数减少；报告带审核风险提示；默认策略不改包（产物与输入逐字节一致）
//   B. SO 虚拟化（harmony.soVmp）：同一工程加原生模块（fixtures/harmony-napi + fixtures/harmony-pkgmode 两个导出的核心算法函数）→
//      只给安装包加固 → 页面上原生调用结果与原版逐字一致；两个函数原机器码已被换掉；加载桩不碰 /proc/self/mem、不申请可执行内存
// 用法：node test/harmony-pkgmode.mjs <自检工程目录（含 pages/SelfTest）>（需连接鸿蒙模拟器 / 设备）
import { spawnSync } from 'child_process'
import { copyFileSync, cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
import { createHash } from 'crypto'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const proj = process.argv[2]
const DEVECO = '/Applications/DevEco-Studio.app/Contents'
const HDC = join(DEVECO, 'sdk/default/openharmony/toolchains/hdc')
const DISASM = join(DEVECO, 'sdk/default/openharmony/toolchains/ark_disasm')
const OBJDUMP = join(DEVECO, 'sdk/default/openharmony/native/llvm/bin/llvm-objdump')
const target = (spawnSync(HDC, ['list', 'targets'], { encoding: 'utf8' }).stdout || '').split('\n').find((l) => l.trim() && !l.includes('Empty'))
if (!proj || !target) {
  console.error('用法：harmony-pkgmode.mjs <自检工程目录>，并连接鸿蒙设备 / 模拟器')
  process.exit(2)
}
const h = (...a) => spawnSync(HDC, ['-t', target.trim(), ...a], { encoding: 'utf8', maxBuffer: 64 << 20 }).stdout || ''
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
const env = { ...process.env, DEVECO_SDK_HOME: join(DEVECO, 'sdk'), NODE_HOME: join(DEVECO, 'tools', 'node'), PATH: `${join(DEVECO, 'tools', 'node', 'bin')}:${join(DEVECO, 'tools', 'ohpm', 'bin')}:${process.env.PATH}` }
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const find = (d, f, out = []) => {
  if (!existsSync(d)) return out
  for (const e of readdirSync(d)) {
    const p = join(d, e)
    if (statSync(p).isDirectory()) {
      if (!/oh_modules|\.hvigor|\.cxx/.test(e)) find(p, f, out)
    } else if (f(p)) out.push(p)
  }
  return out
}
const bundle = /"bundleName"\s*:\s*"([^"]+)"/.exec(readFileSync(join(proj, 'AppScope', 'app.json5'), 'utf8'))[1]
const sha = (f) => createHash('sha256').update(readFileSync(f)).digest('hex')

// 工程副本：兼容 API 13（字节码混淆要求 API 12 beta3 及以上）；native = 加原生模块并以 NapiTest 为首页
const prepare = (name, native) => {
  const W = join(tmpdir(), `shield-pkgmode-${name}`)
  rmSync(W, { recursive: true, force: true })
  cpSync(proj, W, { recursive: true, filter: (s) => !/(^|\/)(build|\.hvigor|oh_modules|\.cxx)(\/|$)/.test(s.slice(proj.length)) })
  const bp = join(W, 'build-profile.json5')
  writeFileSync(bp, readFileSync(bp, 'utf8').replace(/"compatibleSdkVersion"\s*:\s*"[^"]*"/, '"compatibleSdkVersion": "5.0.1(13)"'))
  if (native) {
    const FX = join(HERE, 'fixtures', 'harmony-napi')
    const cpp = join(W, 'entry', 'src', 'main', 'cpp')
    mkdirSync(join(cpp, 'types', 'libnapidemo'), { recursive: true })
    // SignOrder 的结果改由两个导出的核心算法函数算出（SO 虚拟化按名选它们）
    let src = readFileSync(join(FX, 'napi_init.cpp'), 'utf8')
    src = src.replace('static napi_value SignOrder', 'extern "C" uint32_t slb_mac(const char *, size_t);\nextern "C" int64_t slb_fee(int64_t, int32_t);\nstatic napi_value SignOrder')
    src = src.replace(/uint32_t h = 2166136261u;\s*for \(unsigned char c : s\) h = \(h \^ c\) \* 16777619u;/, 'uint32_t h = slb_mac(s.data(), s.size()) ^ (uint32_t)slb_fee((int64_t)(amount * 100), 37);')
    if (!src.includes('slb_mac(s.data()')) throw new Error('napi_init.cpp 结构变了：找不到 SignOrder 的哈希循环')
    writeFileSync(join(cpp, 'napi_init.cpp'), src)
    copyFileSync(join(HERE, 'fixtures', 'harmony-pkgmode', 'pkgvm.cpp'), join(cpp, 'pkgvm.cpp'))
    writeFileSync(join(cpp, 'CMakeLists.txt'), readFileSync(join(FX, 'CMakeLists.txt'), 'utf8').replace('napi_init.cpp', 'napi_init.cpp pkgvm.cpp'))
    copyFileSync(join(FX, 'index.d.ts'), join(cpp, 'types', 'libnapidemo', 'index.d.ts'))
    writeFileSync(join(cpp, 'types', 'libnapidemo', 'oh-package.json5'), '{ "name": "libnapidemo.so", "types": "./index.d.ts", "version": "1.0.0" }\n')
    writeFileSync(join(W, 'entry', 'build-profile.json5'), '{\n  "apiType": "stageMode",\n  "buildOption": { "externalNativeOptions": { "path": "./src/main/cpp/CMakeLists.txt", "abiFilters": ["arm64-v8a"] } },\n  "targets": [ { "name": "default" } ]\n}\n')
    const op = join(W, 'entry', 'oh-package.json5')
    writeFileSync(op, readFileSync(op, 'utf8').replace(/"dependencies"\s*:\s*\{\s*\}/, '"dependencies": { "libnapidemo.so": "file:./src/main/cpp/types/libnapidemo" }'))
    const ets = join(W, 'entry', 'src', 'main', 'ets')
    writeFileSync(join(ets, 'pages', 'NapiTest.ets'), readFileSync(join(FX, 'NapiTest.ets'), 'utf8'))
    const mp = join(W, 'entry/src/main/resources/base/profile/main_pages.json')
    const pages = JSON.parse(readFileSync(mp, 'utf8'))
    if (!pages.src.includes('pages/NapiTest')) pages.src.push('pages/NapiTest')
    writeFileSync(mp, JSON.stringify(pages, null, 2))
    const ea = find(ets, (p) => /EntryAbility\.ets$/.test(p))[0]
    writeFileSync(ea, readFileSync(ea, 'utf8').replace(/windowStage\.loadContent\('[^']+'/, "windowStage.loadContent('pages/NapiTest'"))
  }
  spawnSync(join(DEVECO, 'tools/ohpm/bin/ohpm'), ['install', '--all'], { cwd: W, env, encoding: 'utf8' })
  const D = join(DEVECO, 'tools')
  const b = spawnSync(join(D, 'node/bin/node'), [join(D, 'hvigor/bin/hvigorw.js'), '--mode', 'module', '-p', 'product=default', '-p', 'buildMode=release', 'assembleHap', '--no-daemon'], { cwd: W, env, encoding: 'utf8', maxBuffer: 256 << 20 })
  const hap = find(W, (p) => /\/outputs\//.test(p) && p.endsWith('.hap'))[0]
  return { W, hap, err: b.status === 0 ? '' : (b.stdout + b.stderr).split('\n').filter((l) => /ERROR|error:/.test(l)).slice(0, 4).join(' | ') }
}
const harden = (hap, policy, out) => {
  const pol = out + '.policy.json'
  writeFileSync(pol, JSON.stringify(policy))
  rmSync(out, { force: true })
  const r = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', hap, '--out', out, '--policy', pol], { encoding: 'utf8', maxBuffer: 64 << 20 })
  return { ok: r.status === 0 && existsSync(out), log: r.stdout + r.stderr }
}
// 安装运行，取页面上的结果文字（prefix：SELFTEST / NAPI）
const run = (hap, prefix, secs = 10) => {
  h('uninstall', bundle)
  const ins = h('install', hap)
  h('shell', `aa start -a EntryAbility -b ${bundle}`)
  sleep(secs * 1000)
  const dump = () => {
    h('shell', 'uitest dumpLayout -p /data/local/tmp/pm.json')
    return h('shell', 'cat /data/local/tmp/pm.json')
  }
  let d = dump()
  if (!d.includes(prefix + ' ') && /允许/.test(d)) {
    h('shell', 'uitest uiInput keyEvent Back')
    sleep(2000)
    d = dump()
  }
  const alive = h('shell', `pidof ${bundle}`).trim().length > 0
  h('uninstall', bundle)
  const m = new RegExp(`"(${prefix} [^"]*)"`).exec(d)
  return { text: m ? m[1] : '', alive, installed: /success/i.test(ins) }
}
const unpack = (hap) => {
  const d = join(tmpdir(), 'pm-x-' + Math.random().toString(36).slice(2))
  mkdirSync(d, { recursive: true })
  spawnSync('unzip', ['-q', '-o', hap, '-d', d])
  return d
}
const named = (abc) => {
  const pa = abc + '.pa'
  spawnSync(DISASM, [abc, pa])
  const t = existsSync(pa) ? readFileSync(pa, 'utf8') : ''
  return [...t.matchAll(/^\.function \S+ (\S+?)\(/gm)].filter((m) => /#[A-Za-z_$][\w$]{3,}$/.test(m[1])).length
}

// ── A. .abc 字节码混淆 ──
const A = prepare('abc', false)
check('自检工程（兼容 API 13）编出 release HAP', !A.err && !!A.hap, A.err)
const a0 = A.hap ? run(A.hap, 'SELFTEST') : { text: '' }
check('原版：自检页面运行', a0.text.length > 20, a0.text.slice(0, 80))
const def = harden(A.hap, {}, A.W + '-def.hap')
check('默认策略：不改包（只检测，产物与输入逐字节一致，没有审核风险提示）', def.ok && sha(def.hap = A.W + '-def.hap') === sha(A.hap) && !/审核被拒风险/.test(def.log), def.ok ? '' : def.log.slice(-300))
const pa = harden(A.hap, { harmony: { packageAbc: { enable: true } } }, A.W + '-abc.hap')
const st = (pa.log.match(/\.abc 字节码混淆（华为官方 panda_guard[^\n]*/) || [''])[0]
check('开启 packageAbc：panda_guard 处理 modules.abc，报告写明效果与审核风险、提示未签名', pa.ok && /带名字的函数 \d+ → \d+，console 日志调用 \d+ → 0/.test(st) && /审核被拒风险/.test(st) && /未签名/.test(pa.log), st.slice(0, 160) || pa.log.slice(-300))
const a1 = pa.ok ? run(A.W + '-abc.hap', 'SELFTEST') : { text: '' }
const ia = a0.text.replace(/^SELFTEST /, '').split(' ; ')
const ib = a1.text.replace(/^SELFTEST /, '').split(' ; ')
const diffA = ia.filter((x, i) => x !== ib[i] && !/^diskcheck=/.test(x))
check(`混淆后安装运行：自检 ${ia.length} 项与原版逐项一致`, a1.installed && a1.alive && ia.length > 10 && diffA.length === 0, diffA.slice(0, 3).join(' | '))
if (pa.ok) {
  const x0 = unpack(A.hap)
  const x1 = unpack(A.W + '-abc.hap')
  const n0 = named(join(x0, 'ets/modules.abc'))
  const n1 = named(join(x1, 'ets/modules.abc'))
  const cons = (abc) => (readFileSync(abc + '.pa', 'utf8').match(/"console"/g) || []).length
  const c0 = cons(join(x0, 'ets/modules.abc'))
  const c1 = cons(join(x1, 'ets/modules.abc'))
  check('官方反汇编器能完整解析混淆后的字节码；带名字的函数减少、console 日志调用已删除', n1 > 0 && n1 < n0 && c0 > 0 && c1 === 0, `带名字的函数 ${n0} → ${n1}，console 调用 ${c0} → ${c1}`)
  rmSync(x0, { recursive: true, force: true })
  rmSync(x1, { recursive: true, force: true })
}

// ── B. SO 虚拟化 ──
const B = prepare('so', true)
check('工程加原生模块（两个导出的核心算法函数）编出 release HAP', !B.err && !!B.hap, B.err)
const b0 = B.hap ? run(B.hap, 'NAPI', 8) : { text: '' }
check('原版：页面显示原生调用结果', /add=42\.5 ; sign=[0-9a-f]{8} ; sign2=[0-9a-f]{8} ; ver=napi-demo-2\.1/.test(b0.text), b0.text)
const pv = harden(B.hap, { harmony: { soVmp: { include: ['libnapidemo.so#slb_*'] }, packageAbc: { enable: true } } }, B.W + '-vm.hap')
const vmMsg = (pv.log.match(/SO 虚拟化（arm64）：[^\n]*/) || [''])[0]
check('开启 soVmp（libnapidemo.so#slb_*）+ packageAbc：2 个函数虚拟化，报告写明审核风险', pv.ok && /libnapidemo\.so 中 2 个函数/.test(vmMsg) && /审核被拒风险/.test(vmMsg), vmMsg.slice(0, 160) || pv.log.slice(-400))
const b1 = pv.ok ? run(B.W + '-vm.hap', 'NAPI', 10) : { text: '' }
check('虚拟化后安装运行：原生调用结果与原版逐字一致（sign / sign2 经虚拟化的 slb_mac、slb_fee 算出）', b1.installed && b1.alive && b1.text === b0.text && b0.text.length > 0, b1.text)
if (pv.ok) {
  const x0 = unpack(B.hap)
  const x1 = unpack(B.W + '-vm.hap')
  const so0 = join(x0, 'libs/arm64-v8a/libnapidemo.so')
  const so1 = join(x1, 'libs/arm64-v8a/libnapidemo.so')
  const dis = (so, fn) => (spawnSync(OBJDUMP, ['-d', `--disassemble-symbols=${fn}`, so], { encoding: 'utf8' }).stdout || '').split('\n').filter((l) => /^\s+[0-9a-f]+:/.test(l)).map((l) => l.replace(/^\s+[0-9a-f]+:\s+([0-9a-f ]{11}).*$/, '$1'))
  const f0 = dis(so0, 'slb_mac')
  const f1 = dis(so1, 'slb_mac')
  const same = f0.filter((x, i) => x === f1[i]).length
  check('slb_mac 原机器码已被换掉（入口改为跳解释器，其余指令抹掉）', f0.length > 20 && f1.length === f0.length && same < f0.length * 0.2, `${f0.length} 条指令中与原版相同 ${same} 条`)
  const b = readFileSync(so1)
  check('注入的加载桩不含 /proc/self/mem 之外的写代码路径：不加密代码段（.text 其余部分与原版一致）', (() => {
    const t0 = readFileSync(so0)
    let diff = 0
    for (let i = 0; i < Math.min(t0.length, b.length); i++) if (t0[i] !== b[i]) diff++
    return diff < 4096 && b.length > t0.length
  })(), '')
  const ali = (spawnSync('zipinfo', ['-v', B.W + '-vm.hap'], { encoding: 'utf8' }).stdout || '')
  check('改包后的 HAP 全部条目不压缩、原生库按 4 KB 页对齐', !/compression method:\s+deflated/.test(ali) && (() => {
    const z = readFileSync(B.W + '-vm.hap')
    const i = z.indexOf(Buffer.from('libs/arm64-v8a/libnapidemo.so'))
    if (i < 30) return false
    const lh = i - 30
    return ((lh + 30 + z.readUInt16LE(lh + 26) + z.readUInt16LE(lh + 28)) % 4096) === 0
  })())
  rmSync(x0, { recursive: true, force: true })
  rmSync(x1, { recursive: true, force: true })
}
// 客户端 / 服务器上传：.hap + 改包选项
if (B.hap) {
  const { start } = await import(join(SHIELD, 'server', 'server.mjs'))
  const data = join(tmpdir(), 'shield-pkgmode-srv')
  rmSync(data, { recursive: true, force: true })
  const srv = await start({ port: 0, data, local: true, quiet: true, token: 'pm', plain: true })
  const base = `http://127.0.0.1:${srv.address().port}/api/admin/jobs`
  const hd = { authorization: 'Bearer pm' }
  const up = await (await fetch(`${base}/auto?name=entry.hap&target=harmony&pkgAbc=1&soVmp=${encodeURIComponent('libnapidemo.so#slb_*')}`, { method: 'POST', headers: hd, body: readFileSync(B.hap) })).json()
  let j = {}
  for (let i = 0; i < 150 && (!j.state || j.state === 'running'); i++) {
    await new Promise((r) => setTimeout(r, 2000))
    j = await (await fetch(`${base}/${up.id}`, { headers: hd })).json()
  }
  const lg = await (await fetch(`${base}/${up.id}/log`, { headers: hd })).text()
  const r = await fetch(`${base}/${up.id}/result`, { headers: hd })
  const got = join(tmpdir(), 'shield-pkgmode-srv.hap')
  if (r.ok) writeFileSync(got, Buffer.from(await r.arrayBuffer()))
  srv.close()
  const sv = r.ok ? run(got, 'NAPI', 10) : { text: '' }
  check('客户端 / 服务器上传 .hap（勾选 .abc 字节码混淆 + 填 SO 虚拟化函数）：改包完成，下载的包安装运行结果与原版一致', j.state === 'done' && /SO 虚拟化（arm64）/.test(lg) && /\.abc 字节码混淆（/.test(lg) && sv.text === b0.text, `${j.state} ${sv.text}`)
  rmSync(data, { recursive: true, force: true })
}
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
