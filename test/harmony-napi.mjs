// 鸿蒙 NAPI 调用层防护实测：工程副本里加原生模块（fixtures/harmony-napi：接口 addNumbers / signOrder / nativeVersion / hookSim）
//   功能：原版与加固版页面上的原生调用结果逐字一致（默认导入 napi.x 与按名导入 { signOrder } 两种用法）
//   静态：加固版 .so 与 modules.abc 里不再出现接口名；.so 里的密钥串不再明文；LLVM 编译器级混淆后 .so 控制流复杂度对比
//   检测：加固版正常运行无误报；模拟 inline hook（改系统 libace_napi 中 napi 函数入口）→ native:inline:…；模拟 PLT / GOT hook（改本库 napi_get_value_double 导入槽）→ 防护命中 native:got:…；
//         尝试改本库代码段 → 系统允许则命中 native:text，系统拒绝（代码签名保护）如实记录
// 用法：node test/harmony-napi.mjs <鸿蒙工程目录>（需连接鸿蒙模拟器 / 设备）
import { spawnSync } from 'child_process'
import { copyFileSync, cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const FX = join(HERE, 'fixtures', 'harmony-napi')
const proj = process.argv[2]
const DEVECO = '/Applications/DevEco-Studio.app/Contents'
const HDC = join(DEVECO, 'sdk/default/openharmony/toolchains/hdc')
const target = (spawnSync(HDC, ['list', 'targets'], { encoding: 'utf8' }).stdout || '').split('\n').find((l) => l.trim() && !l.includes('Empty'))
if (!proj || !target) {
  console.error('用法：harmony-napi.mjs <鸿蒙工程目录>，并连接鸿蒙设备 / 模拟器')
  process.exit(2)
}
const h = (...a) => spawnSync(HDC, ['-t', target.trim(), ...a], { encoding: 'utf8', maxBuffer: 64 << 20 }).stdout || ''
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
const env = { ...process.env, DEVECO_SDK_HOME: join(DEVECO, 'sdk') }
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

const prepare = (name, hook) => {
  const W = join(tmpdir(), `shield-napi-${name}`)
  rmSync(W, { recursive: true, force: true })
  cpSync(proj, W, { recursive: true, filter: (s) => !/(^|\/)(build|\.hvigor|oh_modules|\.cxx)(\/|$)/.test(s.slice(proj.length)) })
  const cpp = join(W, 'entry', 'src', 'main', 'cpp')
  mkdirSync(join(cpp, 'types', 'libnapidemo'), { recursive: true })
  copyFileSync(join(FX, 'napi_init.cpp'), join(cpp, 'napi_init.cpp'))
  copyFileSync(join(FX, 'CMakeLists.txt'), join(cpp, 'CMakeLists.txt'))
  copyFileSync(join(FX, 'index.d.ts'), join(cpp, 'types', 'libnapidemo', 'index.d.ts'))
  writeFileSync(join(cpp, 'types', 'libnapidemo', 'oh-package.json5'), '{ "name": "libnapidemo.so", "types": "./index.d.ts", "version": "1.0.0" }\n')
  writeFileSync(join(W, 'entry', 'build-profile.json5'), '{\n  "apiType": "stageMode",\n  "buildOption": { "externalNativeOptions": { "path": "./src/main/cpp/CMakeLists.txt", "abiFilters": ["arm64-v8a"] } },\n  "targets": [ { "name": "default" } ]\n}\n')
  const op = join(W, 'entry', 'oh-package.json5')
  writeFileSync(op, readFileSync(op, 'utf8').replace(/"dependencies"\s*:\s*\{\s*\}/, '"dependencies": { "libnapidemo.so": "file:./src/main/cpp/types/libnapidemo" }'))
  const ets = join(W, 'entry', 'src', 'main', 'ets')
  let page = readFileSync(join(FX, 'NapiTest.ets'), 'utf8')
  if (hook) page = page.replace('// __HOOK__', `out.push('hook=' + napi.hookSim('${hook}'));`)
  writeFileSync(join(ets, 'pages', 'NapiTest.ets'), page)
  const mp = join(W, 'entry/src/main/resources/base/profile/main_pages.json')
  const pages = JSON.parse(readFileSync(mp, 'utf8'))
  if (!pages.src.includes('pages/NapiTest')) pages.src.push('pages/NapiTest')
  writeFileSync(mp, JSON.stringify(pages, null, 2))
  const ea = find(ets, (p) => /EntryAbility\.ets$/.test(p))[0]
  writeFileSync(ea, readFileSync(ea, 'utf8').replace(/windowStage\.loadContent\('[^']+'/, "windowStage.loadContent('pages/NapiTest'"))
  spawnSync(join(DEVECO, 'tools/ohpm/bin/ohpm'), ['install', '--all'], { cwd: W, env, encoding: 'utf8' })
  return W
}
const build = (W) => {
  const D = join(DEVECO, 'tools')
  const b = spawnSync(join(D, 'node/bin/node'), [join(D, 'hvigor/bin/hvigorw.js'), '--mode', 'module', '-p', 'product=default', '-p', 'buildMode=release', 'assembleHap', '--no-daemon'], { cwd: W, env, encoding: 'utf8', maxBuffer: 256 << 20 })
  return b.status === 0 ? null : (b.stdout + b.stderr).split('\n').filter((l) => /ERROR|error:/.test(l)).slice(0, 5).join(' | ')
}
const harden = (W) => {
  const pol = W + '.json'
  writeFileSync(pol, JSON.stringify({ harmony: { debug: true, detections: { injection: { action: 'report' }, debugger: { action: 'report' }, emulator: { action: 'ignore' } } } }))
  const out = W + '-shield'
  rmSync(out, { recursive: true, force: true })
  const r = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', W, '--out', out, '--policy', pol], { encoding: 'utf8', maxBuffer: 64 << 20 })
  if (r.status !== 0) throw new Error(`加固失败：${(r.stdout + r.stderr).slice(-2000)}`)
  console.log((r.stdout.match(/(NAPI|LLVM)[^\n]*/g) || []).map((l) => '  · ' + l.slice(0, 200)).join('\n'))
  harden.last = r.stdout
  return out
}
const hapOf = (dir) => find(dir, (p) => /\/outputs\//.test(p) && p.endsWith('.hap'))[0]
const run = (dir, secs) => {
  h('uninstall', bundle)
  h('install', hapOf(dir))
  h('shell', 'hilog -r')
  h('shell', `aa start -a EntryAbility -b ${bundle}`)
  sleep(secs * 1000)
  h('shell', 'uitest dumpLayout -p /data/local/tmp/napi.json')
  let summary = ''
  try {
    const walk = (n) => {
      const t = n.attributes && n.attributes.text
      if (typeof t === 'string' && t.startsWith('NAPI ')) summary = t
      for (const c of n.children || []) walk(c)
    }
    walk(JSON.parse(h('shell', 'cat /data/local/tmp/napi.json')))
  } catch {}
  const log = h('shell', 'hilog -x').split('\n').filter((l) => l.includes('SLBShield')).join('\n')
  const alive = h('shell', `pidof ${bundle}`).trim().length > 0
  h('uninstall', bundle)
  return { summary, log, alive }
}
const unpack = (dir) => {
  const d = join(tmpdir(), 'napi-scan-' + Math.random().toString(36).slice(2))
  mkdirSync(d, { recursive: true })
  spawnSync('unzip', ['-q', '-o', hapOf(dir), '-d', d])
  const so = find(d, (p) => p.endsWith('libnapidemo.so'))[0]
  const abc = find(d, (p) => p.endsWith('modules.abc'))[0]
  const r = { so: so ? readFileSync(so).toString('latin1') : '', abc: abc ? readFileSync(abc).toString('latin1') : '' }
  // 控制流复杂度：反汇编里的间接跳转（br xN）、条件分支与总指令数
  const OBJ = join(DEVECO, 'sdk/default/openharmony/native/llvm/bin/llvm-objdump')
  const dis = so && existsSync(OBJ) ? spawnSync(OBJ, ['-d', so], { encoding: 'utf8', maxBuffer: 64 << 20 }).stdout || '' : ''
  r.ind = (dis.match(/\tbr\tx\d+/g) || []).length
  r.cond = (dis.match(/\t(b\.\w+|cbn?z|tbn?z)\t/g) || []).length
  r.insns = (dis.match(/^\s+[0-9a-f]+:\s/gm) || []).length
  rmSync(d, { recursive: true, force: true })
  return r
}

// 原版
const W = prepare('clean', null)
const e0 = build(W)
check('原版编译（含原生模块）', !e0, e0 || '')
const o = e0 ? { summary: '' } : run(W, 8)
check('原版：页面显示原生调用结果', /add=42\.5 ; sign=[0-9a-f]{8} ; sign2=[0-9a-f]{8} ; ver=napi-demo-2\.1/.test(o.summary), o.summary)
// 加固版（无攻击）
const H = harden(W)
const c = run(H, 40)
check('加固版：原生调用结果与原版逐字一致', c.summary === o.summary && c.summary.length > 0, c.summary)
check('加固版：正常运行 40 秒，NAPI 层无误报', c.alive && !/hit 1 native/.test(c.log), (c.log.match(/hit 1 native[^\n]*/) || ['无'])[0])
// 静态
const so = unpack(W)
const sh = unpack(H)
const names = ['addNumbers', 'signOrder', 'nativeVersion', 'hookSim']
check('原版 .so / modules.abc 中接口名明文可见（对照）', names.every((n) => so.so.includes(n)) && names.slice(0, 3).every((n) => so.abc.includes(n)) && so.so.includes('NAPI-SECRET-9931'))
check('加固版 .so 中接口名与密钥串不再明文出现', sh.so.length > 0 && !names.some((n) => sh.so.includes(n)) && !sh.so.includes('NAPI-SECRET-9931'), names.filter((n) => sh.so.includes(n)).join(',') + (sh.so.includes('NAPI-SECRET-9931') ? ' NAPI-SECRET-9931' : ''))
check('加固版 modules.abc 中接口名不再出现（ArkTS 调用处同步改名）', sh.abc.length > 0 && !names.some((n) => sh.abc.includes(n)), names.filter((n) => sh.abc.includes(n)).join(','))
check('LLVM 编译器级混淆生效（全部混淆：报告有统计与性能提示，.so 间接跳转 / 条件分支 / 指令数明显增加）', /LLVM 编译器级混淆（OHOS clang，IR 层[^）]*）：\d+ 个源文件/.test(harden.last || '') && /原生代码运行会变慢/.test(harden.last || '') && sh.ind > so.ind + 20 && sh.cond > so.cond * 2, `间接跳转 ${so.ind} → ${sh.ind}，条件分支 ${so.cond} → ${sh.cond}，指令 ${so.insns} → ${sh.insns}`)
// LLVM 层出错时整体回退（OMNI_TEST_FAIL 让 omni-clang 模拟代码生成失败）：加固仍成功，原生模块只做源码级变换，结果照常
{
  const out = W + '-llvmfail'
  rmSync(out, { recursive: true, force: true })
  const r = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', W, '--out', out, '--no-baseline', '--policy', W + '.json'], { encoding: 'utf8', maxBuffer: 64 << 20, env: { ...process.env, OMNI_TEST_FAIL: '1' } })
  const lf = r.status === 0 ? run(out, 10) : { summary: '' }
  check('LLVM 层出错 → 自动关闭 LLVM 混淆重试，加固成功、结果与原版一致', r.status === 0 && /LLVM 编译器级混淆在代码生成阶段出错/.test(r.stdout) && !/LLVM 编译器级混淆（OHOS clang，IR 层/.test(r.stdout) && lf.summary === o.summary, r.status ? (r.stdout + r.stderr).slice(-300) : lf.summary)
}
// 一键选项：只混淆关键函数 / 关闭 / 参数错误（命令行）；客户端上传同样可选
{
  const shx = (extra, env = {}) => spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', W, '--out', W + '-opt', '--no-baseline', '--policy', W + '.json', ...extra], { encoding: 'utf8', maxBuffer: 64 << 20, env: { ...process.env, ...env } })
  rmSync(W + '-opt', { recursive: true, force: true })
  const k = shx(['--native-obf', 'key', '--key-funcs', 'SignOrder'])
  const kf = (k.stdout.match(/LLVM 编译器级混淆（OHOS clang，IR 层，只混淆关键函数 SignOrder）：(\d+) 个源文件、(\d+) 个函数/) || [])
  const kr = k.status === 0 ? run(W + '-opt', 10) : { summary: '' }
  const ks = k.status === 0 ? unpack(W + '-opt') : { ind: 0 }
  check('只混淆关键函数（--key-funcs SignOrder，C++ 改编名也能匹配）：只处理 1 个函数、无性能提示、结果与原版一致', k.status === 0 && kf[2] === '1' && !/原生代码运行会变慢/.test(k.stdout) && kr.summary === o.summary, `函数 ${kf[2] || '?'}；间接跳转 ${so.ind} → ${ks.ind}（全部混淆为 ${sh.ind}）；${kr.summary}`)
  rmSync(W + '-opt', { recursive: true, force: true })
  const f = shx(['--native-obf', 'off'])
  check('关闭（--native-obf off）：不做 LLVM 层，源码级变换照常', f.status === 0 && !/LLVM 编译器级混淆/.test(f.stdout) && /C\/C\+\+ 字符串/.test(f.stdout))
  const e1 = shx(['--native-obf', 'key'])
  const e2 = shx(['--native-obf', 'fast'])
  check('参数错误时直接说明怎么填（key 没给函数、模式拼错）', e1.status !== 0 && /--key-funcs/.test(e1.stdout + e1.stderr) && e2.status !== 0 && /all \/ key \/ off/.test(e2.stdout + e2.stderr))
  // 客户端上传：工程 zip + nativeObf=key
  const { zipDir } = await import(join(SHIELD, 'core', 'cli.mjs'))
  const zp = join(tmpdir(), 'shield-napi-proj.zip')
  const zd = join(tmpdir(), 'shield-napi-zipsrc')
  rmSync(zd, { recursive: true, force: true })
  cpSync(W, join(zd, 'proj'), { recursive: true, filter: (x) => !/(^|\/)(build|\.hvigor|oh_modules|\.cxx)(\/|$)/.test(x.slice(W.length)) })
  zipDir(zd, zp)
  const { start } = await import(join(SHIELD, 'server', 'server.mjs'))
  const token = 'napi-' + Date.now()
  const srv = await start({ port: 0, data: join(tmpdir(), 'shield-napi-srv'), token, host: '127.0.0.1', quiet: true, plain: true })
  const base = `http://127.0.0.1:${srv.address().port}/api/admin/jobs`
  const hd = { authorization: `Bearer ${token}` }
  const up = await (await fetch(`${base}/auto?name=proj.zip&target=harmony&nativeObf=key&keyFuncs=${encodeURIComponent('SignOrder, Nope::*')}`, { method: 'POST', headers: hd, body: readFileSync(zp) })).json()
  let j = {}
  for (let i = 0; i < 200 && (!j.state || j.state === 'running'); i++) {
    await new Promise((r) => setTimeout(r, 3000))
    j = await (await fetch(`${base}/${up.id}`, { headers: hd })).json()
  }
  const lg = await (await fetch(`${base}/${up.id}/log`, { headers: hd })).text()
  srv.close()
  check('客户端上传（选「只混淆关键函数」）：按关键函数模式加固', j.state === 'done' && /只混淆关键函数 SignOrder,Nope::\*/.test(lg), `${j.state} ${(lg.match(/LLVM 编译器级混淆（[^\n]*/) || [''])[0].slice(0, 120)}`)
}
// 正样本：PLT / GOT hook
const G = harden(prepare('got', 'got'))
const g = run(G, 40)
check('GOT hook：导入槽被改后原生调用照常（模拟的 hook 转调原函数）', /hook=got-patched/.test(g.summary) && g.summary.replace(/hook=[^;]*; /, '') === o.summary, g.summary)
check('GOT hook：防护命中 native:got:napi_get_value_double', /hit 1 native:[^\n]*got:napi_get_value_double/.test(g.log), (g.log.match(/hit 1 native[^\n]*/) || ['未命中'])[0])
// 正样本：改代码段
const T = harden(prepare('text', 'text'))
const t = run(T, 40)
const tr = (t.summary.match(/hook=([\w-]+)/) || [])[1] || ''
if (tr === 'text-patched') check('代码段被改：防护命中 native:text', /hit 1 native:[^\n]*text/.test(t.log), (t.log.match(/hit 1 native[^\n]*/) || ['未命中'])[0])
else check(`代码段被改：系统拒绝把代码页改成可写（${tr || '无结果'}，代码签名保护），应用照常运行且无误报`, /text-rwx-denied/.test(tr) && t.alive && !/hit 1 native/.test(t.log), t.summary)
// 正样本：inline hook 系统 libace_napi.z.so
const I = harden(prepare('inline', 'inline'))
const il = run(I, 40)
const ir = (il.summary.match(/hook=([\w-]+)/) || [])[1] || ''
if (ir === 'inline-patched') check('inline hook（改 libace_napi 中 napi 函数入口）：防护命中 native:inline:napi_create_bigint_words', /hit 1 native:[^\n]*inline:napi_create_bigint_words/.test(il.log), (il.log.match(/hit 1 native[^\n]*/) || ['未命中'])[0])
else check(`inline hook：系统拒绝改系统库代码页（${ir || '无结果'}），应用照常运行且无误报`, /inline-rwx-denied/.test(ir) && il.alive && !/hit 1 native/.test(il.log), il.summary)
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
