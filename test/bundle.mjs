// 混合应用一次加固（安卓 + 鸿蒙）实测：
//   zip 里放 安卓 demo.apk + 鸿蒙 HAP（安装包）+ 鸿蒙工程（源码）→ shield harden bundle.zip 一条命令
//   核对：识别为混合应用；三个产物都完成且在同一输出目录（另打 zip）；合并报告含每项结果、两端应用标识与版本、两端处置一致性；
//         策略里故意让两端「调试器」处置不同 → 报不一致；目录输入同样可用；某一项失败时其余照常完成且命令返回失败；
//         鸿蒙源码加固产物在鸿蒙设备上运行（若已连接）
// 用法：node test/bundle.mjs <鸿蒙工程目录>
import { spawnSync } from 'child_process'
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const proj = process.argv[2]
if (!proj) {
  console.error('用法：bundle.mjs <鸿蒙工程目录>')
  process.exit(2)
}
const { zipDir } = await import(join(SHIELD, 'core', 'cli.mjs'))
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const find = (d, f, out = []) => {
  if (!existsSync(d)) return out
  for (const e of readdirSync(d)) {
    const p = join(d, e)
    if (statSync(p).isDirectory()) {
      if (!/oh_modules|\.hvigor/.test(e)) find(p, f, out)
    } else if (f(p)) out.push(p)
  }
  return out
}
const apk = join(HERE, 'fixtures', 'android-demo', 'build', 'demo.apk')
const hap = find(join(proj, 'entry', 'build'), (p) => /\/outputs\//.test(p) && p.endsWith('.hap'))[0]
if (!existsSync(apk) || !hap) {
  console.error('需要 test/fixtures/android-demo/build/demo.apk 与已编译的鸿蒙工程（entry/build/…/outputs/*.hap）')
  process.exit(2)
}
const T = join(tmpdir(), 'shield-bundle-test')
rmSync(T, { recursive: true, force: true })
const B = join(T, 'bundle')
mkdirSync(B, { recursive: true })
cpSync(apk, join(B, 'bank-android.apk'))
cpSync(hap, join(B, 'bank-harmony.hap'))
cpSync(proj, join(B, 'bank-harmony-src'), { recursive: true, filter: (s) => !/(^|\/)(build|\.hvigor|oh_modules)(\/|$)/.test(s.slice(proj.length)) })
const zip = join(T, 'bank-release.zip')
zipDir(B, zip)
const pol = join(T, 'policy.json')
writeFileSync(pol, JSON.stringify({ android: { detections: { debugger: { action: 'exit' } } }, harmony: { detections: { debugger: { action: 'report' }, emulator: { action: 'ignore' } } } }))
const shield = (...a) => spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), ...a], { encoding: 'utf8', maxBuffer: 256 << 20 })

// 1. zip 输入
const out = join(T, 'out')
const r = shield('harden', zip, '--out', out, '--policy', pol)
const txt = r.stdout + r.stderr
check('识别为混合应用并一条命令完成', r.status === 0 && /混合应用加固 .*安卓 1 个、鸿蒙 2 个/.test(txt), r.status ? txt.slice(-600) : (txt.match(/混合应用加固[^\n]*/) || [''])[0])
const rep = existsSync(join(out, 'slb-bundle-report.json')) ? JSON.parse(readFileSync(join(out, 'slb-bundle-report.json'), 'utf8')) : { items: [], findings: [] }
const item = (n) => rep.items.find((x) => x.input === n) || {}
check('安卓 APK 加固完成（同一输出目录）', item('bank-android.apk').ok && existsSync(join(out, 'bank-android-shield.apk')), JSON.stringify(item('bank-android.apk')))
check('鸿蒙 HAP 检测完成（按华为规则不改 .abc）', item('bank-harmony.hap').ok && existsSync(join(out, 'bank-harmony-shield.hap')), JSON.stringify(item('bank-harmony.hap')))
const srcHaps = readdirSync(existsSync(out) ? out : T).filter((f) => /-bank-harmony-src\.hap$/.test(f))
check('鸿蒙工程源码加固完成，编译出的 HAP 也放进输出目录', item('bank-harmony-src').ok && existsSync(join(out, 'bank-harmony-src-shield')) && srcHaps.length > 0, srcHaps.join(','))
check('输入是 zip 时另打一个输出 zip', existsSync(out + '.zip') && statSync(out + '.zip').size > 1000)
const f = (id) => rep.findings.find((x) => x.id === id) || {}
check('合并报告：两端应用标识与版本号', /安卓 com\.example\.shielddemo/.test(f('identity').msg || '') && /鸿蒙 \S+ /.test(f('identity').msg || ''), f('identity').msg)
check('合并报告：两端「调试器」处置不一致被指出', f('policy').level === 'warn' && /debugger：安卓 exit \/ 鸿蒙 report/.test(f('policy').msg || ''), f('policy').msg)

// 2. 目录输入 + 一项失败（放一个损坏的 APK）
cpSync(B, join(T, 'bundle2'), { recursive: true })
rmSync(join(T, 'bundle2', 'bank-harmony-src'), { recursive: true, force: true })
writeFileSync(join(T, 'bundle2', 'broken.apk'), 'not a zip')
const out2 = join(T, 'out2')
const r2 = shield('harden', join(T, 'bundle2'), '--out', out2, '--policy', pol)
const rep2 = existsSync(join(out2, 'slb-bundle-report.json')) ? JSON.parse(readFileSync(join(out2, 'slb-bundle-report.json'), 'utf8')) : { items: [] }
check('目录输入同样识别；损坏的一项失败、其余照常完成、命令返回失败', r2.status !== 0 && rep2.items.length === 3 && rep2.items.filter((x) => x.ok).length === 2 && rep2.items.find((x) => x.input === 'broken.apk')?.ok === false, rep2.items.map((x) => `${x.input}:${x.ok}`).join(' '))

// 2b. 客户端 / 服务端上传：zip 里有鸿蒙工程时不能只加固工程（此前服务端只挑第一个工程目录）
{
  const { start } = await import(join(SHIELD, 'server', 'server.mjs'))
  const token = 'bundle-test-' + Date.now()
  const srv = await start({ port: 0, data: join(T, 'srvdata'), token, host: '127.0.0.1', quiet: true, plain: true })
  const port = srv.address ? srv.address().port : srv.server?.address().port
  const base = `http://127.0.0.1:${port}/api/admin/jobs`
  const hd = { authorization: `Bearer ${token}` }
  const up = await (await fetch(`${base}/auto?name=bank-release.zip`, { method: 'POST', headers: hd, body: readFileSync(zip) })).json()
  let j = {}
  for (let i = 0; i < 200 && !/done|failed|error|rejected/.test(j.state || ''); i++) {
    await new Promise((r) => setTimeout(r, 3000))
    j = await (await fetch(`${base}/${up.id}`, { headers: hd })).json()
  }
  const res = await fetch(`${base}/${up.id}/result`, { headers: hd })
  const buf = Buffer.from(await res.arrayBuffer())
  const { zipList } = await import(join(SHIELD, 'core', 'cli.mjs'))
  writeFileSync(join(T, 'srv-result.zip'), buf)
  let names = []
  try {
    names = zipList(join(T, 'srv-result.zip'))
  } catch {}
  check('服务端上传混合包：整包按混合应用处理，下载结果含安卓 / 鸿蒙全部产物与合并报告', j.state === 'done' && j.result === 'bank-release-shield.zip' && names.some((n) => /bank-android-shield\.apk$/.test(n)) && names.some((n) => /bank-harmony-shield\.hap$/.test(n)) && names.some((n) => /slb-bundle-report\.json$/.test(n)), `${j.state} ${j.result || j.error || ''} ${names.filter((n) => !n.includes('/')).join(',')}`)
  ;(srv.close ? srv : srv.server).close()
}

// 3. 鸿蒙源码加固产物上设备运行
const HDC = '/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/toolchains/hdc'
const target = (spawnSync(HDC, ['list', 'targets'], { encoding: 'utf8' }).stdout || '').split('\n').find((l) => l.trim() && !l.includes('Empty'))
if (target && srcHaps.length) {
  const h = (...a) => spawnSync(HDC, ['-t', target.trim(), ...a], { encoding: 'utf8' }).stdout || ''
  const bundle = /"bundleName"\s*:\s*"([^"]+)"/.exec(readFileSync(join(proj, 'AppScope', 'app.json5'), 'utf8'))[1]
  h('uninstall', bundle)
  const ins = h('install', join(out, srcHaps[0]))
  h('shell', `aa start -a EntryAbility -b ${bundle}`)
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 6000)
  const alive = h('shell', `pidof ${bundle}`).trim().length > 0
  h('uninstall', bundle)
  check('鸿蒙源码加固产物在设备上安装并启动', /success/i.test(ins) && alive, ins.trim().split('\n').pop())
} else console.log('（未连接鸿蒙设备，跳过设备运行）')
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
