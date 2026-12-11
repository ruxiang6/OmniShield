// 鸿蒙资源文件逐个完整性校验（自查表 C-05）：加固时记录 entry 模块 rawfile / media 的 SHA-256 写进防护代码，运行期逐个比对
//   1. 原样安装运行：不误报（服务端收不到 res-* 事件）
//   2. 改安装包里的一个 rawfile 与一张 media 图片后安装运行：上报 integrity 事件且精确指出被改的文件
//   风险事件经风控通道上报到本机服务端（hdc rport 反向映射）
// 用法：node test/harmony-resint.mjs <鸿蒙工程目录>（需连接鸿蒙模拟器）
import { spawnSync, execFileSync } from 'child_process'
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const proj = process.argv[2]
const DEVECO = '/Applications/DevEco-Studio.app/Contents'
const HDC = join(DEVECO, 'sdk/default/openharmony/toolchains/hdc')
const target = (spawnSync(HDC, ['list', 'targets'], { encoding: 'utf8' }).stdout || '').split('\n').find((l) => l.trim() && !l.includes('Empty'))
if (!proj || !target) {
  console.error('用法：harmony-resint.mjs <鸿蒙工程目录>，并连接鸿蒙模拟器')
  process.exit(2)
}
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const h = (...a) => spawnSync(HDC, ['-t', target.trim(), ...a], { encoding: 'utf8' }).stdout || ''
const W = mkdtempSync(join(tmpdir(), 'shield-hresint-'))
process.env.SHIELD_BUILDS_DIR = join(W, 'builds')
const { start } = await import('../server/server.mjs')
const srv = await start({ port: 0, data: join(W, 'data'), token: 'tk', quiet: true })
const port = srv.address().port
const admin = (path) => fetch(`http://127.0.0.1:${port}${path}`, { headers: { authorization: 'Bearer tk' } }).then((r) => r.json())
const ov = await admin('/api/admin/overview')
h('rport', `tcp:${port}`, `tcp:${port}`)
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
const bundle = /"bundleName"\s*:\s*"([^"]+)"/.exec(readFileSync(join(proj, 'AppScope', 'app.json5'), 'utf8'))[1]
// 工程副本 + 一个 rawfile
const src = join(W, 'src')
cpSync(proj, src, { recursive: true, filter: (s) => !/(^|\/)(build|\.hvigor|oh_modules)(\/|$)/.test(s.slice(proj.length)) })
mkdirSync(join(src, 'entry/src/main/resources/rawfile/conf'), { recursive: true })
writeFileSync(join(src, 'entry/src/main/resources/rawfile/conf/app.json'), JSON.stringify({ endpoint: 'https://api.example.com', feature: { pay: true } }))
const media = readdirSync(join(src, 'entry/src/main/resources/base/media')).find((f) => /\.png$/i.test(f))
const pol = join(W, 'pol.json')
writeFileSync(pol, JSON.stringify({ server: { url: `http://localhost:${port}`, serverPublicKey: ov.serverPublicKey, serverEcPublicKey: ov.serverEcPublicKey }, harmony: { detections: { integrity: { action: 'report' } } }, runtime: { intervalSeconds: 5 } }))
const out = join(W, 'out')
const r = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', src, '--out', out, '--policy', pol], { encoding: 'utf8', maxBuffer: 64 << 20 })
const man = (r.stdout.match(/资源文件完整性清单：[^\n]*/) || [''])[0]
check('加固：生成资源文件清单（含 rawfile 与 media）', r.status === 0 && /rawfile [1-9]/.test(man) && /media [1-9]/.test(man), man)
const pkgs = find(out, (p) => /\/outputs\//.test(p) && /\.(hsp|hap)$/.test(p)).sort((a, b) => (a.endsWith('.hsp') ? -1 : 1) - (b.endsWith('.hsp') ? -1 : 1))
const hap = pkgs.find((p) => /entry.*\.hap$/.test(p))
const events = async () => (await admin('/api/admin/events?limit=1000')).filter((e) => e.type === 'risk' && /^res-/.test(e.detail || ''))
const runPkgs = async (list) => {
  h('uninstall', bundle)
  for (const p of list) h('install', p)
  h('shell', `aa start -a EntryAbility -b ${bundle}`)
  await sleep(20000)
  const ev = await events()
  h('shell', `aa force-stop ${bundle}`)
  return ev
}
if (hap) {
  const e0 = await runPkgs(pkgs)
  check('原样安装运行：资源校验不误报', e0.length === 0, e0.map((e) => e.detail).join(' '))
  // 改安装包里的 rawfile 与 media
  const T = join(W, 'tamper')
  mkdirSync(join(T, 'resources/rawfile/conf'), { recursive: true })
  mkdirSync(join(T, 'resources/base/media'), { recursive: true })
  writeFileSync(join(T, 'resources/rawfile/conf/app.json'), JSON.stringify({ endpoint: 'https://evil.example.net', feature: { pay: true } }))
  execFileSync('unzip', ['-qo', hap, `resources/base/media/${media}`, '-d', T])
  const png = readFileSync(join(T, `resources/base/media/${media}`))
  png[png.length - 20] ^= 0xff
  writeFileSync(join(T, `resources/base/media/${media}`), png)
  const bad = join(W, 'tampered.hap')
  execFileSync('cp', [hap, bad])
  execFileSync('zip', ['-q', bad, 'resources/rawfile/conf/app.json', `resources/base/media/${media}`], { cwd: T })
  const e1 = await runPkgs([...pkgs.filter((p) => p !== hap), bad])
  const d = e1.map((e) => e.detail)
  check('安装包里的 rawfile 被改：上报并指出文件', d.includes('res-changed:conf/app.json'), d.join(' '))
  check('安装包里的 media 图片被改：上报并指出文件', d.includes(`res-changed:${media.replace(/\.[^.]+$/, '')}`), d.join(' '))
} else check('加固产物里有 entry 的 HAP', false, r.stdout.split('\n').filter((l) => /✖/.test(l)).join(' ').slice(0, 200))
h('uninstall', bundle)
h('fport', 'rm', `tcp:${port}`, `tcp:${port}`)
srv.close()
await sleep(500)
rmSync(W, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
