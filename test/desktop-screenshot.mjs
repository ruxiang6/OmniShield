// 桌面（Electron）加固后能否正常截图（macOS 实测）：
//   按客户的接入方式走一遍完整流程——prepare 加固 → electron-builder 打 .app（Fuses + afterPack 封装 + ad-hoc 签名）→ 真实启动，
//   用 CGWindowListCopyWindowInfo 读窗口的 sharingState（0 = 内容保护：截图 / 录屏 / 共享为黑；1 = 可截图），不需要录屏权限。
//   1. 默认策略：窗口可截图
//   2. 默认策略 + 会议软件在运行（用改名的 sleep 冒充 wemeetapp）：照常上报 D13，但窗口仍可截图
//   3. 明确开启 screenCapture.protectWindows：窗口被保护（证明本测试确实能识别保护状态）
//   4. 明确开启 screenShare.forceProtect + 会议软件在运行：窗口被保护
// 用法：node test/desktop-screenshot.mjs
import { execFileSync, spawn, spawnSync } from 'child_process'
import { copyFileSync, cpSync, existsSync, openSync, realpathSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { homedir, tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

if (process.platform !== 'darwin') {
  console.log('跳过：只在 macOS 上实测')
  process.exit(0)
}
const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const ROOT = join(SHIELD, '..', '..')
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
// 用真实路径（macOS 的 /var 是 /private/var 的符号链接；原生核心核对 exe 与自身所在目录，经符号链接启动会被判为不一致）
const W = realpathSync(mkdtempSync(join(tmpdir(), 'shield-shot-')))
const PRODUCT = `ShieldShot${process.pid}`
const userData = join(homedir(), 'Library', 'Application Support', PRODUCT)

// 读窗口共享状态的小工具
const winshare = join(W, 'winshare')
writeFileSync(
  join(W, 'winshare.swift'),
  `import CoreGraphics
let pid = Int32(CommandLine.arguments[1])!
let list = CGWindowListCopyWindowInfo([.optionAll], kCGNullWindowID) as! [[String: Any]]
for w in list {
  guard let p = w[kCGWindowOwnerPID as String] as? Int32, p == pid else { continue }
  let b = w[kCGWindowBounds as String] as? [String: Any] ?? [:]
  if (w[kCGWindowLayer as String] as? Int ?? -1) != 0 || (b["Height"] as? Double ?? 0) < 100 { continue }
  print(w[kCGWindowSharingState as String] ?? -1)
}
`
)
execFileSync('swiftc', ['-O', join(W, 'winshare.swift'), '-o', winshare])

// 冒充会议软件的进程（进程名 = wemeetapp，在默认 screenShare 名单里）
const fakeMeeting = join(W, 'wemeetapp')
copyFileSync('/bin/sleep', fakeMeeting)

// 一个最小 Electron 工程（electron-vite 产物布局）
const proj = join(W, 'proj')
mkdirSync(join(proj, 'out', 'main'), { recursive: true })
writeFileSync(join(proj, 'package.json'), JSON.stringify({ name: 'shieldshot', productName: PRODUCT, version: '1.0.0', main: 'out/main/index.js' }))
const MARK = join(W, 'main-ran')
const mainSrc = `console.log('PAYLOAD_TOP')
require('fs').writeFileSync(${JSON.stringify(MARK + '-top')}, 'top')
process.on('uncaughtException', (e) => require('fs').writeFileSync(${JSON.stringify(MARK + '-err')}, String(e && e.stack)))
const { app, BrowserWindow } = require('electron')
app.whenReady().then(() => {
  require('fs').writeFileSync(${JSON.stringify(MARK)}, app.getPath('userData'))
  const w = new BrowserWindow({ width: 480, height: 320, title: 'Shot', show: true })
  w.loadURL('data:text/html,<h2>SAMPLE_OK</h2>')
})
app.on('window-all-closed', () => app.quit())
`
const afterPack = join(W, 'after-pack.cjs')
writeFileSync(
  afterPack,
  `const path = require('path')
const { pathToFileURL } = require('url')
const { execFileSync } = require('child_process')
module.exports = async (context) => {
  const app = path.join(context.appOutDir, context.packager.appInfo.productFilename + '.app')
  const { flipFuses, FuseV1Options, FuseVersion } = require(${JSON.stringify(join(ROOT, 'node_modules', '@electron', 'fuses'))})
  await flipFuses(app, { version: FuseVersion.V1, resetAdHocDarwinSignature: true,
    [FuseV1Options.RunAsNode]: false, [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false, [FuseV1Options.EnableNodeCliInspectArguments]: false,
    [FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: true, [FuseV1Options.OnlyLoadAppFromAsar]: true, [FuseV1Options.EnableCookieEncryption]: true })
  const { seal } = await import(pathToFileURL(${JSON.stringify(join(SHIELD, 'platforms', 'desktop', 'seal.mjs'))}).href)
  const { loadPolicy, deepMerge } = await import(pathToFileURL(${JSON.stringify(join(SHIELD, 'core', 'util.mjs'))}).href)
  await seal(context, deepMerge(loadPolicy(), JSON.parse(process.env.SHOT_POLICY)))
  execFileSync('codesign', ['--force', '--deep', '--sign', '-', app])
}
`
)

const builds = join(W, 'builds')
const build = (name, extra) => {
  rmSync(join(proj, 'out'), { recursive: true, force: true })
  mkdirSync(join(proj, 'out', 'main'), { recursive: true })
  writeFileSync(join(proj, 'out', 'main', 'index.js'), mainSrc)
  const pol = { obfuscate: { enabled: false }, weave: { enabled: false }, runtime: { intervalSeconds: 2, ...extra } }
  const env = { ...process.env, SHIELD_BUILDS_DIR: builds, SHIELD_REPORTS_DIR: join(W, 'reports'), SHOT_POLICY: JSON.stringify(pol) }
  const prep = spawnSync(
    process.execPath,
    ['--input-type=module', '-e', `const { prepare } = await import(${JSON.stringify(join(SHIELD, 'platforms', 'desktop', 'prepare.mjs'))}); const { loadPolicy, deepMerge } = await import(${JSON.stringify(join(SHIELD, 'core', 'util.mjs'))}); await prepare(${JSON.stringify(proj)}, deepMerge(loadPolicy(), JSON.parse(process.env.SHOT_POLICY)))`],
    { env, encoding: 'utf8' }
  )
  if (prep.status !== 0) throw new Error(`prepare 失败：${prep.stderr.slice(-800)}`)
  const out = join(W, `dist-${name}`)
  const cfg = {
    appId: `com.slbshield.shot${process.pid}`,
    productName: PRODUCT,
    directories: { output: out },
    files: ['out/**', 'package.json'],
    asarUnpack: ['out/main/_shield/*.node'],
    asar: true,
    electronDist: join(ROOT, 'node_modules', 'electron', 'dist'),
    electronVersion: JSON.parse(readFileSync(join(ROOT, 'node_modules', 'electron', 'package.json'), 'utf8')).version,
    publish: null,
    afterPack,
    mac: { target: 'dir', identity: null }
  }
  writeFileSync(join(proj, 'builder.json'), JSON.stringify(cfg))
  const b = spawnSync(process.execPath, [join(ROOT, 'node_modules', 'electron-builder', 'cli.js'), '--mac', '--dir', `--${process.arch}`, '--config', 'builder.json', '--projectDir', proj], { cwd: proj, env, encoding: 'utf8' })
  if (b.status !== 0) throw new Error(`electron-builder 失败：${(b.stdout + b.stderr).slice(-1500)}`)
  const app = join(out, `mac${process.arch === 'arm64' ? '-arm64' : ''}`, `${PRODUCT}.app`)
  if (!existsSync(app)) throw new Error(`找不到产物 ${app}`)
  return app
}

// 启动 → 等窗口出现 → 读共享状态与事件 → 退出
let runNo = 0
const runApp = (app, withMeeting) => {
  rmSync(userData, { recursive: true, force: true })
  rmSync(MARK, { force: true })
  const meet = withMeeting ? spawn(fakeMeeting, ['120'], { stdio: 'ignore' }) : null
  const logf = join(W, `app-${++runNo}.log`)
  const fd = openSync(logf, 'w')
  const p = spawn(join(app, 'Contents', 'MacOS', PRODUCT), [], { stdio: ['ignore', fd, fd] })
  let states = []
  for (let i = 0; i < 20 && !states.length; i++) {
    sleep(1000)
    states = spawnSync(winshare, [String(p.pid)], { encoding: 'utf8' }).stdout.trim().split('\n').filter(Boolean).map(Number)
  }
  sleep(6000) // 进程扫描是异步的：给检测留出时间（命中后才会强制保护）
  states = spawnSync(winshare, [String(p.pid)], { encoding: 'utf8' }).stdout.trim().split('\n').filter(Boolean).map(Number)
  let events = ''
  try {
    events = readFileSync(join(userData, '.shield-events.jsonl'), 'utf8')
  } catch {}
  const alive = p.exitCode === null && existsSync(MARK) // 业务主进程确实跑起来了（不是加固的拦截提示框）
  p.kill()
  if (meet) meet.kill()
  sleep(1000)
  return { states, events, alive }
}
const desc = (r) => `窗口 ${r.states.length} 个，sharingState=${r.states.join(',') || '无'}${r.alive ? '' : '，业务代码没有运行'}`

try {
  const a = build('default', {})
  const r1 = runApp(a, false)
  check('默认策略：窗口可截图（sharingState=1）', r1.alive && r1.states.length > 0 && r1.states.every((s) => s === 1), desc(r1))
  const r2 = runApp(a, true)
  check('默认策略 + 会议软件在运行：照常上报 D13', /"code":"D13"/.test(r2.events), (r2.events.match(/[^\n]*D13[^\n]*/) || ['未上报'])[0].slice(0, 160))
  check('默认策略 + 会议软件在运行：窗口仍可截图', r2.alive && r2.states.length > 0 && r2.states.every((s) => s === 1), desc(r2))

  const b = build('protect', { detections: { screenCapture: { action: 'ignore', protectWindows: true } } })
  const r3 = runApp(b, false)
  check('明确开启 protectWindows：窗口被保护（sharingState=0，测试能识别保护状态）', r3.alive && r3.states.length > 0 && r3.states.every((s) => s === 0), desc(r3))

  const c = build('force', { detections: { screenShare: { forceProtect: true } } })
  const r4 = runApp(c, true)
  check('明确开启 forceProtect + 会议软件在运行：窗口被保护', r4.alive && r4.states.length > 0 && r4.states.every((s) => s === 0), desc(r4))
} catch (e) {
  check('构建 / 运行', false, e.message)
} finally {
  if (!process.env.KEEP) rmSync(userData, { recursive: true, force: true })
  if (!process.env.KEEP) rmSync(W, { recursive: true, force: true })
  else console.log('保留', W)
}
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
