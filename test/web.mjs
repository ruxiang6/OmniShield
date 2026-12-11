// H5 / 微信小程序加固的自动化测试：
//   小程序：在「禁止 eval / new Function」的沙箱里分别运行原版与加固版，调用页面方法逐项比对结果；控制台输出必须被屏蔽
//   H5：用无界面 Electron 窗口分别打开原版与加固版页面，比对渲染结果与控制台输出；域名绑定在允许 / 不允许的域名下各跑一次
import { spawn } from 'child_process'
import { createServer } from 'http'
import { mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from 'fs'
import { createRequire } from 'module'
import { tmpdir } from 'os'
import { dirname, join, resolve } from 'path'
import { fileURLToPath } from 'url'
import vm from 'vm'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const T = mkdtempSync(join(tmpdir(), 'shield-web-'))
const { deepMerge, loadPolicy, PROJECT_ROOT } = await import('../core/util.mjs')
const { hardenWeb } = await import('../platforms/web/harden.mjs')
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const quiet = async (f) => {
  const l = console.log
  console.log = () => {}
  try {
    return await f()
  } finally {
    console.log = l
  }
}

// ── 小程序 ──────────────────────────────────────
const mpSrc = join(HERE, 'fixtures', 'mp')
const mpOut = join(T, 'mp')
await quiet(() => hardenWeb(mpSrc, loadPolicy(), { out: mpOut }))

function runMiniProgram(root) {
  const logs = []
  const forbidden = []
  const ctx = vm.createContext({ setTimeout: () => 0, setInterval: () => 0, clearInterval: () => {}, clearTimeout: () => {}, Math, Date, JSON, Object, Array, String, Number, parseInt, RegExp, Error, TypeError })
  // 微信规则：禁止 eval 与 new Function（只允许 new Function('return this')）
  vm.runInContext(
    `(function(){
      const RealF = Function;
      const ok = (a) => a.length === 1 && /^\\s*return\\s+this\\s*;?\\s*$/.test(String(a[0]));
      const blocked = function(...a){ if (ok(a)) return RealF('return this'); __forbidden('Function(' + a.map(String).join(',').slice(0, 60) + ')'); throw new Error('FORBIDDEN_DYNAMIC_CODE') };
      blocked.prototype = RealF.prototype; // 微信只禁止用 Function 执行代码，原型上的 bind / call 等照常可用
      Object.defineProperty(RealF.prototype, 'constructor', { value: blocked });
      globalThis.Function = blocked;
      globalThis.eval = function(s){ __forbidden('eval'); throw new Error('FORBIDDEN_DYNAMIC_CODE') };
    })()`,
    Object.assign(ctx, { __forbidden: (x) => forbidden.push(x) })
  )
  ctx.console = { log: (...a) => logs.push(a.join(' ')), info: (...a) => logs.push(a.join(' ')), warn: (...a) => logs.push(a.join(' ')), error: (...a) => logs.push(a.join(' ')), debug: () => {}, trace: () => {}, exception: () => {}, table: () => {} }
  let appCfg = null
  let pageCfg = null
  ctx.App = (c) => (appCfg = c)
  ctx.Page = (c) => (pageCfg = c)
  ctx.getApp = () => appCfg
  ctx.wx = {}
  const cache = {}
  const load = (file) => {
    if (cache[file]) return cache[file].exports
    const module = { exports: {} }
    cache[file] = module
    const code = readFileSync(file, 'utf8')
    const fn = vm.runInContext(`(function(require, module, exports){${code}\n})`, ctx, { filename: file })
    fn((p) => load(resolve(dirname(file), p.endsWith('.js') ? p : `${p}.js`)), module, module.exports)
    return module.exports
  }
  load(join(root, 'app.js'))
  load(join(root, 'pages', 'index', 'index.js'))
  const page = Object.assign(Object.create(null), pageCfg, { data: { ...pageCfg.data }, setData(d) { Object.assign(this.data, d) } })
  page.onLoad({ phone: '13900001234' })
  appCfg.onLaunch && appCfg.onLaunch()
  return {
    result: JSON.stringify({ phone: page.data.phone, day: page.data.day, title: page.data.title, pay: page.onTapPay({ amount: 88, to: '6222000011112222' }), interest: page.calcInterest(10000, 30), channel: appCfg.globalData.channel }),
    logs,
    forbidden
  }
}
const mpA = runMiniProgram(mpSrc)
let mpB
try {
  mpB = runMiniProgram(mpOut)
} catch (e) {
  mpB = { result: 'ERROR ' + e.message, logs: [], forbidden: [e.message] }
}
check('小程序：加固版在「禁止 eval / new Function」沙箱里运行，没有动态执行代码', mpB.forbidden.length === 0, mpB.forbidden.join(' | '))
check('小程序：页面方法结果与原版完全一致', mpA.result === mpB.result, mpB.result.slice(0, 160))
check('小程序：控制台输出被屏蔽', mpA.logs.length > 0 && mpB.logs.length === 0, `原版 ${mpA.logs.length} 条 / 加固版 ${mpB.logs.length} 条`)
const mpUtil = readFileSync(join(mpOut, 'utils', 'util.js'), 'utf8')
check('小程序：业务字符串不再明文', !/mp-sign-salt-7d21|\*\*\*\*/.test(mpUtil) && !readFileSync(join(mpOut, 'pages/index/index.js'), 'utf8').includes('支付确认'))
check('小程序：第三方库（miniprogram_npm）未改动', readFileSync(join(mpOut, 'miniprogram_npm/dayjs/index.js'), 'utf8') === readFileSync(join(mpSrc, 'miniprogram_npm/dayjs/index.js'), 'utf8'))
const mp2 = join(T, 'mp2')
await quiet(() => hardenWeb(mpSrc, loadPolicy(), { out: mp2 }))
check('小程序：多态（两次加固产物不同）', readFileSync(join(mp2, 'utils/util.js'), 'utf8') !== mpUtil)
// 小程序 + JS 代码虚拟化（全部函数）：仍然没有动态执行代码，结果一致
const mpV = join(T, 'mp-vmp')
await quiet(() => hardenWeb(mpSrc, deepMerge(loadPolicy(), { web: { vmp: { all: true } } }), { out: mpV }))
const mpC = runMiniProgram(mpV)
check('小程序 + JS 虚拟化：没有动态执行代码、页面方法结果与原版一致', mpC.forbidden.length === 0 && mpA.result === mpC.result && /SLB|__v[0-9a-f]{8}|function/.test(readFileSync(join(mpV, 'utils/util.js'), 'utf8')), `${mpC.forbidden.join(' | ')} ${mpC.result.slice(0, 120)}`)

// ── H5 ────────────────────────────────────────
const h5Src = join(HERE, 'fixtures', 'h5')
const h5Out = join(T, 'h5')
const h5Lock = join(T, 'h5-lock')
await quiet(() => hardenWeb(h5Src, loadPolicy(), { out: h5Out }))
await quiet(() => hardenWeb(h5Src, deepMerge(loadPolicy(), { web: { domains: ['localhost'] } }), { out: h5Lock }))
let electron = null
try {
  electron = createRequire(join(PROJECT_ROOT, 'package.json'))('electron')
} catch {}
if (!electron) {
  // 无界面浏览器比对需要 electron（开发依赖）；没装时只跑小程序部分
  console.log('- 跳过 H5 浏览器比对（没有 electron：npm i -D electron）')
  rmSync(T, { recursive: true, force: true })
  console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
  process.exit(fail ? 1 : 0)
}
const runner = join(T, 'runner.cjs')
writeFileSync(
  runner,
  `const { app, BrowserWindow } = require('electron')
app.whenReady().then(async () => {
  const w = new BrowserWindow({ show: false })
  const logs = []
  w.webContents.on('console-message', (e, level, message) => logs.push(message))
  try { await w.loadURL(process.argv[process.argv.length - 1]) } catch (e) {}
  await new Promise((r) => setTimeout(r, 1500))
  let out = ''
  try { out = await w.webContents.executeJavaScript("(function(){var o=document.getElementById('out');return o?o.textContent+'|'+o.getAttribute('data-inline'):'NO_PAGE:'+location.href})()") } catch (e) { out = 'ERR ' + e.message }
  process.stdout.write(JSON.stringify({ out, logs }))
  app.exit(0)
})`
)
// 异步启动 Electron：同一进程里还跑着测试用的 HTTP 服务，同步等待会把它堵住
const runH5 = (url) =>
  new Promise((resolve) => {
    const p = spawn(electron, [runner, url], { env: { ...process.env, ELECTRON_ENABLE_LOGGING: '' } })
    let out = ''
    let err = ''
    p.stdout.on('data', (c) => (out += c))
    p.stderr.on('data', (c) => (err += c))
    const t = setTimeout(() => p.kill(), 30000)
    p.on('exit', () => {
      clearTimeout(t)
      try {
        resolve(JSON.parse(out.slice(out.indexOf('{'))))
      } catch {
        resolve({ out: 'RUN_FAIL ' + err.slice(-200), logs: [] })
      }
    })
  })
const a = await runH5(`file://${join(h5Src, 'index.html')}`)
const b = await runH5(`file://${join(h5Out, 'index.html')}`)
const h5V = join(T, 'h5-vmp')
await quiet(() => hardenWeb(h5Src, deepMerge(loadPolicy(), { web: { vmp: { all: true } } }), { out: h5V }))
const cV = await runH5(`file://${join(h5V, 'index.html')}`)
check('H5 + JS 虚拟化（全部函数，外部脚本 + 内联脚本）：渲染结果与原版一致', a.out.startsWith('H5_OK') && cV.out === a.out, `虚拟化版「${cV.out}」`)
const h5S = join(T, 'h5-shell')
await quiet(() => hardenWeb(h5Src, deepMerge(loadPolicy(), { web: { shell: true } }), { out: h5S }))
const cS = await runH5(`file://${join(h5S, 'index.html')}`)
const shelled = readFileSync(join(h5S, 'js/app.js'), 'utf8')
// 加载器长度随 16 个随机密钥字节的十进制位数在 ~400 字符上下浮动：阈值取 600（足以说明只剩加载器），并直接核对业务明文已不在产物里
const loaderLen = shelled.length - ((shelled.match(/s="[^"]*"/) || [''])[0].length)
check('H5 加壳保护：脚本整体加密（只剩解密加载器），渲染结果与原版一致', /\(0,eval\)/.test(shelled) && loaderLen < 600 && !shelled.includes('api.bank.example.com') && cS.out === a.out, `加壳版「${cS.out}」，加载器 ${loaderLen} 字符`)
check('H5：加固版渲染结果与原版一致（外部脚本 + 内联脚本）', a.out.startsWith('H5_OK') && a.out === b.out, `原版「${a.out}」 加固版「${b.out}」`)
check('H5：控制台输出被屏蔽', a.logs.some((l) => /SHOULD_BE_SILENCED/.test(l)) && !b.logs.some((l) => /SHOULD_BE_SILENCED/.test(l)), `原版 ${a.logs.length} 条 / 加固版 ${b.logs.filter((l) => /SILENCED/.test(l)).length} 条`)
const appJs = readFileSync(join(h5Out, 'js/app.js'), 'utf8')
const html = readFileSync(join(h5Out, 'index.html'), 'utf8')
check('H5：接口地址、密钥常量不再明文', !appJs.includes('api.bank.example.com') && !html.includes('h5-inline-secret-9f3a'))
check('H5：第三方库（*.min.js）未改动', readFileSync(join(h5Out, 'lib/jquery.min.js'), 'utf8') === readFileSync(join(h5Src, 'lib/jquery.min.js'), 'utf8'))
// 域名绑定：同一份产物，localhost 下能跑，换成 127.0.0.1 访问就不运行
const srv = createServer((req, res) => {
  const f = join(h5Lock, decodeURIComponent(req.url.split('?')[0]).replace(/\/$/, '/index.html'))
  if (!existsSync(f)) return res.writeHead(404).end()
  res.writeHead(200, { 'content-type': f.endsWith('.html') ? 'text/html; charset=utf-8' : 'text/javascript; charset=utf-8' }).end(readFileSync(f))
})
await new Promise((r) => srv.listen(0, '127.0.0.1', r))
const port = srv.address().port
const ok = await runH5(`http://localhost:${port}/index.html`)
const bad = await runH5(`http://127.0.0.1:${port}/index.html`)
srv.close()
check('H5 域名绑定：允许的域名（localhost）下正常运行', ok.out.startsWith('H5_OK'), ok.out)
check('H5 域名绑定：换个域名（127.0.0.1）访问，业务代码不运行', !bad.out.startsWith('H5_OK'), bad.out)

rmSync(T, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
