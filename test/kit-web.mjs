// H5 安全键盘 + 白盒：无界面 Electron 打开页面，用系统级（可信）鼠标事件在随机键盘上输入，服务端解密核对；脚本伪造的点击必须无效
import { spawn, execFileSync } from 'child_process'
import { createServer } from 'http'
import { mkdtempSync, readFileSync, writeFileSync, existsSync } from 'fs'
import { createRequire } from 'module'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const { PROJECT_ROOT } = await import('../core/util.mjs')
try {
  createRequire(join(PROJECT_ROOT, 'package.json')).resolve('electron')
} catch {
  console.log('- 跳过（H5 安全键盘测试需要 electron 无界面浏览器：npm i -D electron）')
  process.exit(0)
}
const T = mkdtempSync(join(tmpdir(), 'shield-kitweb-'))
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))

execFileSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'kit', '--out', join(T, 'kit'), '--platforms', 'web'], { stdio: 'ignore' })
const site = join(T, 'site')
execFileSync('mkdir', ['-p', site])
writeFileSync(join(site, 'slb-kit.js'), readFileSync(join(T, 'kit', 'web', 'slb-kit.js')))
writeFileSync(join(site, 'wb.bin'), readFileSync(join(T, 'kit', 'whitebox', 'wb.bin')))
writeFileSync(join(site, 'wb-sm4.bin'), readFileSync(join(T, 'kit', 'whitebox', 'wb-sm4.bin')))
writeFileSync(
  join(site, 'index.html'),
  `<!doctype html><meta charset="utf-8"><body style="margin:0">
<div id="pwd" style="height:48px;border-bottom:1px solid #999;margin:20px"></div>
<script src="slb-kit.js"></script>
<script>
window.__layouts = []
const pwd = SLBKit.secureInput(document.getElementById('pwd'), { shuffleLetters: true, hint: '登录密码', debug: (l) => window.__layouts.push(l) })
window.__len = () => pwd.length()
window.__seal = async (ch) => pwd.seal(await SLBKit.WhiteBox.load('wb.bin'), ch)
window.__tx = async () => [SLBKit.txSign.sign(await SLBKit.WhiteBox.load('wb.bin'), { payee: '6222 0201 张三', amount: '1000.00', order: 'ORD&=%1', memo: '' }, 'CH-9'), SLBKit.txSign.sign(await SLBKit.WhiteBoxSM4.load('wb-sm4.bin'), { payee: '6222 0201 张三', amount: '1000.00', order: 'ORD&=%1', memo: '' }, 'CH-9')]
</script>`
)
const srv = createServer((req, res) => {
  const f = join(site, decodeURIComponent(req.url.split('?')[0]).replace(/\/$/, '/index.html'))
  if (!existsSync(f)) return res.writeHead(404).end()
  res.writeHead(200, { 'content-type': f.endsWith('.html') ? 'text/html' : f.endsWith('.js') ? 'text/javascript' : 'application/octet-stream' }).end(readFileSync(f))
}).listen(0)
const url = `http://localhost:${srv.address().port}/`
const secret = 'Pa5$w0rd'
const runner = join(T, 'runner.cjs')
writeFileSync(
  runner,
  `const { app, BrowserWindow } = require('electron')
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
app.whenReady().then(async () => {
  const w = new BrowserWindow({ show: false, width: 420, height: 760 })
  await w.loadURL(process.argv[process.argv.length - 1])
  await sleep(800)
  const js = (s) => w.webContents.executeJavaScript(s)
  const click = async (x, y) => {
    w.webContents.sendInputEvent({ type: 'mouseDown', x: Math.round(x), y: Math.round(y), button: 'left', clickCount: 1 })
    w.webContents.sendInputEvent({ type: 'mouseUp', x: Math.round(x), y: Math.round(y), button: 'left', clickCount: 1 })
    await sleep(80)
  }
  const out = {}
  await click(200, 44)
  await sleep(200)
  const L = async () => (await js('window.__layouts'))
  const key = async (c) => { const l = (await L()).pop(); const k = l.find((k) => k.c === c); if (!k) throw new Error('no key ' + c); await click(k.x, k.y) }
  out.first = (await L()).pop()
  // 脚本伪造点击（isTrusted=false）：不得产生输入
  const k0 = out.first.find((k) => k.c === '5')
  await js(\`(function(){var c=document.querySelector('canvas');['pointerdown','pointerup'].forEach(function(t){c.dispatchEvent(new PointerEvent(t,{clientX:\${k0.x},clientY:\${k0.y},bubbles:true}))});document.getElementById('pwd').click();return 1})()\`)
  out.fakeLen = await js('window.__len()')
  out.domText = await js("document.body.innerText")
  out.domHtml = await js("document.querySelector('canvas').parentNode.innerHTML")
  for (const c of ${JSON.stringify(secret)}) {
    if (c >= 'A' && c <= 'Z') { await key(-3); await key(c); await key(-3) }
    else if (!/[a-z0-9]/.test(c)) { await key(-4); await key(c); await key(-5) }
    else await key(c)
  }
  out.len = await js('window.__len()')
  await key(-2)
  out.second = null
  await click(200, 44)
  await sleep(200)
  out.second = (await L()).pop()
  out.cipher = await js('window.__seal("CH-web-1")')
  out.domAfter = await js("document.body.innerText")
  out.tx = await js('window.__tx()')
  process.stdout.write(JSON.stringify(out))
  app.exit(0)
})`
)
const electron = createRequire(join(PROJECT_ROOT, 'package.json'))('electron')
const res = await new Promise((resolve) => {
  const p = spawn(electron, [runner, url])
  let o = ''
  let e = ''
  p.stdout.on('data', (c) => (o += c))
  p.stderr.on('data', (c) => (e += c))
  const t = setTimeout(() => p.kill(), 60000)
  p.on('exit', () => {
    clearTimeout(t)
    try {
      resolve(JSON.parse(o.slice(o.indexOf('{'))))
    } catch {
      resolve({ err: e.slice(-400) + o.slice(-200) })
    }
  })
})
srv.close()
if (res.err) console.log(res.err)
check('脚本伪造的点击（isTrusted=false）不产生输入', res.fakeLen === 0, `长度 ${res.fakeLen}`)
check('DOM 里没有按键文字、没有输入内容（按键画在 canvas 上）', res.domHtml && !/[a-z0-9]/i.test(res.domHtml.replace(/<[^>]+>/g, '')) && !(res.domText || '').includes(secret) && !(res.domAfter || '').includes(secret))
check('真实点击在随机键盘上输入（大小写 / 数字 / 符号）', res.len === secret.length, `长度 ${res.len}`)
const pos = (L) => (L || []).filter((k) => /^[0-9]$/.test(k.c)).map((k) => `${k.c}:${Math.round(k.x)},${Math.round(k.y)}`).sort().join(' ')
check('每次弹出布局不同', pos(res.first) && pos(res.first) !== pos(res.second))
let opened = {}
try {
  opened = JSON.parse(execFileSync(process.execPath, [join(T, 'kit', 'server', 'decrypt.mjs'), res.cipher, 'CH-web-1'], { encoding: 'utf8' }))
} catch (e) {
  opened = { err: String(e.stderr || e) }
}
check('服务端解密得到原输入，challenge 一致', opened.value === secret, JSON.stringify(opened))
const F = { payee: '6222 0201 张三', amount: '1000.00', order: 'ORD&=%1', memo: '' }
const vt = (f, tok, alg) => JSON.parse(execFileSync(process.execPath, [join(T, 'kit', 'server', 'decrypt.mjs'), 'tx', JSON.stringify(f), tok || '', 'CH-9', alg], { encoding: 'utf8' }))
check('交易签名（AES / SM4 白盒 CMAC）服务端核对通过，改金额后失败', vt(F, res.tx?.[0], 'aes').ok && vt(F, res.tx?.[1], 'sm4').ok && vt({ ...F, amount: '9000.00' }, res.tx?.[0], 'aes').reason === 'tampered', (res.tx || []).join(' '))
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
