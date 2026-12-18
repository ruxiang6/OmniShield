'use strict'
/*
 * SLB-Shield 运行时加载器（模板）。加固时填入配置、整体重度混淆后放进 out/main/_shield/，随 app.asar 发布。
 *
 * 职责：
 *  1. 启动前环境检测（调试器、注入库、钩子、启动参数）——不通过按策略处置
 *  2. 校验资源签名清单（shield.manifest，Ed25519）
 *  3. 派生解密密钥：K = HKDF(种子, 加载器自身哈希, exe 内实际 Fuse 开关)
 *     → 改加载器、翻 Fuse 开关，得到的都是错误密钥，主进程代码解不出来（不是一个能被改成 true 的 if）
 *  4. 内存中解密主进程代码并执行（磁盘上只有密文）
 *  5. 启动后：深度完整性复检、定时反调试、环境检测、DevTools 拦截、风险上报、策略下发
 * 只用 Node / Electron 内置模块。
 */
const CFG = /*@@CFG@@*/ {}

const crypto = require('crypto')
const fs = require('fs')
const path = require('path')
const os = require('os')
const Module = require('module')
const ofs = (() => {
  try {
    return process.versions.electron ? require('original-fs') : fs
  } catch {
    return fs
  }
})()

const STATE_KEY = Symbol.for('slb.shield.' + CFG.buildId)
const S =
  globalThis[STATE_KEY] ||
  (globalThis[STATE_KEY] = { inited: false, key: null, events: [], fired: new Set(), overrides: {}, refs: null, manifest: null, measure: {}, device: '' })

// ── 基础 ────────────────────────────────────────────────

const isMain = process.type === 'browser'
// 主控进程：Electron 主进程（或纯 Node 运行时）；utilityProcess 子进程只做本地检测，不重复上报
const isPrimary = process.type !== 'utility'
const electron = () => (isMain ? require('electron') : null)
const now = () => Date.now()
const sha256 = (b) => crypto.createHash('sha256').update(b).digest()
const lang = () => {
  try {
    const l = (isMain && electron().app.getLocale()) || Intl.DateTimeFormat().resolvedOptions().locale || ''
    return /^zh/i.test(l) ? 'zh' : 'en'
  } catch {
    return 'zh'
  }
}
const resPath = () => process.resourcesPath || path.join(path.dirname(process.execPath), 'resources')

// ── 处置（D-21：弹窗 / 回调 / 阻断 / 退出，可配置、中英文） ────────────

function actionOf(code, name) {
  const o = S.overrides[name]
  if (o && typeof o.action === 'string') return o.action
  return (CFG.detections[name] && CFG.detections[name].action) || 'report'
}

function persist(evt) {
  if (!isMain) return
  try {
    const app = electron().app
    if (!app.isReady()) return
    const f = path.join(app.getPath('userData'), '.shield-events.jsonl')
    try {
      if (fs.statSync(f).size > 512 * 1024) fs.renameSync(f, f + '.1')
    } catch {}
    fs.appendFileSync(f, JSON.stringify(evt) + '\n')
  } catch {}
}

function hit(code, name, detail) {
  const action = actionOf(code, name)
  if (action === 'ignore') return
  const evt = { code, name, detail: String(detail || '').slice(0, 300), action, ts: now(), pid: process.pid, proc: process.type || 'node' }
  const sig = code + '|' + evt.detail
  const first = !S.fired.has(sig)
  S.fired.add(sig)
  if (first) {
    S.events.push(evt)
    if (S.events.length > 200) S.events.shift()
    persist(evt)
  }
  if (action === 'exit') return die(code, false)
  if (action === 'block') return die(code, true)
  if (action === 'warn' && first) notify(code, false)
  if ((action === 'report' || action === 'warn') && first) queueReport(evt)
}

function msg(kind, code) {
  const m = CFG.messages[lang()] || CFG.messages.zh
  return { title: m.title, text: String(m[kind]).split('{code}').join(code) }
}

function notify(code, blocking) {
  if (!isMain) return
  const { dialog, app } = electron()
  const { title, text } = msg(blocking ? 'block' : 'warn', code)
  try {
    if (blocking) {
      if (app.isReady()) dialog.showMessageBoxSync({ type: 'error', title, message: text, buttons: ['OK'] })
      else dialog.showErrorBox(title, text)
    } else if (app.isReady()) void dialog.showMessageBox({ type: 'warning', title, message: text, buttons: ['OK'] })
  } catch {}
}

let dying = false
function hardExit() {
  try {
    if (isMain) electron().app.exit(77)
  } catch {}
  process.exit(77)
}
function die(code, showDialog) {
  if (dying) return
  dying = true
  try {
    flushReportSync(code)
  } catch {}
  if (!showDialog || !isMain) return hardExit()
  // 阻断提示必须在 app 就绪后、抢到前台再弹，否则会被其他窗口压住，用户只看到「卡住」
  const app = electron().app
  const t = setTimeout(hardExit, 120000)
  // 用异步弹窗（同步弹窗在 macOS 无窗口时不可靠）。弹窗会抢前台：用户若正在别处打字，
  // 回车/空格可能瞬间把它关掉——显示不到 1.5 秒就被关的，重新弹（最多 3 次）
  let tries = 0
  const show = () => {
    try {
      app.focus({ steal: true })
    } catch {}
    const { title, text } = msg('block', code)
    const at = now()
    const done = () => {
      if (now() - at < 1500 && ++tries < 3) return show()
      clearTimeout(t)
      hardExit()
    }
    electron().dialog.showMessageBox({ type: 'error', title, message: text, buttons: ['OK'], noLink: true }).then(done, done)
  }
  if (app.isReady()) show()
  else app.whenReady().then(show, hardExit)
}

// ── 启动前检测（同步） ───────────────────────────────────

function argvCheck() {
  const all = [...process.argv, ...process.execArgv].join(' ')
  if (/--(inspect|inspect-brk|inspect-port|debug|debug-brk|remote-debugging-port|remote-debugging-pipe|js-flags|remote-allow-origins)\b/.test(all)) hit('D01', 'debugger', 'argv')
  const envBad = ['NODE_OPTIONS', 'ELECTRON_RUN_AS_NODE', 'DYLD_INSERT_LIBRARIES', 'LD_PRELOAD', 'LD_AUDIT', 'ELECTRON_ENABLE_LOGGING', 'NODE_DEBUG']
    .filter((k) => process.env[k])
  if (envBad.some((k) => /DYLD_INSERT|LD_PRELOAD|LD_AUDIT/.test(k))) hit('D03', 'injection', 'env:' + envBad.join(','))
  else if (envBad.length) hit('D01', 'debugger', 'env:' + envBad.join(','))
}

function debuggerCheck() {
  try {
    if (require('inspector').url()) return hit('D01', 'debugger', 'inspector')
  } catch {}
  if (process.platform === 'linux') {
    try {
      const m = /TracerPid:\s*(\d+)/.exec(fs.readFileSync('/proc/self/status', 'utf8'))
      if (m && m[1] !== '0') hit('D01', 'debugger', 'tracer:' + m[1])
    } catch {}
  }
}

/** 已加载的动态库里有没有注入框架（process.report 在三个平台都能列出 sharedObjects） */
function injectionCheck() {
  try {
    const libs = (process.report.getReport().sharedObjects || []).map((s) => String(s).toLowerCase())
    const bad = CFG.detections.injection.libs || []
    const found = libs.find((l) => bad.some((b) => path.basename(l).includes(b)))
    if (found) hit('D03', 'injection', path.basename(found))
  } catch {}
  if (process.platform === 'linux') {
    try {
      const maps = fs.readFileSync('/proc/self/maps', 'utf8')
      if (/frida|gum-js-loop|gmain|linjector/i.test(maps)) hit('D03', 'injection', 'maps')
    } catch {}
  }
}

/** 钩子检测：关键内置函数必须是原生实现，且运行中不能被替换（D-03 / D-05） */
function captureRefs() {
  if (S.refs) return
  const nativeOk = (f) => {
    try {
      return /\{\s*\[native code\]\s*\}\s*$/.test(Function.prototype.toString.call(f))
    } catch {
      return false
    }
  }
  const natives = [Function.prototype.toString, Function.prototype.call, Function.prototype.apply, JSON.parse, Reflect.apply, Object.defineProperty]
  if (!natives.every(nativeOk)) hit('D05', 'hook', 'native')
  S.refs = {
    compile: Module.prototype._compile,
    load: Module._load,
    verify: crypto.verify,
    createHash: crypto.createHash,
    createDecipheriv: crypto.createDecipheriv,
    toString: Function.prototype.toString
  }
  // 自检：哈希与验签行为正确（「永远返回 true」的钩子过不了）
  try {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519')
    const m = crypto.randomBytes(32)
    const s = crypto.sign(null, m, privateKey)
    const bad = Buffer.from(s)
    bad[5] ^= 1
    const ok =
      crypto.verify(null, m, publicKey, s) === true &&
      crypto.verify(null, m, publicKey, bad) === false &&
      crypto.createHash('sha256').update('abc').digest('hex') === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    if (!ok) hit('D05', 'hook', 'crypto')
  } catch {
    hit('D05', 'hook', 'crypto-throw')
  }
}

function hookCheck() {
  const r = S.refs
  if (!r) return
  if (
    Module.prototype._compile !== r.compile ||
    crypto.verify !== r.verify ||
    crypto.createHash !== r.createHash ||
    crypto.createDecipheriv !== r.createDecipheriv ||
    Function.prototype.toString !== r.toString
  )
    hit('D05', 'hook', 'replaced')
}

// ── 签名清单与密钥派生 ───────────────────────────────────

function loadManifest() {
  if (S.manifest !== null) return S.manifest
  S.manifest = false
  try {
    const raw = ofs.readFileSync(path.join(resPath(), 'shield.manifest'), 'utf8')
    const m = JSON.parse(raw)
    const body = canonical(m.body)
    const okSig = crypto.verify(null, Buffer.from(body), crypto.createPublicKey(CFG.pub), Buffer.from(m.sig, 'base64url'))
    if (!okSig || m.body.buildId !== CFG.buildId) {
      hit('D06', 'integrity', 'manifest-sig')
      return false
    }
    S.manifest = m.body
    S.measure.manifest = sha256(raw).toString('hex')
  } catch (e) {
    hit('D06', 'integrity', 'manifest-missing')
  }
  return S.manifest
}

function canonical(v) {
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']'
  if (v && typeof v === 'object')
    return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}'
  return JSON.stringify(v)
}

/** 读取 Electron 二进制里实际的 Fuse 开关：优先用清单记录的偏移，偏移处对不上再整文件查找 */
function readWire(m) {
  const n = CFG.fusePrefix.length
  if (!m || !m.fuse) return ''
  const file = path.resolve(resPath(), m.fuse.file)
  try {
    const fd = ofs.openSync(file, 'r')
    try {
      const b = Buffer.alloc(n)
      ofs.readSync(fd, b, 0, n, m.fuse.offset)
      const sentinel = Buffer.alloc(32)
      ofs.readSync(fd, sentinel, 0, 32, m.fuse.offset - 34)
      if (sentinel.toString('latin1') === 'dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX') return b.toString('latin1')
    } finally {
      ofs.closeSync(fd)
    }
    const all = ofs.readFileSync(file)
    const i = all.indexOf('dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX')
    return i < 0 ? '' : all.subarray(i + 34, i + 34 + n).toString('latin1')
  } catch {
    return ''
  }
}

function deriveKey() {
  if (S.key) return S.key
  const self = fs.readFileSync(__filename)
  S.measure.loader = sha256(self).toString('hex')
  const m = loadManifest()
  const wire = readWire(m)
  S.measure.wire = wire
  if (wire && wire !== CFG.fusePrefix) hit('D06', 'integrity', 'fuse:' + wire)
  S.key = Buffer.from(crypto.hkdfSync('sha256', sha256(Buffer.from(CFG.seed, 'base64')), sha256(self), Buffer.from('slb-shield/v1|' + wire), 32))
  return S.key
}

function wraps() {
  if (S.wraps) return S.wraps
  try {
    S.wraps = JSON.parse(fs.readFileSync(path.join(__dirname, CFG.wraps + '.w'), 'utf8'))
  } catch {
    S.wraps = {}
  }
  return S.wraps
}

/** 原生核心：自己定位 exe / asar、自己解析、自己派生密钥并解密；JS 只拿到明文 */
function nativeOpen(id) {
  const plat = process.platform + '-' + process.arch
  const w = wraps()[plat]
  if (!CFG.native || !w) return undefined
  let n
  try {
    n = S.nativeMod || (S.nativeMod = require(path.join(__dirname, CFG.native + '.' + plat + '.node')))
  } catch (e) {
    hit('D06', 'integrity', 'native-load')
    return null
  }
  const out = n.o(id, Buffer.from(w, 'base64'))
  try {
    const f = n.e()
    if (f) hit('D01', 'debugger', 'native:' + f)
    S.measure.native = n.m()
  } catch {}
  return out
}

/** JS 回退（仅在部分平台缺原生核心的构建里存在）：nonce(12) | HMAC(32) | ChaCha20 密文 */
function jsOpen(id) {
  const w = wraps().js
  if (!w || !CFG.seed) return null
  const d = deriveKey()
  const k = Buffer.from(w, 'base64').map((b, i) => b ^ d[i])
  const hk = (info) => Buffer.from(crypto.hkdfSync('sha256', k, Buffer.alloc(0), Buffer.from(info), 32))
  const blob = fs.readFileSync(path.join(__dirname, id + '.bin'))
  const nonce = blob.subarray(0, 12)
  const ct = blob.subarray(44)
  const mac = crypto.createHmac('sha256', hk('m')).update(Buffer.concat([Buffer.from(id), nonce, ct])).digest()
  if (!crypto.timingSafeEqual(mac, blob.subarray(12, 44))) return null
  const dc = crypto.createDecipheriv('chacha20', hk('e'), Buffer.concat([Buffer.alloc(4), nonce]))
  return Buffer.concat([dc.update(ct), dc.final()])
}

function decrypt(id) {
  let out = nativeOpen(id)
  if (out === undefined) out = jsOpen(id)
  if (!out) {
    hit('D06', 'integrity', 'payload')
    // integrity 动作若被配置成非阻断，也不可能继续：代码根本解不出来
    die('D06', true)
    return ''
  }
  return out.toString('utf8')
}

// ── 启动后检测（异步，不拖慢启动） ─────────────────────────────

function hashFile(file) {
  return new Promise((resolve) => {
    const h = crypto.createHash('sha256')
    ofs
      .createReadStream(file, { highWaterMark: 1 << 20 })
      .on('data', (c) => h.update(c))
      .on('error', () => resolve(''))
      .on('end', () => resolve(h.digest('hex')))
  })
}

async function deepIntegrity() {
  const m = loadManifest()
  if (!m) return
  for (const [rel, want] of Object.entries(m.files || {})) {
    const got = await hashFile(path.join(resPath(), rel))
    if (got !== want) return hit('D06', 'integrity', 'file:' + rel)
    await new Promise((r) => setImmediate(r))
  }
  // Electron 内建 asar 校验所依据的头部哈希：与清单记录一致（Windows 资源 / mac Info.plist 被改也会落在这里）
  try {
    const asar = path.join(resPath(), 'app.asar')
    const fd = ofs.openSync(asar, 'r')
    const h = Buffer.alloc(16)
    ofs.readSync(fd, h, 0, 16, 0)
    const len = h.readUInt32LE(12)
    const hs = Buffer.alloc(len)
    ofs.readSync(fd, hs, 0, len, 16)
    ofs.closeSync(fd)
    S.measure.asarHeader = sha256(hs).toString('hex')
    if (m.asarHeaderHash && S.measure.asarHeader !== m.asarHeaderHash) hit('D06', 'integrity', 'asar-header')
  } catch {}
}

function execOut(cmd, args) {
  return new Promise((resolve) => {
    try {
      require('child_process').execFile(cmd, args, { windowsHide: true, timeout: 8000, maxBuffer: 8 << 20 }, (e, out) => resolve(e ? '' : String(out)))
    } catch {
      resolve('')
    }
  })
}

async function processScan() {
  const out = (process.platform === 'win32' ? await execOut('tasklist', ['/fo', 'csv', '/nh']) : await execOut('ps', ['-axo', 'comm'])).toLowerCase()
  if (!out) return
  const names = out.split(/\r?\n/).map((l) => path.basename(l.replace(/^"|",.*$/g, '').trim()))
  // 精确匹配进程名（去掉 .exe / .app 后缀），不用前缀匹配——否则 gdbus 会被当成 gdb（D-16 零误报）
  const norm = (n) => n.replace(/\.(exe|app)$/, '')
  const has = (list) => names.find((n) => n && (list || []).some((x) => norm(n) === norm(x)))
  const dbg = has(CFG.detections.debugTools.names)
  if (dbg) hit('D02', 'debugTools', dbg)
  const ana = has(CFG.detections.analysisTools && CFG.detections.analysisTools.names)
  if (ana) hit('D02', 'analysisTools', ana)
  const rc = has(CFG.detections.remoteControl.names)
  if (rc) hit('D10', 'remoteControl', rc)
  // 录屏 / 投屏 / 会议共享软件（BK-087）：命中即上报；forceProtect 明确开启时才对全部窗口开内容保护（否则用户自己截图也是黑的）
  const sc = CFG.detections.screenShare && has(CFG.detections.screenShare.names)
  if (sc) {
    hit('D13', 'screenShare', sc)
    if (CFG.detections.screenShare.forceProtect === true) protectAllWindows()
  }
}

function protectAllWindows() {
  try {
    for (const w of electron().BrowserWindow.getAllWindows()) w.setContentProtection(true)
  } catch {}
}

function fridaPortCheck() {
  for (const port of CFG.detections.fridaPort.ports || []) {
    const s = require('net').connect({ host: '127.0.0.1', port })
    s.setTimeout(800)
    s.on('connect', () => {
      hit('D04', 'fridaPort', String(port))
      s.destroy()
    })
    s.on('timeout', () => s.destroy())
    s.on('error', () => {})
  }
}

async function vmCheck() {
  let s = ''
  if (process.platform === 'darwin') s = await execOut('sysctl', ['-n', 'hw.model', 'machdep.cpu.brand_string', 'kern.hv_vmm_present'])
  else if (process.platform === 'linux') {
    for (const f of ['/sys/class/dmi/id/product_name', '/sys/class/dmi/id/sys_vendor'])
      try {
        s += fs.readFileSync(f, 'utf8')
      } catch {}
  } else s = await execOut('reg', ['query', 'HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS', '/v', 'SystemProductName'])
  const m = /vmware|virtualbox|vbox|qemu|kvm|parallels|hyper-v|virtual machine|xen|bochs|utm/i.exec(s)
  if (m || /^1\s*$/m.test(s.split('\n')[2] || '')) hit('D08', 'vm', m ? m[0] : 'hv')
}

async function elevatedCheck() {
  if (process.platform === 'win32') {
    const o = await execOut('net', ['session'])
    if (o) hit('D11', 'elevated', 'admin')
  } else if (typeof process.getuid === 'function' && process.getuid() === 0) hit('D11', 'elevated', 'root')
}

let speedBase = null
function speedCheck() {
  const w = now()
  const hr = process.hrtime()
  const m = hr[0] * 1000 + Math.floor(hr[1] / 1e6)
  if (!speedBase) return void (speedBase = { w, m })
  const dw = w - speedBase.w
  const dm = m - speedBase.m
  speedBase = { w, m }
  if (dm > 5000 && Math.abs(dw - dm) / dm > (CFG.detections.speedHack.toleranceRatio || 0.25) && Math.abs(dw - dm) < 3600000)
    hit('D12', 'speedHack', `${dw}/${dm}`)
}

function electronHooks() {
  if (!isMain) return
  const { app, session } = electron()
  app.on('web-contents-created', (_e, wc) => {
    wc.on('devtools-opened', () => {
      try {
        wc.closeDevTools()
      } catch {}
      hit('D07', 'devtools', 'opened')
    })
  })
  if (CFG.detections.screenCapture && CFG.detections.screenCapture.protectWindows)
    app.on('browser-window-created', (_e, win) => {
      try {
        win.setContentProtection(true)
      } catch {}
    })
  app.whenReady().then(async () => {
    try {
      const target = CFG.server.url || 'https://www.example.com'
      const p = await session.defaultSession.resolveProxy(target)
      const env = process.env.HTTPS_PROXY || process.env.HTTP_PROXY || process.env.ALL_PROXY
      if ((p && p !== 'DIRECT') || env) hit('D09', 'proxy', p !== 'DIRECT' ? p : 'env')
    } catch {}
  })
}

// ── 服务端：风险上报、策略下发、在线证明（D-06 / D-15 / D-19 / E-08） ─────────

let queue = []
function queueReport(evt) {
  if (!CFG.server.url) return
  queue.push(evt)
  if (queue.length > 100) queue.shift()
}

function deviceId() {
  if (S.device) return Promise.resolve(S.device)
  const done = (raw) => (S.device = sha256('slb-shield-dev|' + (raw || os.hostname() + os.userInfo().username)).toString('hex').slice(0, 32))
  if (process.platform === 'linux')
    try {
      return Promise.resolve(done(fs.readFileSync('/etc/machine-id', 'utf8').trim()))
    } catch {}
  if (process.platform === 'darwin')
    return execOut('ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice']).then((o) => done((new RegExp('IOPlatform' + 'UUID" = "([^"]+)"').exec(o) || [])[1]))
  return execOut('reg', ['query', 'HKLM\\SOFTWARE\\Microsoft\\Cryptography', '/v', 'Machine' + 'Guid']).then((o) => done((new RegExp('Machine' + 'Guid\\s+REG_SZ\\s+(\\S+)').exec(o) || [])[1]))
}

/** 请求服务端；响应必须带服务端签名且回显本次随机数，否则一律不采信（防中间人、防重放） */
function call(api, payload) {
  return new Promise((resolve) => {
    if (!CFG.server.url) return resolve(null)
    const nonce = crypto.randomBytes(16).toString('hex')
    const body = Buffer.from(JSON.stringify({ ...payload, buildId: CFG.buildId, nonce, ts: now() }))
    const u = new URL(api, CFG.server.url)
    const lib = u.protocol === 'https:' ? require('https') : require('http')
    const opts = { method: 'POST', headers: { 'content-type': 'application/json', 'content-length': body.length }, timeout: CFG.server.timeoutMs || 8000 }
    if (u.protocol === 'https:' && CFG.server.pins && CFG.server.pins.length)
      opts.checkServerIdentity = (host, cert) => {
        const err = require('tls').checkServerIdentity(host, cert)
        if (err) return err
        const pin = crypto.createHash('sha256').update(cert.pubkey).digest('base64')
        if (!CFG.server.pins.includes(pin)) return new Error('pin')
      }
    const req = lib.request(u, opts, (res) => {
      const chunks = []
      res.on('data', (c) => chunks.push(c))
      res.on('end', () => {
        try {
          const r = JSON.parse(Buffer.concat(chunks).toString('utf8'))
          const ok =
            r && r.data && r.data.nonce === nonce &&
            crypto.verify(null, Buffer.from(canonical(r.data)), crypto.createPublicKey(CFG.server.pub), Buffer.from(String(r.sig), 'base64url'))
          resolve(ok ? r.data : null)
        } catch {
          resolve(null)
        }
      })
    })
    req.on('timeout', () => req.destroy())
    req.on('error', () => resolve(null))
    req.end(body)
  })
}

const baseInfo = async () => ({
  device: await deviceId(),
  platform: process.platform,
  arch: process.arch,
  appVersion: (isMain && electron().app.getVersion()) || '',
  measure: S.measure
})

async function flushReport() {
  if (!queue.length || !CFG.server.url) return
  const events = queue
  queue = []
  const r = await call('/api/v1/risk', { ...(await baseInfo()), events })
  if (!r) queue = events.concat(queue).slice(-100)
}

function flushReportSync(code) {
  // 退出前最后一次尽力上报（不等结果）
  if (CFG.server.url) {
    queue.push({ code, name: 'exit', ts: now() })
    void flushReport()
  }
}

async function pullPolicy() {
  if (!CFG.server.url) return
  const r = await call('/api/v1/policy', await baseInfo())
  if (!r || !r.policy) return
  if (r.policy.revoked) return hit('D06', 'integrity', 'revoked')
  S.overrides = r.policy.detections || {}
}

/** 供应用代码调用的在线证明：上报度量值 + 授权信息，换取服务端托管的密钥（X25519 一次性密钥交换，密钥不落盘） */
async function attest(opts) {
  if (!CFG.server.url) return { ok: false, reason: 'offline' }
  const eph = crypto.generateKeyPairSync('x25519')
  const pub = eph.publicKey.export({ type: 'spki', format: 'der' }).toString('base64')
  const r = await call('/api/v1/attest', { ...(await baseInfo()), license: opts && opts.license, machine: opts && opts.machine, names: (opts && opts.names) || [], eph: pub })
  if (!r) return { ok: false, reason: 'unreachable' }
  if (!r.ok) return { ok: false, reason: r.reason || 'denied' }
  const shared = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: crypto.createPublicKey({ key: Buffer.from(r.eph, 'base64'), format: 'der', type: 'spki' }) })
  const k = Buffer.from(crypto.hkdfSync('sha256', shared, Buffer.from(CFG.buildId), Buffer.from('slb-shield/secret'), 32))
  const secrets = {}
  for (const [name, b64] of Object.entries(r.secrets || {})) {
    const b = Buffer.from(b64, 'base64')
    const d = crypto.createDecipheriv('aes-256-gcm', k, b.subarray(0, 12))
    d.setAAD(Buffer.from(name))
    d.setAuthTag(b.subarray(12, 28))
    secrets[name] = Buffer.concat([d.update(b.subarray(28)), d.final()])
  }
  return { ok: true, expiresAt: r.expiresAt, secrets }
}

// ── 应用完整性令牌：服务端核对度量 / 吊销 / 风险等级后签发；业务经 __slbShield.headers() 给请求加令牌 + 请求签名 ──
const TK = { tok: '', sk: null, exp: 0, last: 0, busy: null }
const tkFresh = () => TK.tok && now() < TK.exp - (TK.exp - TK.last) / 5

function tokenFetch() {
  if (!CFG.server.url) return Promise.resolve(false)
  if (tkFresh()) return Promise.resolve(true)
  if (TK.busy) return TK.busy
  TK.busy = (async () => {
    const eph = crypto.generateKeyPairSync('x25519')
    const r = await call('/api/v1/token', { ...(await baseInfo()), eph: eph.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'), risks: [...new Set(S.events.map((e) => String(e.code)))].slice(0, 20) })
    if (!r || !r.ok || !r.token) return false
    const jti = JSON.parse(Buffer.from(String(r.token).split('.')[1], 'base64url').toString('utf8')).jti
    const shared = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: crypto.createPublicKey({ key: Buffer.from(r.eph, 'base64'), format: 'der', type: 'spki' }) })
    const kk = Buffer.from(crypto.hkdfSync('sha256', shared, Buffer.from(jti), Buffer.from('slb-token/wrap'), 32))
    const b = Buffer.from(r.sk, 'base64')
    const d = crypto.createDecipheriv('aes-256-gcm', kk, b.subarray(0, 12))
    d.setAAD(Buffer.from(jti))
    d.setAuthTag(b.subarray(12, 28))
    TK.sk = Buffer.concat([d.update(b.subarray(28)), d.final()])
    TK.tok = r.token
    TK.last = now()
    TK.exp = r.exp || TK.last + 600000
    return true
  })()
    .catch(() => false)
    .finally(() => {
      TK.busy = null
    })
  return TK.busy
}

/** 当前令牌（不等待；快过期时后台刷新），没有可用令牌返回 null */
function token() {
  if (!tkFresh() && CFG.server.url) void tokenFetch()
  return TK.tok && now() < TK.exp ? TK.tok : null
}

/** 给一个请求生成请求头（令牌 + 请求签名）；没有令牌时先申领，仍没有返回空对象 */
async function headers(method, url, body) {
  if (!token()) await tokenFetch()
  if (!TK.tok || now() >= TK.exp || !TK.sk) return {}
  const u = new URL(url)
  const ts = now()
  const bh = crypto.createHash('sha256').update(body == null ? Buffer.alloc(0) : Buffer.isBuffer(body) || body instanceof Uint8Array ? body : Buffer.from(String(body))).digest('hex')
  const sig = crypto.createHmac('sha256', TK.sk).update(`${ts}\n${String(method).toUpperCase()}\n${u.pathname || '/'}${u.search || ''}\n${bh}`).digest('base64url')
  return { 'X-SLB-Integrity': TK.tok, 'X-SLB-Integrity-Sig': `${ts}.${sig}` }
}

// ── 织入因子：业务函数入口里的轻量调用 ─────────────────────────────

function installGuard() {
  if (Object.prototype.hasOwnProperty.call(globalThis, CFG.guard)) return
  let n = 0
  const every = CFG.everyNCalls || 2048
  const g = function () {
    if (++n % every !== 0) return
    debuggerCheck()
    hookCheck()
    // 原生层反调试（系统调用级，JS 层 hook 不到）
    try {
      if (S.nativeMod && S.nativeMod.e()) hit('D01', 'debugger', 'native-woven')
    } catch {}
  }
  Object.defineProperty(globalThis, CFG.guard, { value: g, writable: false, configurable: false, enumerable: false })
  const api = Object.freeze({
    version: CFG.version,
    buildId: CFG.buildId,
    events: () => S.events.slice(),
    measure: () => ({ ...S.measure }),
    attest,
    token,
    headers,
    report: (code, detail) => hit(String(code), 'app', detail)
  })
  if (!Object.prototype.hasOwnProperty.call(globalThis, '__slbShield'))
    Object.defineProperty(globalThis, '__slbShield', { value: api, writable: false, configurable: false, enumerable: false })
}

function startBackground() {
  if (isMain) electronHooks()
  const later = (ms, f) => {
    const t = setTimeout(() => Promise.resolve().then(f).catch(() => {}), ms)
    if (t.unref) t.unref()
  }
  later(3000, deepIntegrity)
  if (isMain) {
    later(5000, processScan)
    later(6000, fridaPortCheck)
    later(8000, vmCheck)
    later(9000, elevatedCheck)
  }
  if (isPrimary) later(4000, pullPolicy)
  let tick = 0
  const iv = setInterval(() => {
    tick++
    debuggerCheck()
    hookCheck()
    speedCheck()
    if (isMain && tick % 8 === 0) void processScan()
    if (tick % 4 === 0) injectionCheck()
    if (isPrimary && tick % 4 === 0) void flushReport()
    if (isPrimary && tick % 240 === 0) void pullPolicy()
    if (CFG.recheckMinutes && tick % Math.max(1, Math.round((CFG.recheckMinutes * 60) / CFG.intervalSeconds)) === 0) void deepIntegrity()
  }, (CFG.intervalSeconds || 15) * 1000)
  if (iv.unref) iv.unref()
}

function init() {
  if (S.inited) return
  S.inited = true
  argvCheck()
  debuggerCheck()
  captureRefs()
  injectionCheck()
  installGuard()
  deriveKey()
  startBackground()
}

/** 入口：每个被加密的模块文件里只剩一行 require(加载器)(module, __filename, 编号) */
module.exports = function shieldLoad(mod, filename, id) {
  init()
  // 已判定阻断（正在等待弹窗退出）：不再执行任何业务代码
  if (dying) return
  const code = decrypt(id)
  if (!code) return
  mod._compile(code, filename)
}
