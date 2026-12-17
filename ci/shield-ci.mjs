#!/usr/bin/env node
// SLB-Shield CI 客户端（单文件、零依赖，Node 18+）：流水线把构建产物交给加固服务器加固，取回加固包与报告。
//   下载：curl -fsSL -H "Authorization: Bearer $SHIELD_TOKEN" "$SHIELD_SERVER/api/admin/ci-client" -o shield-ci.mjs
//
//   node shield-ci.mjs status                                   检查服务器连通、令牌、授权
//   node shield-ci.mjs harden <安装包 | 目录> [选项]            上传 → 加固 → 下载加固包与报告；失败退出码非 0
//   node shield-ci.mjs plugin <android|harmony|xcode> [--out 插件.zip] [--install <工程目录>]
//                                                                下载构建插件包；--install 直接接入工程（CI 里现场接入，不用把引擎提交进仓库）
//   node shield-ci.mjs engine [--out 目录]                     下载加固引擎（CI 本地加固）：之后在该目录 npm install --omit=dev，
//                                                                node <目录>/shield.mjs harden …，授权用环境变量 SHIELD_LICENSE
//
// 连接：环境变量 SHIELD_SERVER（如 https://shield.example.com）、SHIELD_TOKEN（CI 令牌，管理页「CI 令牌」里新建；也可用管理员令牌）
//       内网自签名证书：NODE_EXTRA_CA_CERTS=/path/ca.pem（Node 自带的方式）
// harden 选项：
//   --target android|ios|harmony|web|desktop   加固方向（输入不属于该方向时报错，防误加固）
//   --preset standard|strict                    策略预设（默认 standard）
//   --out <文件或目录>                           加固包保存位置（默认当前目录，用服务器给的文件名）
//   --report <目录>                             报告保存目录（默认与加固包同目录：<加固包名>.report.json / .html）
//   --channels a,b,c                            安卓多渠道（产出 zip：主包 + 各渠道包）
//   --vmp 类名,类名#方法,包名.*                 安卓代码虚拟化范围
//   --native-obf all|key|off [--key-funcs f1,f2] 原生代码编译器级混淆
//   安卓签名：--ks <keystore> --ks-alias <别名>，口令用环境变量 SHIELD_KS_PASS / SHIELD_KEY_PASS（不要写在命令行里）
//   鸿蒙签名：--p12 <p12> --cert <cer> --profile <p7b> --key-alias <别名>，口令 SHIELD_P12_PASS / SHIELD_KEY_PASS
//   鸿蒙改包：--pkg-abc（abc 混淆）、--so-vmp 函数名,…（SO 虚拟化）——默认关闭，有上架审核风险，见使用手册
//   iOS：--identity "Apple Distribution: …"（服务器为 Mac 时重签名）
//   --timeout <秒>（默认 3600）、--quiet（不输出加固日志）
// 退出码：0 成功；1 加固失败（日志末尾有原因）；2 参数 / 连接 / 权限问题；3 超时
// 签名材料只用于本次任务：任务结束后服务器删除（cleanup=1），口令走请求头、不进访问日志。
import { createReadStream, existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync, appendFileSync } from 'fs'
import { basename, dirname, join, relative, resolve, sep } from 'path'
import { tmpdir } from 'os'
import { spawnSync } from 'child_process'
import { deflateRawSync, inflateRawSync } from 'zlib'
import http from 'http'
import https from 'https'

const argv = process.argv.slice(2)
const cmd = argv[0]
const pos = []
const opts = {}
for (let i = 1; i < argv.length; i++) {
  const a = argv[i]
  if (a.startsWith('--')) {
    const k = a.slice(2)
    if (argv[i + 1] !== undefined && !argv[i + 1].startsWith('--')) opts[k] = argv[++i]
    else opts[k] = true
  } else pos.push(a)
}
const SERVER = String(opts.server || process.env.SHIELD_SERVER || '').replace(/\/+$/, '')
const TOKEN = String(opts.token || process.env.SHIELD_TOKEN || '')
const die = (msg, code = 2) => {
  console.error(`✖ ${msg}`)
  process.exit(code)
}
const say = (m) => console.log(m)

/** HTTP 请求：body 为 Buffer / 文件路径（流式上传）/ 无；返回 { status, headers, body: Buffer } */
function request(method, path, { body, file, headers = {}, timeout = 120000 } = {}) {
  return new Promise((ok, fail) => {
    const u = new URL(SERVER + path)
    const mod = u.protocol === 'https:' ? https : http
    const h = { authorization: `Bearer ${TOKEN}`, ...headers }
    if (file) h['content-length'] = statSync(file).size
    else if (body) h['content-length'] = body.length
    const req = mod.request(u, { method, headers: h, timeout }, (res) => {
      const chunks = []
      res.on('data', (c) => chunks.push(c))
      res.on('end', () => ok({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }))
      res.on('error', fail)
    })
    req.on('timeout', () => req.destroy(new Error('请求超时')))
    req.on('error', fail)
    if (file) createReadStream(file).pipe(req)
    else req.end(body)
  })
}
/** 带重试（网络抖动 / 服务器重启）：只用于幂等请求 */
async function get(path, tries = 5) {
  let last
  for (let i = 0; i < tries; i++) {
    try {
      const r = await request('GET', path)
      if (r.status < 500) return r
      last = new Error(`HTTP ${r.status}`)
    } catch (e) {
      last = e
    }
    await new Promise((r) => setTimeout(r, 2000 * (i + 1)))
  }
  throw last
}
const json = (r) => {
  try {
    return JSON.parse(r.body.toString('utf8'))
  } catch {
    return {}
  }
}
const httpErr = (r, what) => {
  const e = json(r).error || r.body.toString('utf8').slice(0, 200)
  if (r.status === 401) return `${what}：令牌无效（SHIELD_TOKEN）`
  if (r.status === 403) return `${what}：没有权限——${e}`
  return `${what}：HTTP ${r.status} ${e}`
}

// ── zip（零依赖：目录打包上传、插件包解压）──────────────────────
const CRC = (() => {
  const t = new Uint32Array(256)
  for (let n = 0; n < 256; n++) {
    let c = n
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
    t[n] = c >>> 0
  }
  return t
})()
const crc32 = (b) => {
  let c = 0xffffffff
  for (let i = 0; i < b.length; i++) c = CRC[(c ^ b[i]) & 0xff] ^ (c >>> 8)
  return (c ^ 0xffffffff) >>> 0
}
const SKIP_DIRS = new Set(['.git', 'node_modules', 'oh_modules', '.gradle', '.idea', '.hvigor', 'build', 'DerivedData', '.DS_Store'])
function zipDir(dir, out) {
  const files = []
  const walk = (d) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      if (SKIP_DIRS.has(e.name)) continue
      const p = join(d, e.name)
      if (e.isSymbolicLink()) continue
      if (e.isDirectory()) walk(p)
      else files.push(p)
    }
  }
  walk(dir)
  const root = basename(dir)
  const parts = []
  const central = []
  let off = 0
  for (const f of files) {
    const name = Buffer.from(`${root}/${relative(dir, f).split(sep).join('/')}`, 'utf8')
    const raw = readFileSync(f)
    const comp = deflateRawSync(raw, { level: 6 })
    const crc = crc32(raw)
    const lh = Buffer.alloc(30)
    lh.writeUInt32LE(0x04034b50, 0)
    lh.writeUInt16LE(20, 4)
    lh.writeUInt16LE(0x0800, 6) // UTF-8 文件名
    lh.writeUInt16LE(8, 8)
    lh.writeUInt32LE(crc, 14)
    lh.writeUInt32LE(comp.length, 18)
    lh.writeUInt32LE(raw.length, 22)
    lh.writeUInt16LE(name.length, 26)
    parts.push(lh, name, comp)
    const ch = Buffer.alloc(46)
    ch.writeUInt32LE(0x02014b50, 0)
    ch.writeUInt16LE(20, 4)
    ch.writeUInt16LE(20, 6)
    ch.writeUInt16LE(0x0800, 8)
    ch.writeUInt16LE(8, 10)
    ch.writeUInt32LE(crc, 16)
    ch.writeUInt32LE(comp.length, 20)
    ch.writeUInt32LE(raw.length, 24)
    ch.writeUInt16LE(name.length, 28)
    ch.writeUInt32LE(off, 42)
    central.push(ch, name)
    off += 30 + name.length + comp.length
  }
  const cd = Buffer.concat(central)
  const end = Buffer.alloc(22)
  end.writeUInt32LE(0x06054b50, 0)
  end.writeUInt16LE(files.length, 8)
  end.writeUInt16LE(files.length, 10)
  end.writeUInt32LE(cd.length, 12)
  end.writeUInt32LE(off, 16)
  if (off > 0xfffffffe || files.length > 0xfffe) die('目录太大（超过 4 GB 或 65535 个文件），请先自行打包为安装包或精简后再上传')
  writeFileSync(out, Buffer.concat([...parts, cd, end]))
  return files.length
}
function unzip(buf, dest) {
  let e = buf.length - 22
  while (e >= 0 && buf.readUInt32LE(e) !== 0x06054b50) e--
  if (e < 0) die('插件包不是有效的 zip')
  const n = buf.readUInt16LE(e + 10)
  let p = buf.readUInt32LE(e + 16)
  for (let i = 0; i < n; i++) {
    const method = buf.readUInt16LE(p + 10)
    const csize = buf.readUInt32LE(p + 20)
    const nlen = buf.readUInt16LE(p + 28)
    const xlen = buf.readUInt16LE(p + 30)
    const clen = buf.readUInt16LE(p + 32)
    const lho = buf.readUInt32LE(p + 42)
    const name = buf.subarray(p + 46, p + 46 + nlen).toString('utf8')
    p += 46 + nlen + xlen + clen
    if (name.endsWith('/') || name.split('/').includes('..') || name.startsWith('/')) continue
    const ds = lho + 30 + buf.readUInt16LE(lho + 26) + buf.readUInt16LE(lho + 28)
    const data = buf.subarray(ds, ds + csize)
    const out = join(dest, ...name.split('/'))
    mkdirSync(dirname(out), { recursive: true })
    writeFileSync(out, method === 8 ? inflateRawSync(data) : data)
  }
}

// ── 命令 ──────────────────────────────────────────────
if (!cmd || cmd === 'help' || cmd === '--help') {
  say(readFileSync(new URL(import.meta.url), 'utf8').split('\n').filter((l) => l.startsWith('//')).map((l) => l.slice(3)).join('\n'))
  process.exit(cmd ? 0 : 2)
}
if (!SERVER) die('没有设置加固服务器地址：环境变量 SHIELD_SERVER（如 https://shield.example.com）')
if (!TOKEN) die('没有设置令牌：环境变量 SHIELD_TOKEN（管理页「CI 令牌」里新建）')

if (cmd === 'status') {
  const r = await get('/api/admin/license').catch((e) => die(`连不上 ${SERVER}：${e.message}`))
  if (r.status !== 200) die(httpErr(r, '查看授权'))
  const l = json(r)
  if (l.edition !== 'commercial') say(`✔ 已连接 ${SERVER}（开源版，无授权要求）`)
  else if (!l.ok) die(`服务器授权无效：${l.reason}`)
  else say(`✔ 已连接 ${SERVER}：授权 ${l.customer}，到期 ${new Date(l.expires).toISOString().slice(0, 10)}（剩 ${l.daysLeft} 天），${l.server ? '含' : '不含'}服务器部署${l.serverNeeded && !l.server ? '——服务器任务会失败，请联系供应商' : ''}`)
  process.exit(l.serverNeeded && l.edition === 'commercial' && !l.server ? 1 : 0)
}

if (cmd === 'plugin') {
  const kind = { android: 'android-plugin', harmony: 'hvigor-plugin', hvigor: 'hvigor-plugin', xcode: 'xcode-plugin', ios: 'xcode-plugin' }[pos[0]]
  if (!kind) die('用法：node shield-ci.mjs plugin <android|harmony|xcode> [--out 插件.zip] [--install <工程目录>]')
  const r = await get(`/api/admin/${kind}`).catch((e) => die(`连不上 ${SERVER}：${e.message}`))
  if (r.status !== 200) die(httpErr(r, '下载插件'))
  const out = resolve(typeof opts.out === 'string' ? opts.out : `${kind}.zip`)
  mkdirSync(dirname(out), { recursive: true })
  writeFileSync(out, r.body)
  say(`✔ 插件包 → ${out}（${(r.body.length / 1048576).toFixed(1)} MB）`)
  if (typeof opts.install === 'string') {
    const tmp = join(tmpdir(), `shield-plugin-${process.pid}`)
    unzip(r.body, tmp)
    const find = (d) => {
      if (existsSync(join(d, 'install.mjs'))) return d
      for (const e of readdirSync(d, { withFileTypes: true })) if (e.isDirectory()) {
        const x = find(join(d, e.name))
        if (x) return x
      }
      return null
    }
    const home = find(tmp)
    if (!home) die('插件包里没有 install.mjs')
    const s = spawnSync(process.execPath, [join(home, 'install.mjs'), resolve(opts.install)], { stdio: 'inherit' })
    process.exit(s.status ?? 1)
  }
  process.exit(0)
}

if (cmd === 'engine') {
  const r = await get('/api/admin/engine').catch((e) => die(`连不上 ${SERVER}：${e.message}`))
  if (r.status !== 200) die(httpErr(r, '下载引擎'))
  const dest = resolve(typeof opts.out === 'string' ? opts.out : 'slbshield-engine')
  unzip(r.body, dest)
  if (!existsSync(join(dest, 'shield.mjs'))) die('引擎包里没有 shield.mjs')
  say(`✔ 加固引擎 → ${dest}（${(r.body.length / 1048576).toFixed(1)} MB）\n  下一步：cd ${relative(process.cwd(), dest) || '.'} && npm install --omit=dev；加固：node ${join(relative(process.cwd(), dest) || '.', 'shield.mjs')} harden <输入> --out <输出>`)
  process.exit(0)
}

if (cmd !== 'harden') die(`未知命令 ${cmd}（status / harden / plugin / engine）`)
// 输入支持文件名通配（如 app-release*.apk：签名包 / 未签名包文件名不同）；匹配多个时报错，避免传错包
let input = pos[0] && resolve(pos[0])
if (input && !existsSync(input) && /[*?]/.test(basename(input)) && existsSync(dirname(input))) {
  const re = new RegExp(`^${basename(input).replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')}$`)
  const m = readdirSync(dirname(input)).filter((f) => re.test(f))
  if (m.length > 1) die(`${pos[0]} 匹配到多个文件：${m.join('、')}`)
  if (m.length === 1) input = join(dirname(input), m[0])
}
if (!input || !existsSync(input)) die(`找不到要加固的文件或目录：${pos[0] || '（未指定）'}`)
const T0 = Date.now()
let upload = input
let name = basename(input)
if (statSync(input).isDirectory()) {
  upload = join(tmpdir(), `shield-ci-${process.pid}.zip`)
  const n = zipDir(input, upload)
  name = `${basename(input)}.zip`
  say(`· 目录已打包：${n} 个文件，${(statSync(upload).size / 1048576).toFixed(1)} MB`)
}
// 签名材料先上传，拿到引用号
const params = {}
const up = async (k, f) => {
  if (!existsSync(resolve(f))) die(`找不到 ${k} 文件：${f}`)
  const r = await request('POST', `/api/admin/uploads?name=${encodeURIComponent(basename(f))}`, { file: resolve(f), headers: { 'content-type': 'application/octet-stream' } })
  if (r.status !== 200) die(httpErr(r, `上传 ${k}`))
  params[k] = json(r).ref
}
for (const k of ['ks', 'p12', 'cert', 'profile']) if (typeof opts[k] === 'string') await up(k, opts[k])
const env = process.env
const set = (k, v) => {
  if (v !== undefined && v !== true && v !== '') params[k] = String(v)
}
set('target', opts.target)
set('preset', opts.preset)
set('channels', opts.channels)
set('vmp', opts.vmp)
set('nativeObf', opts['native-obf'])
set('keyFuncs', opts['key-funcs'])
set('identity', opts.identity)
set('soVmp', opts['so-vmp'])
if (opts['pkg-abc']) params.pkgAbc = '1'
if (params.ks) {
  set('ksAlias', opts['ks-alias'])
  set('ksPass', env.SHIELD_KS_PASS)
  set('keyPass', env.SHIELD_KEY_PASS || env.SHIELD_KS_PASS)
}
if (params.p12) {
  set('keyAlias', opts['key-alias'])
  set('p12Pass', env.SHIELD_P12_PASS)
  set('hKeyPass', env.SHIELD_KEY_PASS || env.SHIELD_P12_PASS)
}
if (Object.keys(params).some((k) => ['ks', 'p12', 'cert', 'profile'].includes(k))) params.cleanup = '1'
const headers = { 'content-type': 'application/octet-stream' }
for (const [k, v] of Object.entries(params)) headers[`x-shield-${k.toLowerCase()}`] = encodeURIComponent(v)
say(`· 上传 ${name}（${(statSync(upload).size / 1048576).toFixed(1)} MB）→ ${SERVER}`)
const r0 = await request('POST', `/api/admin/jobs/auto?name=${encodeURIComponent(name)}`, { file: upload, headers, timeout: 30 * 60000 }).catch((e) => die(`上传失败：${e.message}`))
if (r0.status !== 200) die(httpErr(r0, '提交加固任务'))
const { id, error } = json(r0)
if (!id) die(`提交加固任务失败：${error || r0.body.toString('utf8').slice(0, 200)}`)
if (error) die(`加固任务被拒绝：${error}`, 1)
say(`· 加固任务 ${id}`)
// 等待，边等边输出日志增量
const timeout = (+opts.timeout || 3600) * 1000
let printed = 0
let job = {}
const flushLog = async () => {
  const l = await get(`/api/admin/jobs/${id}/log`).catch(() => null)
  if (!l || l.status !== 200) return ''
  const t = l.body.toString('utf8')
  if (!opts.quiet && t.length > printed) process.stdout.write(t.slice(printed))
  printed = Math.max(printed, t.length)
  return t
}
while (true) {
  await new Promise((r) => setTimeout(r, 3000))
  const r = await get(`/api/admin/jobs/${id}`).catch((e) => die(`查询任务失败：${e.message}`))
  if (r.status !== 200) die(httpErr(r, '查询任务'))
  job = json(r)
  await flushLog()
  if (job.state !== 'running') break
  if (Date.now() - T0 > timeout) die(`等待超过 ${timeout / 1000} 秒，任务 ${id} 仍在运行（服务器上可继续查看）`, 3)
}
if (job.state !== 'done') {
  const t = await flushLog()
  if (opts.quiet) console.error(t.split('\n').slice(-30).join('\n'))
  die(`加固失败（任务 ${id}，状态 ${job.state}）${job.error ? `：${job.error}` : ''}`, 1)
}
// 下载加固包
const res = await get(`/api/admin/jobs/${id}/result`)
if (res.status !== 200) die(httpErr(res, '下载加固包'), 1)
const fname = decodeURIComponent((/filename\*=UTF-8''([^;]+)/.exec(res.headers['content-disposition'] || '') || [])[1] || job.result || `${id}.bin`)
let out = typeof opts.out === 'string' ? resolve(opts.out) : resolve(fname)
if ((typeof opts.out === 'string' && /[\\/]$/.test(opts.out)) || (existsSync(out) && statSync(out).isDirectory())) out = join(out, fname)
mkdirSync(dirname(out), { recursive: true })
writeFileSync(out, res.body)
say(`✔ 加固包 → ${out}（${(res.body.length / 1048576).toFixed(1)} MB）`)
// 报告
const rdir = typeof opts.report === 'string' ? resolve(opts.report) : dirname(out)
const base = join(rdir, `${basename(out)}.report`)
const rj = await get(`/api/admin/jobs/${id}/report`).catch(() => null)
let rep = null
if (rj && rj.status === 200) {
  mkdirSync(rdir, { recursive: true })
  writeFileSync(`${base}.json`, rj.body)
  const rh = await get(`/api/admin/jobs/${id}/report?format=html`).catch(() => null)
  if (rh && rh.status === 200) writeFileSync(`${base}.html`, rh.body)
  rep = json(rj)
  say(`✔ 报告 → ${base}.json / .html：${rep.ok ? '通过' : '有错误'}，错误 ${rep.errors || 0}、警告 ${rep.warns || 0}`)
  for (const f of (rep.findings || []).filter((x) => x.level === 'warn' || x.level === 'error').slice(0, 20)) say(`  ${f.level === 'error' ? '✖' : '!'} ${f.msg}`)
}
// GitHub Actions 任务摘要
if (env.GITHUB_STEP_SUMMARY) {
  try {
    appendFileSync(env.GITHUB_STEP_SUMMARY, `### SLB-Shield 加固\n\n| 项 | 结果 |\n|---|---|\n| 输入 | ${name} |\n| 加固包 | ${basename(out)} |\n| 任务 | ${id} |\n| 报告 | ${rep ? `${rep.ok ? '通过' : '有错误'}，错误 ${rep.errors || 0}、警告 ${rep.warns || 0}` : '无'} |\n| 耗时 | ${Math.round((Date.now() - T0) / 1000)} 秒 |\n`)
  } catch {}
}
process.exit(0)
