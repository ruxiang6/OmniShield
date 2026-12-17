// 交付保护（商业版发布引擎）：闭源核心模块与核心 C 源码在发布的引擎里只有密文（<文件>.sealed），
// 解密密钥 = HKDF(商业授权里的引擎密钥 ck[KID], 授权校验相关文件的摘要)：
//   · 没有有效授权（或授权里没有引擎密钥）→ 拿不到密钥，闭源实现无法还原（只拿到引擎包等于只拿到开源版）；
//   · 改动授权校验相关文件（GUARD 列表）以绕过授权 → 摘要变了，派生出的密钥不对，GCM 校验失败，闭源实现同样无法还原。
// 闭源模块在内存里解密后以 data: URL 加载（不落盘）；C 源码在加固时解密到本进程私有的临时目录（权限 700，进程退出即删）交给 clang。
// 开发仓库 / 开源版里 GUARD 为 null：不做任何处理，直接用明文文件。
// 本文件由 scripts/protect-engine.mjs 在生成发布引擎时填入 KID / GUARD，并与其他授权相关文件一起混淆。
import { createDecipheriv, createHash, hkdfSync } from 'crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join, relative, resolve, sep } from 'path'
import { fileURLToPath, pathToFileURL } from 'url'

const KID = null /*@KID*/
const GUARD = null /*@GUARD*/
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const rel = (p) => relative(ROOT, p).split(sep).join('/')
export const PROTECTED = Array.isArray(GUARD)

let keyCache
let keyError = ''
/** 解密密钥（失败返回 null，原因见 sealedError()） */
function engineKey() {
  if (keyCache !== undefined) return keyCache
  keyCache = null
  try {
    const { findLicense, parseLicense } = awaitLicense()
    const f = findLicense()
    if (!f) return ((keyError = '没有商业授权'), null)
    const p = parseLicense(f.token)
    if (!p.ok) return ((keyError = p.reason), null)
    const ck = p.lic.ck && p.lic.ck[KID]
    if (!ck) return ((keyError = `授权文件里没有本版本引擎的密钥（${KID}）：请联系供应商换发授权`), null)
    const h = createHash('sha256')
    for (const g of GUARD) {
      const b = existsSync(join(ROOT, g)) ? readFileSync(join(ROOT, g)) : Buffer.alloc(0)
      h.update(g).update('\0').update(createHash('sha256').update(b).digest())
    }
    keyCache = Buffer.from(hkdfSync('sha256', Buffer.from(ck, 'base64url'), h.digest(), `slb-engine|${KID}`, 32))
  } catch (e) {
    keyError = e.message
  }
  return keyCache
}
// license.mjs 是同步可用的 ESM（引擎启动时已加载）：用 createRequire 不行（ESM），这里在首次调用前由 init() 注入
let licMod = null
const awaitLicense = () => {
  if (!licMod) throw new Error('授权模块未加载')
  return licMod
}
export async function init() {
  if (!licMod) licMod = await import('./license.mjs')
}

/** 解密一个 .sealed 文件；失败返回 null */
function open(file) {
  const key = engineKey()
  if (!key) return null
  try {
    const b = readFileSync(`${file}.sealed`)
    if (b.subarray(0, 5).toString() !== 'SLBS1') throw new Error('格式')
    const d = createDecipheriv('aes-256-gcm', key, b.subarray(5, 17))
    d.setAAD(Buffer.from(rel(file)))
    d.setAuthTag(b.subarray(17, 33))
    return Buffer.concat([d.update(b.subarray(33)), d.final()])
  } catch {
    keyError = '引擎文件被改动或授权里的引擎密钥不对（解密校验失败）：请重新安装发布的引擎 / 插件'
    return null
  }
}

/** 发布引擎能否解密闭源实现：加固 / 编译器级混淆开始前调用，不能就抛错（不静默降级为开源版能力） */
export async function sealedReady() {
  if (!PROTECTED) return
  await init()
  if (!open(join(ROOT, 'core', 'sealed.check'))) throw new Error(`商业授权：本引擎的核心实现已加密，无法解密——${keyError}`)
}
export const sealedError = () => keyError

/** 闭源模块桩调用：解密并加载真实实现；失败返回 null（桩退回开源版占位实现） */
export async function loadSealed(stubUrl) {
  if (!PROTECTED) return null
  await init()
  const file = fileURLToPath(stubUrl)
  const code = open(file)
  if (!code) {
    // 密钥本身是对的（校验块能解开）却解不开这个模块：密文被换 / 损坏——直接报错，不退回开源版占位实现
    if (engineKey() && open(join(ROOT, 'core', 'sealed.check'))) throw new Error(`商业授权：引擎文件 ${rel(file)}.sealed 损坏或被替换，请重新安装发布的引擎 / 插件`)
    return null
  }
  const base = pathToFileURL(file).href
  const src = code
    .toString('utf8')
    .replace(/import\.meta\.url/g, JSON.stringify(base))
    .replace(/(\bfrom\s*|\bimport\s*\(\s*|\bimport\s+)(['"])(\.{1,2}\/[^'"]+)\2/g, (m, a, q, spec) => `${a}${q}${new URL(spec, base).href}${q}`)
  return import(`data:text/javascript;base64,${Buffer.from(src).toString('base64')}`)
}

// C 源码：开发仓库 / 开源版直接用原文件；发布引擎里解密到私有临时目录
let tmp = null
const cache = new Map()
function plainDir() {
  if (!tmp) {
    tmp = mkdtempSync(join(tmpdir(), 'slbc-'))
    const clean = () => rmSync(tmp, { recursive: true, force: true })
    process.on('exit', clean)
    // 被中断（Ctrl+C / CI 取消任务）时也删掉解密出的 C 源码
    for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.once(sig, () => (clean(), process.exit(130)))
  }
  return tmp
}
/** C 源码路径（交给 clang -c / #include）：明文存在就原样返回，否则解密到临时目录；相对 #include 改成引擎里的绝对路径 */
export function cPath(file) {
  if (existsSync(file) || !existsSync(`${file}.sealed`)) return file
  if (cache.has(file)) return cache.get(file)
  if (!licMod) throw new Error('商业授权：引擎未初始化（缺少 sealedReady 调用）')
  const b = open(file)
  if (!b) throw new Error(`商业授权：本引擎的核心实现已加密，无法解密——${keyError}`)
  const text = b.toString('utf8').replace(/#include\s+"([^"]+)"/g, (m, inc) => {
    const abs = resolve(dirname(file), inc)
    return existsSync(abs) ? `#include ${JSON.stringify(abs)}` : existsSync(`${abs}.sealed`) ? `#include ${JSON.stringify(cPath(abs))}` : m
  })
  const out = join(plainDir(), rel(file).replace(/\//g, '_'))
  mkdirSync(dirname(out), { recursive: true, mode: 0o700 })
  writeFileSync(out, text, { mode: 0o600 })
  cache.set(file, out)
  return out
}
/** C 源码文本（原样，#include 不改：调用方自己把相关文件写进编译目录） */
export function cText(file) {
  if (existsSync(file) || !existsSync(`${file}.sealed`)) return readFileSync(file, 'utf8')
  if (!licMod) throw new Error('商业授权：引擎未初始化（缺少 sealedReady 调用）')
  const b = open(file)
  if (!b) throw new Error(`商业授权：本引擎的核心实现已加密，无法解密——${keyError}`)
  return b.toString('utf8')
}
