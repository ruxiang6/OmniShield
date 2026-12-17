// 交付保护（商业版发布引擎）：闭源核心模块与核心 C 源码在发布的引擎里只有密文（<文件>.sealed），由原生守护模块
// （core/native-guard/<平台>/slbguard.node，闭源、经自家 LLVM 混淆）解密——验授权签名、期限、绑定机器，密钥由授权里的引擎密钥与
// 引擎全部代码文件的摘要、守护模块自身的摘要共同派生：改动引擎任何代码文件或守护模块，密钥就对不上。JS 侧拿不到密钥。
//   · 闭源模块：保护时已转成 CommonJS，这里用本文件加载时取得的 vm.compileFunction 直接执行（不经 ESM 加载器，加载钩子看不到源码）；
//     模块内部的暗检（__slb.check）随机重算引擎文件摘要、重查调试状态；解密出的代码带授权号水印；
//   · C 源码：加固时解密到本进程私有的临时目录（700），进程结束 / 被中断即删除；
//   · 被调试、带 --inspect / --require / --import / --loader 等启动参数（含 NODE_OPTIONS）时守护模块拒绝解密。
// 开发仓库 / 开源版没有 core/sealed.keys：不做任何处理，直接用明文文件。
import { compileFunction as compileFunction0 } from 'vm'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'fs'
import { createRequire } from 'module'
import { tmpdir } from 'os'
import { basename, dirname, join, relative, resolve, sep } from 'path'
import { fileURLToPath, pathToFileURL } from 'url'

// 本文件加载时就取下函数引用（之后被改动的 vm.compileFunction 影响不到这里）
const compileFunction = compileFunction0
const ROOT = realpathSync(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
// 相对引擎根目录的路径：两边都按真实路径算（macOS 的 /tmp → /private/tmp 这类符号链接，模块 URL 是解析后的真实路径）
const real = (p) => {
  try {
    return join(realpathSync(dirname(p)), basename(p))
  } catch {
    return p
  }
}
const rel = (p) => relative(ROOT, real(p)).split(sep).join('/')
export const PROTECTED = existsSync(join(ROOT, 'core', 'sealed.keys'))
const PLAT = `${process.platform}-${process.arch}`
const req = createRequire(import.meta.url)

let native = null
let keyError = ''
/** 原生守护模块（发布引擎才有）；没有本平台的模块返回 null */
export function nativeGuard() {
  if (!PROTECTED) return null
  if (native) return native
  const f = join(ROOT, 'core', 'native-guard', PLAT, 'slbguard.node')
  if (!existsSync(f)) {
    keyError = `发布引擎不含本平台（${PLAT}）的原生守护模块`
    return null
  }
  try {
    native = req(f)
  } catch (e) {
    keyError = `原生守护模块加载失败（${e.message}）：请重新安装发布的引擎 / 插件`
  }
  return native
}

let licMod = null
let leaseTok = ''
let leaseErr = ''
export async function init() {
  if (licMod) return
  licMod = await import('./license.mjs')
  // 在线租约授权：先确保有有效租约（需要时自动续租）
  try {
    const f = licMod.findLicense()
    const p = f && licMod.parseLicense(f.token)
    if (p && p.ok && p.lic.lease && PROTECTED) leaseTok = await (await import('./lease.mjs')).ensureLease(f.token, p.lic, licMod.machineId(), licMod.PUBKEY_DER)
  } catch (e) {
    leaseErr = e.message.replace(/^商业授权：/, '')
  }
}
let analysis = null
/** JS 侧也查一遍检查器（inspector 在运行中被打开的情况） */
function inspecting() {
  if (analysis === null) {
    try {
      analysis = !!req('inspector').url()
    } catch {
      analysis = false
    }
  }
  return analysis
}
/** 解密一个 .sealed 文件；失败返回 null（原因见 sealedError） */
function open(file) {
  const n = nativeGuard()
  if (!n) return null
  if (inspecting()) {
    keyError = '检测到调试检查器（--inspect）：发布引擎不在被调试的进程里运行'
    return null
  }
  const f = licMod && licMod.findLicense()
  if (!f) {
    keyError = '没有商业授权'
    return null
  }
  if (leaseErr) {
    keyError = leaseErr
    return null
  }
  try {
    return n.open(String(f.token).replace(/\s+/g, '') + (leaseTok ? `~${leaseTok}` : ''), rel(file))
  } catch (e) {
    keyError = e.message
    return null
  }
}

/** 发布引擎能否解密闭源实现：加固 / 编译器级混淆开始前调用，不能就抛错（不静默降级为开源版能力） */
export async function sealedReady() {
  if (!PROTECTED) return
  await init()
  if (!open(join(ROOT, 'core', 'sealed.check'))) throw new Error(`商业授权：本引擎的核心实现已加密，无法解密——${keyError}`)
  // 之后生成的构建号带授权水印
  ;(await import('./build-record.mjs')).setWatermark(wmTag)
}
export const sealedError = () => keyError

// 闭源模块（CommonJS 形式的明文，只在内存里）：按模块缓存
const loading = new Map()
/** 闭源模块桩调用：解密并执行真实实现；授权 / 守护模块不可用返回 null（桩退回开源版占位实现）；密钥对但这个模块解不开 → 抛错 */
export function loadSealed(stubUrl) {
  if (!PROTECTED) return Promise.resolve(null)
  const file = fileURLToPath(stubUrl)
  if (!loading.has(file)) loading.set(file, load(file))
  return loading.get(file)
}
async function load(file) {
  await init()
  const code = open(file)
  if (!code) {
    if (open(join(ROOT, 'core', 'sealed.check'))) throw new Error(`商业授权：引擎文件 ${rel(file)}.sealed 损坏或被替换，请重新安装发布的引擎 / 插件`)
    return null
  }
  const src = code.toString('utf8')
  const url = pathToFileURL(file).href
  // 依赖：相对路径的先加载好（闭源的走本加载器，开源的 import），内置模块用 require
  const deps = new Map()
  for (const m of src.matchAll(/require\((["'])(\.{1,2}\/[^"']+)\1\)/g)) {
    const spec = m[2]
    if (deps.has(spec)) continue
    const abs = fileURLToPath(new URL(spec, url))
    deps.set(spec, existsSync(`${abs}.sealed`) ? await loadSealed(pathToFileURL(abs).href) : await import(pathToFileURL(abs).href))
  }
  const local = createRequire(file)
  const module = { exports: {} }
  const fn = compileFunction(src, ['exports', 'require', 'module', '__filename', '__dirname', '__slbUrl', '__slb'], { filename: `slb:${rel(file)}` })
  fn(module.exports, (s) => (deps.has(s) ? deps.get(s) : local(s)), module, file, dirname(file), url, nativeGuard())
  return module.exports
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
function sealedC(file) {
  if (!licMod) throw new Error('商业授权：引擎未初始化（缺少 sealedReady 调用）')
  const b = open(file)
  if (!b) throw new Error(`商业授权：本引擎的核心实现已加密，无法解密——${keyError}`)
  return b
}
/** C 源码路径（交给 clang -c / #include）：明文存在就原样返回，否则解密到临时目录；相对 #include 改成引擎里的绝对路径 */
export function cPath(file) {
  if (existsSync(file) || !existsSync(`${file}.sealed`)) return file
  if (cache.has(file)) return cache.get(file)
  const text = sealedC(file)
    .toString('utf8')
    .replace(/#include\s+"([^"]+)"/g, (m, inc) => {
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
  return sealedC(file).toString('utf8')
}

/** 构建号水印：发布引擎里返回 4 位十六进制标记（与授权号相关，厂商可据此追溯加固包来自哪份授权）；其他情况返回 null */
export function wmTag(text) {
  const n = PROTECTED && licMod && nativeGuard()
  if (!n) return null
  try {
    return n.wm(text)
  } catch {
    return null
  }
}
