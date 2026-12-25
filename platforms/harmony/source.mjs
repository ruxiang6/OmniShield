// 鸿蒙 ArkTS 源码工程加固：复制工程 → 基线编译 → 注入运行时防护 → 逐文件变换 → hvigor 编译（出错自动回滚再编）→ 开启 ArkGuard → 产物复检
// 遵守华为规则：不加壳、不改 .abc、不 hook 系统库、不动态加载代码；只在编译前改写源码（源到源）。
import { writeMaybeSealed } from '../../core/secure-store.mjs'
import { spawnSync, execFileSync } from 'child_process'
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from 'fs'
import { basename, delimiter, dirname, join, relative, resolve } from 'path'
import { tmpdir } from 'os'
import { fileURLToPath } from 'url'
import { createCipheriv, createHash, createHmac } from 'crypto'
import { SHIELD_VERSION, log, rand } from '../../core/util.mjs'
import { writeReport } from '../../core/report.mjs'
import { buildDir, saveBuild, newBuildId } from '../../core/build-record.mjs'
import { arkts, transformArkTS, functionAt } from './transform.mjs'
import { transformFile as transformC, _internal as cInternal } from '../../core/c-obfuscate/transform.mjs'
import { lex as cLex } from '../../core/c-obfuscate/lex.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
import { harmonyGuard } from './guard.mjs'
import { generate as wbGenerate } from '../../core/kits/whitebox/whitebox.mjs'
import { memberRename, applyEdits } from './members.mjs'
import { typeInfo } from './types.mjs'
import { napiProtect } from './napi.mjs'
import { privacyOfHap } from './package.mjs'
import { unzipTo } from '../../core/cli.mjs'

const DEVECO = process.env.DEVECO_HOME || '/Applications/DevEco-Studio.app/Contents'
const SKIP = /(^|\/)(oh_modules|node_modules|build|\.hvigor|\.preview|ohosTest|test|mock)(\/|$)/

function json5(text) {
  // 够用的 JSON5 读取：去注释、去尾逗号、补引号
  const noComments = text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:"'])\/\/.*$/gm, '$1')
  return JSON.parse(noComments.replace(/,(\s*[}\]])/g, '$1').replace(/([{,]\s*)([A-Za-z_$][\w$]*)\s*:/g, '$1"$2":').replace(/'/g, '"'))
}

const WIN = process.platform === 'win32'
// DevEco 自带的 node / ohpm（Windows：tools\\node\\node.exe、ohpm.bat；macOS / Linux：tools/node/bin/node）
const DNODE = WIN ? join(DEVECO, 'tools', 'node', 'node.exe') : join(DEVECO, 'tools', 'node', 'bin', 'node')
const OHPM = join(DEVECO, 'tools', 'ohpm', 'bin', WIN ? 'ohpm.bat' : 'ohpm')
const devEnv = () => ({ ...process.env, DEVECO_SDK_HOME: join(DEVECO, 'sdk'), NODE_HOME: join(DEVECO, 'tools', 'node'), PATH: [dirname(DNODE), dirname(OHPM), process.env.PATH].join(delimiter) })

/** 安装工程依赖（本地 file: 依赖要先链接进 oh_modules，否则 entry 找不到库模块） */
function ohpm(dir) {
  spawnSync(OHPM, ['install', '--all'], { cwd: dir, env: devEnv(), shell: WIN, encoding: 'utf8', maxBuffer: 64 << 20 })
}

/** 工程里的库模块：HAR（type=har）/ HSP（type=shared） */
function libModules(root) {
  const bp = json5(readFileSync(join(root, 'build-profile.json5'), 'utf8'))
  const out = []
  for (const m of bp.modules || []) {
    const dir = join(root, m.srcPath || m.name)
    const mj = join(dir, 'src', 'main', 'module.json5')
    if (!existsSync(mj)) continue
    const t = json5(readFileSync(mj, 'utf8')).module?.type
    if (t === 'har' || t === 'shared') out.push({ name: m.name, dir, type: t })
  }
  return out
}

/** 编译：有 entry 则打 HAP，再为每个 HAR 模块单独打 .har、每个 HSP 模块单独打 .hsp；纯 SDK 工程只打库 */
function buildAll(dir) {
  const r = entryModule(dir) ? hvigor(dir) : { ok: true, errors: [], haps: [], tail: '' }
  if (!r.ok) return r
  const hars = []
  for (const m of libModules(dir).filter((x) => x.type === 'har')) {
    const x = hvigor(dir, 'assembleHar', `${m.name}@default`)
    if (!x.ok) return x
    hars.push(...findFiles(join(m.dir, 'build'), (p) => p.endsWith('.har')))
  }
  // HSP（共享包）：打 HAP 不会产出 .hsp，需单独打包；安装时与 HAP 一起装
  const hsps = []
  for (const m of libModules(dir).filter((x) => x.type === 'shared')) {
    const x = hvigor(dir, 'assembleHsp', `${m.name}@default`)
    if (!x.ok) return x
    hsps.push(...findFiles(join(m.dir, 'build'), (p) => p.endsWith('.hsp') && /\/outputs\//.test(p)))
  }
  return { ...r, hars, hsps }
}

// 构建产品 / 模式：默认 default + release；构建插件按客户本次构建的产品与模式传入（SHIELD_HARMONY_PRODUCT / SHIELD_HARMONY_BUILDMODE）
function hvigor(dir, task = 'assembleHap', module = '') {
  const env = devEnv()
  const r = spawnSync(DNODE, [join(DEVECO, 'tools', 'hvigor', 'bin', 'hvigorw.js'), '--mode', 'module', ...(module ? ['-p', `module=${module}`] : []), '-p', `product=${process.env.SHIELD_HARMONY_PRODUCT || 'default'}`, '-p', `buildMode=${process.env.SHIELD_HARMONY_BUILDMODE || 'release'}`, task, '--no-daemon'], { cwd: dir, env, encoding: 'utf8', maxBuffer: 256 << 20 })
  const out = ((r.stdout || '') + (r.stderr || '')).replace(/\x1b\[[0-9;]*m/g, '')
  const errors = []
  const lines = out.split('\n')
  // 「N ERROR: … Error Message: …（可能多行）… At File: 路径:行:列」按块解析；旧格式「ArkTS:ERROR File: 路径:行:列」逐行解析
  for (const blk of out.split(/^\d+ ERROR: /m).slice(1)) {
    const at = /At File: (\/.+?\.e?ts):(\d+):(\d+)/.exec(blk)
    if (at) errors.push({ file: realpathSync(at[1]), line: +at[2], col: +at[3], msg: (/Error Message: (.*)/.exec(blk) || ['', ''])[1] })
  }
  // 原生模块（CMake + clang）：「路径:行:列: error: 信息」
  for (const m of out.matchAll(/^(\/[^\n:]+?\.(?:c|cc|cpp|cxx|h|hpp)):(\d+):(\d+): (?:fatal )?error: (.*)$/gm)) {
    try {
      errors.push({ file: realpathSync(m[1]), line: +m[2], col: +m[3], msg: m[4] })
    } catch {}
  }
  lines.forEach((l, i) => {
    const m = /ArkTS:ERROR\b.*?File: (\/.+?\.e?ts):(\d+):(\d+)/.exec(l)
    if (m) errors.push({ file: realpathSync(m[1]), line: +m[2], col: +m[3], msg: (lines[i + 1] || '').trim() })
  })
  const ok = /BUILD SUCCESSFUL/.test(out)
  const haps = ok ? findFiles(dir, (p) => p.endsWith('.hap') && p.includes('/build/')) : []
  // LLVM 编译器级混淆（omni-clang）在代码生成阶段出错：错误位置是临时 IR 文件而不是源码，按源码行回退无效，交给调用方整体关闭
  const llvm = !ok && /omni-clang|LLVM ERROR|error in backend|omni-cc-[^\s/]*\/in\.ll/.test(out)
  return { ok, errors, haps, llvm, tail: ok ? '' : lines.filter((l) => /Error Message|ArkTS:ERROR|error:|LLVM ERROR/.test(l)).slice(0, 10).join('\n') || lines.slice(-20).join('\n') }
}

function findFiles(dir, pred, out = []) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name)
    if (e.isDirectory()) {
      if (e.name !== 'oh_modules' && e.name !== 'node_modules' && e.name !== '.hvigor') findFiles(p, pred, out)
    } else if (pred(p)) out.push(p)
  }
  return out
}

/** 找 entry 模块与其 UIAbility 入口文件 */
function entryModule(root) {
  const bp = json5(readFileSync(join(root, 'build-profile.json5'), 'utf8'))
  for (const m of bp.modules || []) {
    const dir = join(root, m.srcPath || m.name)
    const mj = join(dir, 'src', 'main', 'module.json5')
    if (!existsSync(mj)) continue
    const mod = json5(readFileSync(mj, 'utf8')).module
    if (mod.type !== 'entry') continue
    const ab = (mod.abilities || []).find((a) => a.name === mod.mainElement) || (mod.abilities || [])[0]
    const abFile = ab && join(dir, 'src', 'main', ab.srcEntry.replace(/^\.\//, ''))
    return { dir, name: m.name, ability: abFile && existsSync(abFile) ? abFile : null }
  }
  return null
}

/**
 * 证书固定（E-08）：harmony.pins = { "域名": ["服务器公钥 SHA-256（base64，shield pin https://域名 计算）", …] }，
 * 写进 entry 模块 resources/base/profile/network_config.json（系统网络栈对 @ohos.net.http / RCP 生效，公钥不符即拒绝连接）。
 * 风控服务端若配置了 server.pins 也一并固定。已有配置文件时合并 domain-config。
 */
function pinConfig(moduleDir, policy) {
  const H = policy.harmony || {}
  const pins = { ...(H.pins || {}) }
  const su = policy.server?.url
  if (su && /^https:/.test(su) && (policy.server.pins || []).length) {
    const host = new URL(su).hostname
    pins[host] = [...new Set([...(pins[host] || []), ...policy.server.pins.map((x) => String(x).replace(/^sha256\//, ''))])]
  }
  const domains = Object.keys(pins).filter((d) => pins[d]?.length)
  if (!domains.length) return 0
  const f = join(moduleDir, 'src', 'main', 'resources', 'base', 'profile', 'network_config.json')
  let cfg = {}
  if (existsSync(f)) {
    try {
      cfg = json5(readFileSync(f, 'utf8'))
    } catch {
      cfg = {}
    }
  }
  const nsc = (cfg['network-security-config'] ||= {})
  const list = (nsc['domain-config'] ||= [])
  const exp = H.pinExpiration || new Date(Date.now() + 365 * 86400_000).toISOString().slice(0, 10)
  for (const d of domains) {
    const entry = {
      domains: [{ 'include-subdomains': d.startsWith('*.'), name: d.replace(/^\*\./, '') }],
      'pin-set': { expiration: exp, pin: pins[d].map((x) => ({ 'digest-algorithm': 'sha256', digest: String(x).replace(/^sha256\//, '') })) }
    }
    const i = list.findIndex((e) => (e.domains || []).some((x) => x.name === entry.domains[0].name))
    if (i >= 0) list[i] = { ...list[i], 'pin-set': entry['pin-set'] }
    else list.push(entry)
  }
  mkdirSync(dirname(f), { recursive: true })
  writeFileSync(f, JSON.stringify(cfg, null, 2))
  log.ok(`证书固定：${domains.join('、')}（network_config.json，公钥不符即拒绝连接）`)
  return domains.length
}

/** 原生 C/C++ 源码（判断证书文件是否被原生代码直接读取） */
function cfiles0(root) {
  return findFiles(root, (p) => /\/src\/main\/cpp\/.+\.(c|cc|cpp|cxx|h|hpp)$/.test(p) && !SKIP.test(relative(root, p))).map((p) => readFileSync(p, 'utf8')).join('\n')
}

/** rawfile 加密密钥（ArkTS 侧 SlbRaw 与原生侧 slb_rawfile 共用）：配置了签名指纹时绑定「指纹 | 包名」 */
function rawKeys(root, secret, P) {
  const sec = Buffer.from([...secret].map((x, i) => (x ^ (i * 29 + 7)) & 255))
  let ident = ''
  if (P.fingerprint) {
    const app = json5(readFileSync(join(root, 'AppScope', 'app.json5'), 'utf8'))
    ident = `${P.fingerprint}|${app.app.bundleName}`
  }
  const key = createHmac('sha256', sec).update(`raw|${ident}`).digest()
  return { ek: createHmac('sha256', key).update('e').digest(), mk: createHmac('sha256', key).update('m').digest() }
}

/** 界面直接引用（$rawfile）、按文件描述符读（getRawFd / getRawFileDescriptor）的 rawfile：系统直接读取，不能加密 */
function rawUiOrFd(root) {
  const ets = findFiles(root, (p) => /\.(ets|ts)$/.test(p) && /\/src\/main\/ets\//.test(p) && !SKIP.test(relative(root, p))).map((p) => readFileSync(p, 'utf8')).join('\n')
  return new Set([...ets.matchAll(/(?:\$rawfile|getRawFd(?:Sync)?|getRawFileDescriptor(?:Sync)?)\(\s*['"]([^'"]+)['"]/g)].map((m) => m[1]))
}

/**
 * 证书 / 密钥文件加密（C-08）：各模块 resources/rawfile 下的 .cer/.crt/.pem/.der/.p12/.pfx/.bks/.key 加密（文件头 SLBR + nonce + ChaCha20 + HMAC 标签）。
 * 跳过：network_config.json 里引用的（系统网络栈直接读）、原生代码里出现文件名的（NAPI 直接读 rawfile）、harmony.certExclude 列出的
 */
function encryptRawCerts(root, secret, P, csrc) {
  // 证书 / 密钥文件 + 业务代码用 getRawFileContent('名字') 读取的其他 rawfile（配置、数据文件等，C-12）；
  // 界面直接引用（$rawfile）、按文件描述符读（getRawFd / getRawFileDescriptor）的不加密（系统直接读取）
  const ets = findFiles(root, (p) => /\.(ets|ts)$/.test(p) && /\/src\/main\/ets\//.test(p) && !SKIP.test(relative(root, p))).map((p) => readFileSync(p, 'utf8')).join('\n')
  const readByCode = new Set(P.rawEncrypt === false ? [] : [...ets.matchAll(/getRawFileContent(?:Sync)?\(\s*['"]([^'"]+)['"]/g)].map((m) => m[1]))
  const uiOrFd = new Set([...ets.matchAll(/(?:\$rawfile|getRawFd(?:Sync)?|getRawFileDescriptor(?:Sync)?)\(\s*['"]([^'"]+)['"]/g)].map((m) => m[1]))
  const files = findFiles(root, (p) => {
    if (!/\/src\/main\/resources\/rawfile\/.+/.test(p) || SKIP.test(relative(root, p))) return false
    const name = p.slice(p.indexOf('/rawfile/') + 9)
    if (uiOrFd.has(name)) return false
    return /\.(cer|crt|pem|der|p12|pfx|bks|key)$/i.test(p) || readByCode.has(name)
  })
  if (!files.length) return []
  const netRefs = findFiles(root, (p) => /\/src\/main\/resources\/base\/profile\/network_config\.json$/.test(p)).map((p) => readFileSync(p, 'utf8')).join('\n')
  const exclude = (P.certExclude || []).map(String)
  const { ek, mk } = rawKeys(root, secret, P)
  const done = []
  for (const f of files) {
    const name = f.slice(f.indexOf('/rawfile/') + 9)
    const base = basename(name)
    if (exclude.includes(name) || exclude.includes(base) || netRefs.includes(base) || csrc.includes(base)) continue
    const plain = readFileSync(f)
    if (plain.subarray(0, 4).toString() === 'SLBR') continue
    const nonce = rand(12)
    const c = createCipheriv('chacha20', ek, Buffer.concat([Buffer.alloc(4), nonce]))
    const body = Buffer.concat([nonce, c.update(plain), c.final()])
    const tag = createHmac('sha256', mk).update(body).digest().subarray(0, 16)
    writeFileSync(f, Buffer.concat([Buffer.from('SLBR'), body, tag]))
    done.push(name)
  }
  return done
}

/**
 * 原生库防盗用（B-10）+ 符号隐藏（B-09）：每个原生模块（src/main/cpp/CMakeLists.txt）加一个 C++ 文件，库被加载时（构造函数）
 * 用系统接口取当前应用包名（配置了签名指纹则一并比对），与加固时内嵌（掩码保存）的不符即终止——库被拷到别的应用里加载就用不了。
 * 只有一个共享库的模块再加：默认隐藏符号、静态库符号不导出、去符号表（NAPI 模块靠构造函数注册，不需要导出符号）
 */
function nativeBind(root, P) {
  const app = json5(readFileSync(join(root, 'AppScope', 'app.json5'), 'utf8'))
  const bundle = app.app.bundleName
  const out = []
  for (const cm of findFiles(root, (p) => /\/src\/main\/cpp\/CMakeLists\.txt$/.test(p) && !SKIP.test(relative(root, p)))) {
    let txt = readFileSync(cm, 'utf8')
    if (txt.includes('slb_bind.cpp')) continue
    const libs = [...txt.matchAll(/add_library\s*\(\s*([\w.-]+)\s+SHARED/gi)].map((m) => m[1])
    if (!libs.length) continue
    const mask = rand(16)
    const enc = (str) => [...Buffer.from(str)].map((b, i) => b ^ mask[i % 16] ^ ((i * 7) & 255))
    const eb = enc(bundle)
    const arr = (a) => (a.length ? a.join(', ') : '0')
    writeFileSync(join(dirname(cm), 'slb_bind.cpp'), `// SLB-Shield 原生库防盗用（自动生成）：库被加载时核对当前应用的 appId（= 包名_签名公钥）以本应用包名开头
// 用 OH_NativeBundle_GetAppId（API 11+，返回值由调用方释放）；更早的系统上该符号不存在时（弱引用为空）跳过
#include <bundle/native_interface_bundle.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#pragma weak OH_NativeBundle_GetAppId
namespace {
const volatile unsigned char kM[16] = {${[...mask].join(', ')}};
const volatile unsigned char kB[] = {${arr(eb)}};
__attribute__((constructor(101))) void slbBind() {
  if (&OH_NativeBundle_GetAppId == nullptr) return;
  char *id = OH_NativeBundle_GetAppId();
  if (id == nullptr) return;
  const size_t n = ${eb.length};
  unsigned char d = strlen(id) > n && id[n] == '_' ? 0 : 1;
  for (size_t i = 0; i < n && d == 0; i++) d |= (unsigned char)id[i] ^ (unsigned char)(kB[i] ^ kM[i % 16] ^ ((i * 7) & 255));
  free(id);
  if (d != 0) _exit(134);
}
}
`)
    let add = `\n# SLB-Shield：原生库防盗用${libs.length === 1 && P.nativeHide !== false ? ' + 符号隐藏' : ''}\n`
    for (const l of libs) {
      add += `target_sources(${l} PRIVATE slb_bind.cpp)\ntarget_link_libraries(${l} PUBLIC libbundle_ndk.z.so)\n`
      if (libs.length === 1 && P.nativeHide !== false) add += `set_target_properties(${l} PROPERTIES C_VISIBILITY_PRESET hidden CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)\ntarget_link_options(${l} PRIVATE -Wl,--exclude-libs,ALL -s)\n`
    }
    writeFileSync(cm, txt + add)
    out.push(relative(root, dirname(cm)))
  }
  return out
}

/**
 * LLVM 编译器级混淆（BK-041 / 046 / 047 / 048）接入鸿蒙原生模块：各 CMakeLists 里的库目标挂编译器启动器 bin/omni-clang，
 * 仍由 DevEco 自带的 OHOS clang 编译，只是在 IR 层做指令替换 / 基本块分裂 / 虚假控制流 / 控制流间接化后再生成代码。
 * 与源码级变换（字符串加密、平坦化等，在 .cpp 上做）叠加。harmony.llvmObf: false 关闭；{ passes, ratio, funcs } 调整。
 * 产物仍是普通 .so（编译期变换，不涉及第三方虚拟机 / 运行时解密）。
 */
const LLVM_MARK = '# SLB-Shield：LLVM 编译器级混淆'
function llvmObfOn(root, P, statsFile) {
  const o = typeof P.llvmObf === 'object' ? P.llvmObf : {}
  const passes = String(o.passes || 'sub,split,bcf,ind').replace(/[^\w,]/g, '')
  const ratio = Math.min(1, Math.max(0.05, +(o.ratio ?? 0.6)))
  const funcs = String(o.funcs || '').replace(/[^\w*?,.:$]/g, '')
  const fwd = (x) => x.replace(/\\/g, '/')
  const omni = fwd(join(HERE, '..', '..', 'bin', 'omni-clang'))
  // 用 DevEco 自带的 node（客户端里 process.execPath 是 Electron 本身，不一定能当 node 用）
  const nodeBin = existsSync(DNODE) ? DNODE : process.execPath
  const launcher = (cxx) => [fwd(nodeBin), cxx ? omni + '++' : omni, `--omni-obf=${passes}`, `--omni-ratio=${ratio}`, ...(funcs ? [`--omni-funcs=${funcs}`] : []), `--omni-stats=${fwd(statsFile)}`].join(';')
  const out = []
  for (const cm of findFiles(root, (p) => /\/src\/main\/cpp\/CMakeLists\.txt$/.test(p) && !SKIP.test(relative(root, p)))) {
    const txt = readFileSync(cm, 'utf8')
    if (txt.includes(LLVM_MARK)) continue
    const libs = [...txt.matchAll(/add_library\s*\(\s*([\w.-]+)\s+(SHARED|STATIC|OBJECT|MODULE)\b/gi)].map((m) => m[1])
    if (!libs.length) continue
    let add = `\n${LLVM_MARK}（${passes}，比例 ${ratio}）\n`
    for (const l of libs) add += `set_target_properties(${l} PROPERTIES C_COMPILER_LAUNCHER "${launcher(false)}" CXX_COMPILER_LAUNCHER "${launcher(true)}")\n`
    add += `${LLVM_MARK} 结束\n`
    writeFileSync(cm, txt + add)
    out.push(relative(root, dirname(cm)))
  }
  return out
}
function llvmObfOff(root) {
  for (const cm of findFiles(root, (p) => /\/src\/main\/cpp\/CMakeLists\.txt$/.test(p) && !SKIP.test(relative(root, p)))) {
    const txt = readFileSync(cm, 'utf8')
    const a = txt.indexOf('\n' + LLVM_MARK)
    if (a < 0) continue
    const endTag = `${LLVM_MARK} 结束\n`
    const b = txt.indexOf(endTag, a + 1)
    writeFileSync(cm, txt.slice(0, a) + (b >= 0 ? txt.slice(b + endTag.length) : ''))
  }
}

/**
 * 第三方组件审计（H-08）：读取各模块 oh-package.json5 与 oh-package-lock.json5，输出组件清单（SBOM，CycloneDX 1.5 JSON）并标出风险：
 * 非官方仓库来源、缺完整性哈希、版本范围不固定（^ ~ * latest）、git / 远程 tgz 来源、开发依赖混入运行时、内置风险名单
 */
const RISKY = [
  { re: /^(@ohos\/)?(frida|xposed|substrate|hook)/i, why: '疑似 hook / 注入相关组件' },
  { re: /analytics|tracker|adsdk|ad-sdk|umeng|getui|jpush/i, why: '数据收集类 SDK：需在隐私政策中声明、确认合规评测（GIIC）' }
]
export function componentAudit(root, outDir) {
  const comps = new Map()
  const warns = []
  for (const lf of findFiles(root, (p) => /\/oh-package-lock\.json5$/.test(p) && !/\/(oh_modules|\.hvigor|build)\//.test(p))) {
    let lock
    try {
      lock = json5(readFileSync(lf, 'utf8'))
    } catch {
      continue
    }
    for (const [k, v] of Object.entries(lock.packages || {})) {
      if (!v || typeof v !== 'object') continue
      const name = v.name || k.replace(/@[^@]*$/, '')
      const key = `${name}@${v.version || ''}`
      if (comps.has(key)) continue
      const c = { name, version: v.version || '', resolved: v.resolved || '', integrity: v.integrity || '', registry: v.registryType || (v.resolved ? 'url' : 'local'), from: relative(root, lf) }
      comps.set(key, c)
      if (/^file:|^\.\.?\//.test(k.split('@').slice(-1)[0] || '') || c.registry === 'local') continue
      if (c.resolved && !/^https:\/\/(ohpm\.openharmony\.cn|repo\.harmonyos\.com)\//.test(c.resolved)) warns.push(`${key}：来源不是 ohpm 官方仓库（${c.resolved}）`)
      if (c.resolved && !c.integrity) warns.push(`${key}：缺少完整性哈希（integrity），无法防止依赖包被替换`)
      if (/^git\+|github\.com|gitee\.com/.test(c.resolved)) warns.push(`${key}：直接引用代码仓库，版本可能随时变化`)
      for (const r of RISKY) if (r.re.test(name)) warns.push(`${key}：${r.why}`)
    }
  }
  for (const pf of findFiles(root, (p) => /\/oh-package\.json5$/.test(p) && !/\/(oh_modules|\.hvigor|build|AppScope)\//.test(p))) {
    let pk
    try {
      pk = json5(readFileSync(pf, 'utf8'))
    } catch {
      continue
    }
    for (const [n, v] of Object.entries(pk.dependencies || {})) {
      if (typeof v === 'string' && /^(\^|~|\*|>|latest|x)/.test(v.trim())) warns.push(`${relative(root, pf)}：依赖 ${n} 使用不固定的版本「${v}」，建议锁定精确版本`)
      if (typeof v === 'string' && /^(git|https?):/.test(v)) warns.push(`${relative(root, pf)}：依赖 ${n} 直接引用远程地址「${v}」`)
    }
  }
  const list = [...comps.values()]
  const sbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: { timestamp: new Date().toISOString(), tools: [{ vendor: 'SLB-Shield', name: 'slb-shield' }], component: { type: 'application', name: basename(root) } },
    components: list.map((c) => ({ type: 'library', name: c.name, version: c.version, purl: `pkg:ohpm/${c.name.replace('@', '%40')}@${c.version}`, ...(c.integrity ? { hashes: [{ alg: 'SHA-512', content: Buffer.from(c.integrity.replace(/^sha512-/, ''), 'base64').toString('hex') }] } : {}), externalReferences: c.resolved ? [{ type: 'distribution', url: c.resolved }] : [] }))
  }
  writeFileSync(join(outDir, 'slb-sbom.json'), JSON.stringify(sbom, null, 2))
  return { count: list.length, warns, file: join(outDir, 'slb-sbom.json') }
}

/** 防护所在模块的资源文件清单：rawfile（含子目录）与 base/media（不含分层图标 json 及其引用的前景 / 背景图）；最多 200 个、单个 8 MB 以内 */
function resManifest(modDir, P) {
  if (P.resourceIntegrity === false) return []
  const out = []
  const raw = join(modDir, 'src', 'main', 'resources', 'rawfile')
  for (const p of (existsSync(raw) ? findFiles(raw, () => true) : []).sort()) {
    if (statSync(p).size > 8 << 20) continue
    out.push(['r', relative(raw, p).replace(/\\/g, '/'), createHash('sha256').update(readFileSync(p)).digest('hex')])
  }
  const media = join(modDir, 'src', 'main', 'resources', 'base', 'media')
  // 分层图标（media/*.json 里的 "$media:xxx"，如 layered_image 的前景 / 背景）引用的图片会被资源编译器重新处理，安装包里的字节与源文件不同：
  // 按源文件算的哈希必然对不上（DevEco 新建工程默认就有分层图标，曾导致首次运行即误报 H12 退出），这些是应用图标，不在校验范围
  const layered = new Set()
  if (existsSync(media)) for (const f of readdirSync(media)) if (/\.json$/i.test(f)) for (const m of readFileSync(join(media, f), 'utf8').matchAll(/\$media:([\w.-]+)/g)) layered.add(m[1])
  if (existsSync(media)) for (const f of readdirSync(media).sort()) {
    const p = join(media, f)
    if (!statSync(p).isFile() || /\.json$/i.test(f) || layered.has(f.replace(/\.[^.]+$/, '')) || statSync(p).size > 8 << 20) continue
    out.push(['m', f.replace(/\.[^.]+$/, ''), createHash('sha256').update(readFileSync(p)).digest('hex')])
  }
  return out.slice(0, 200)
}

let atomicService = false
function injectGuard(root, policy, buildId) {
  const em = entryModule(root)
  if (!em || !em.ability) return null
  const gdir = join(em.dir, 'src', 'main', 'ets', 'slbshield')
  mkdirSync(gdir, { recursive: true })
  // 元服务（bundleType: atomicService）：只能使用元服务 API 集，生成元服务版防护
  const appj = join(root, 'AppScope', 'app.json5')
  atomicService = existsSync(appj) && /"bundleType"\s*:\s*"atomicService"/.test(readFileSync(appj, 'utf8'))
  writeFileSync(join(gdir, 'SlbGuard.ets'), harmonyGuard(policy, buildId, { atomic: atomicService }))
  // 需要的普通权限（安装时自动授予）：防截屏 PRIVACY_WINDOW；风险上报 INTERNET；VPN 检测 GET_NETWORK_INFO
  const perms = []
  if (policy.harmony?.detections?.screenCapture?.protectWindows) perms.push('ohos.permission.PRIVACY_WINDOW')
  if (policy.server?.url) perms.push('ohos.permission.INTERNET')
  if ((policy.harmony?.detections?.vpn?.action ?? 'report') !== 'ignore') perms.push('ohos.permission.GET_NETWORK_INFO')
  if (perms.length) {
    const mf = join(em.dir, 'src', 'main', 'module.json5')
    const mj = json5(readFileSync(mf, 'utf8'))
    const have = new Set((mj.module.requestPermissions || []).map((x) => x.name))
    const add = perms.filter((x) => !have.has(x))
    if (add.length) {
      mj.module.requestPermissions = [...(mj.module.requestPermissions || []), ...add.map((name) => ({ name }))]
      writeFileSync(mf, JSON.stringify(mj, null, 2))
    }
  }
  pinConfig(em.dir, policy)
  let src = readFileSync(em.ability, 'utf8')
  const relImp = relative(dirname(em.ability), join(gdir, 'SlbGuard')).replace(/\\/g, '/')
  const imp = `import { SlbGuard } from '${relImp.startsWith('.') ? relImp : './' + relImp}';\n`
  const onCreate = /onCreate\s*\([^)]*\)\s*(?::\s*void\s*)?\{/.exec(src)
  if (!onCreate) return null
  src = src.slice(0, onCreate.index + onCreate[0].length) + '\n    SlbGuard.start(this.context);' + src.slice(onCreate.index + onCreate[0].length)
  writeFileSync(em.ability, imp + src)
  integrityStubs(em.dir, gdir)
  return relative(root, join(gdir, 'SlbGuard.ets'))
}

/** 应用完整性令牌：entry 模块里带「@slb-integrity-stub」标记的 SlbIntegrity.ets（客户拷进去的占位实现）换成真实实现（调用防护代码） */
let integrityReplaced = 0
function integrityStubs(modDir, gdir) {
  integrityReplaced = 0
  const walk = (d) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name)
      if (e.isDirectory()) {
        if (!/^(build|oh_modules|\.hvigor|slbshield)$/.test(e.name)) walk(p)
      } else if (e.name.endsWith('.ets') && readFileSync(p, 'utf8').startsWith('// @slb-integrity-stub')) {
        const rel = relative(dirname(p), join(gdir, 'SlbGuard')).replace(/\\/g, '/')
        writeFileSync(
          p,
          `// SLB-Shield 应用完整性令牌（加固时生成的真实实现）\nimport { SlbGuard } from '${rel.startsWith('.') ? rel : './' + rel}';\n\nexport class SlbIntegrity {\n  static available(): boolean {\n    return true;\n  }\n\n  static token(): string {\n    return SlbGuard.itToken();\n  }\n\n  static async headers(method: string, target: string, body: Uint8Array): Promise<Record<string, string>> {\n    return await SlbGuard.itHeaders(method, target, body);\n  }\n}\n`
        )
        integrityReplaced++
      }
    }
  }
  walk(join(modDir, 'src', 'main', 'ets'))
}
export const integrityStats = () => integrityReplaced

/** 打开官方 ArkGuard（名称混淆 / 压缩 / 删日志），与源到源变换叠加；已有配置则不动 */
/**
 * 属性名混淆的自动白名单（A-06）：开启 -enable-property-obfuscation 时，必须保留「名字会出现在运行时字符串里」的属性：
 *   ① 经 JSON.parse / JSON.stringify 的类型（as X、: X = JSON.parse、stringify 的变量声明类型）及其成员类型，递归
 *   ② 字符串下标访问 obj['name']、JSON.stringify({ … }) 字面量的键、路由参数 params: { … } 的键
 *   ③ 原生模块：C/C++ 里的字符串字面量（napi_set_named_property 等）与 cpp/types 下 .d.ts 声明的名字
 */
function propertyKeeps(root) {
  const ts = arkts()
  const srcs = findFiles(root, (p) => /\.(ets|ts)$/.test(p) && !p.endsWith('.d.ts') && /\/src\/main\/ets\//.test(p) && !SKIP.test(relative(root, p))).map((p) => readFileSync(p, 'utf8'))
  const members = new Map() // 类型名 → { names:Set, refs:Set }
  for (const src of srcs) {
    const sf = ts.createSourceFile('x.ets', src, ts.ScriptTarget.Latest, true)
    const visit = (n) => {
      if ((ts.isInterfaceDeclaration(n) || ts.isClassDeclaration(n)) && n.name) {
        const e = members.get(n.name.text) || { names: new Set(), refs: new Set() }
        for (const m of n.members) {
          if (m.name && (ts.isIdentifier(m.name) || ts.isStringLiteral(m.name))) e.names.add(m.name.text)
          if (m.type) for (const r of m.type.getText().match(/\b[A-Z]\w*/g) || []) e.refs.add(r)
        }
        members.set(n.name.text, e)
      }
      ts.forEachChild(n, visit)
    }
    visit(sf)
  }
  const keep = new Set()
  const types = new Set()
  for (const src of srcs) {
    for (const m of src.matchAll(/JSON\.parse\([^;]*?\)\s*as\s*([A-Z]\w*)/g)) types.add(m[1])
    for (const m of src.matchAll(/:\s*([A-Z]\w*)(?:\[\])?\s*=\s*JSON\.parse/g)) types.add(m[1])
    for (const m of src.matchAll(/JSON\.stringify\(\s*([A-Za-z_]\w*)/g)) {
      const d = new RegExp(`\\b(?:const|let|var)\\s+${m[1]}\\s*:\\s*([A-Z]\\w*)`).exec(src)
      if (d) types.add(d[1])
    }
    for (const m of src.matchAll(/getParams\(\)\s*as\s*([A-Z]\w*)/g)) types.add(m[1])
    for (const m of src.matchAll(/\[\s*['"]([A-Za-z_$][\w$]*)['"]\s*\]/g)) keep.add(m[1])
    for (const m of src.matchAll(/(?:JSON\.stringify\(\s*|params\s*:\s*)\{([^{}]*)\}/g)) for (const k of m[1].matchAll(/([A-Za-z_$][\w$]*)\s*:/g)) keep.add(k[1])
  }
  const seen = new Set()
  const add = (t) => {
    if (seen.has(t) || !members.has(t)) return
    seen.add(t)
    const e = members.get(t)
    e.names.forEach((n) => keep.add(n))
    e.refs.forEach(add)
  }
  types.forEach(add)
  for (const c of findFiles(root, (p) => /\/src\/main\/cpp\/.+\.(c|cc|cpp|cxx|h|hpp)$/.test(p) && !SKIP.test(relative(root, p)))) for (const m of readFileSync(c, 'utf8').matchAll(/"([A-Za-z_$][\w$]{0,63})"/g)) keep.add(m[1])
  for (const d of findFiles(root, (p) => /\/src\/main\/cpp\/types\/.+\.d\.ts$/.test(p))) for (const m of readFileSync(d, 'utf8').matchAll(/\b([A-Za-z_$][\w$]*)\s*[:(]/g)) keep.add(m[1])
  return [...keep].sort()
}

const RULES_TEMPLATE = `
# ── SLB-Shield 白名单模板（按需取消注释、补充名字）──────────────
# 网络接口 / JSON 字段、路由参数、原生模块返回对象的属性名，开启属性混淆后要保留：
# -keep-property-name
# userName
# accessToken
# 全局变量 / 顶层名称被字符串引用（如 globalThis['xxx']）时保留：
# -keep-global-name
# appConfig
# 文件名混淆（-enable-filename-obfuscation）开启时，被路由字符串引用的页面文件保留：
# -keep-file-name
# Index
# 整个目录不混淆（如第三方源码拷贝进来的目录）：
# -keep ./src/main/ets/thirdparty
`

let bytecodeObf = ''
function enableArkGuard(root, policy, autoKeeps = []) {
  const em = entryModule(root)
  if (!em) return false
  const f = join(em.dir, 'build-profile.json5')
  if (!existsSync(f)) return false
  const t = readFileSync(f, 'utf8')
  if (/"?obfuscation"?\s*:/.test(t)) return 'existing'
  const rules = [...(policy.harmony?.arkGuardRules || ['-compact', '-remove-log', '-enable-toplevel-obfuscation'])]
  // 华为官方字节码混淆（abc 防护）：工程兼容版本 API 13 及以上才可用（API 12 需 beta3），低于时跳过
  bytecodeObf = ''
  if (policy.harmony?.bytecodeObfuscation !== false) {
    const rp = join(root, 'build-profile.json5')
    const compat = existsSync(rp) ? Math.min(...(json5(readFileSync(rp, 'utf8')).app?.products || [{}]).map((p) => +(/\((\d+)\)/.exec(p.compatibleSdkVersion || '') || [0, 0])[1])) : 0
    if (compat >= 13) {
      for (const r of ['-enable-bytecode-obfuscation', '-enable-bytecode-obfuscation-enhanced', '-enable-bytecode-obfuscation-arkui']) if (!rules.includes(r)) rules.push(r)
      bytecodeObf = 'on'
    } else bytecodeObf = `skip:${compat}`
  }
  let keeps = []
  if (policy.harmony?.propertyObfuscation && !rules.includes('-enable-property-obfuscation')) {
    keeps = [...new Set([...autoKeeps, ...(policy.harmony?.keepProperties || [])])]
    rules.push('-enable-property-obfuscation')
    if (keeps.length) rules.push('-keep-property-name', ...keeps)
  }
  writeFileSync(join(em.dir, 'obfuscation-rules.txt'), rules.join('\n') + '\n' + RULES_TEMPLATE)
  if (keeps.length) log.ok(`属性名混淆：已开启，自动白名单 ${keeps.length} 个（JSON / 路由参数 / 字符串下标 / 原生模块用到的名字）`)
  const cfg = json5(t)
  const ark = { obfuscation: { ruleOptions: { enable: true, files: ['./obfuscation-rules.txt'] } } }
  cfg.buildOptionSet = cfg.buildOptionSet || []
  const rel = cfg.buildOptionSet.find((o) => o.name === 'release')
  if (rel) rel.arkOptions = { ...(rel.arkOptions || {}), ...ark }
  else cfg.buildOptionSet.push({ name: 'release', arkOptions: ark })
  const out = JSON.stringify(cfg, null, 2)
  writeFileSync(f, out)
  return true
}

/** 库模块保护：ArkGuard（-compact -remove-log，不做顶层名称混淆，保持导出接口）+ 可选字节码 HAR */
function enableLibProtection(m, policy, byteCode) {
  const f = join(m.dir, 'build-profile.json5')
  const cfg = json5(readFileSync(f, 'utf8'))
  const rules = policy.harmony?.arkGuardLibRules || ['-compact', '-remove-log']
  writeFileSync(join(m.dir, 'obfuscation-rules.txt'), rules.join('\n') + '\n' + RULES_TEMPLATE)
  const ark = { obfuscation: { ruleOptions: { enable: true, files: ['./obfuscation-rules.txt'] } } }
  cfg.buildOptionSet = cfg.buildOptionSet || []
  const rel = cfg.buildOptionSet.find((o) => o.name === 'release')
  if (rel) rel.arkOptions = { ...(rel.arkOptions || {}), ...ark }
  else cfg.buildOptionSet.push({ name: 'release', arkOptions: ark })
  if (byteCode) {
    cfg.buildOption = cfg.buildOption || {}
    cfg.buildOption.arkOptions = { ...(cfg.buildOption.arkOptions || {}), byteCodeHar: true }
  } else if (cfg.buildOption?.arkOptions) delete cfg.buildOption.arkOptions.byteCodeHar
  writeFileSync(f, JSON.stringify(cfg, null, 2))
}

/** 字节码 HAR 需要工程启用归一化 OHMUrl */
function normalizedOhmUrl(root) {
  const f = join(root, 'build-profile.json5')
  const cfg = json5(readFileSync(f, 'utf8'))
  for (const p of cfg.app?.products || []) {
    p.buildOption = p.buildOption || {}
    p.buildOption.strictMode = { ...(p.buildOption.strictMode || {}), useNormalizedOHMUrl: true }
  }
  writeFileSync(f, JSON.stringify(cfg, null, 2))
}

/** HAR 产物检查：包里是否还带 .ets 源码、原文字符串是否可见 */
function harCheck(har, samples) {
  const w = join(tmpdir(), `shield-har-${rand(3).toString('hex')}`)
  mkdirSync(w)
  try {
    execFileSync('tar', ['xzf', har, '-C', w])
    const files = findFiles(w, () => true)
    const src = files.filter((p) => /\.ets$/.test(p) && !/BuildProfile\.ets$/.test(p) && !p.endsWith('.d.ets'))
    const all = Buffer.concat(files.filter((p) => !/\.(png|jpg|webp)$/.test(p)).map((p) => readFileSync(p)))
    return { files: files.length, sources: src.length, js: files.filter((p) => p.endsWith('.js')).length, abc: files.filter((p) => p.endsWith('.abc')).length, hits: samples.filter((s) => all.includes(Buffer.from(s, 'utf8'))) }
  } finally {
    rmSync(w, { recursive: true, force: true })
  }
}

/** 复检：解开 HAP，在 modules.abc 里找原工程的字符串（华为规则：只检查、不改 .abc） */
function abcCheck(hap, samples) {
  const w = join(tmpdir(), `shield-hap-${rand(3).toString('hex')}`)
  mkdirSync(w)
  try {
    unzipTo(hap, w)
    const abc = findFiles(w, (p) => p.endsWith('.abc'))
    const all = Buffer.concat(abc.map((f) => readFileSync(f)))
    const hits = samples.filter((s) => all.includes(Buffer.from(s, 'utf8')))
    return { abcFiles: abc.length, checked: samples.length, hits }
  } finally {
    rmSync(w, { recursive: true, force: true })
  }
}

export async function hardenHarmonySource(input, policy, opts = {}) {
  const t0 = Date.now()
  input = resolve(input)
  const outDir = resolve(opts.out || `${input}-shield`)
  const P = policy.harmony || {}
  const buildId = newBuildId(rand(2).toString('hex'))
  log.step(`鸿蒙 ArkTS 源码加固 ${basename(input)}  build=${buildId}`)
  rmSync(outDir, { recursive: true, force: true })
  cpSync(input, outDir, { recursive: true, filter: (s) => !/(^|\/)(build|\.hvigor|\.preview|\.git|\.idea)(\/|$)/.test(relative(input, s)) })

  ohpm(outDir)
  // 属性名混淆的白名单在变换前（原文）分析：变换后字符串已加密，看不到 obj['name'] 这类用法
  const propKeeps = P.propertyObfuscation ? propertyKeeps(outDir) : []
  if (opts.verify !== false && opts.baseline !== false) {
    const base = buildAll(outDir)
    if (!base.ok) throw new Error(`原工程本身编译失败（与加固无关），请先修复：\n${base.tail}`)
    log.ok('原工程编译通过（基线）')
  }
  // 原文字符串样本（用于产物复检）
  const files = findFiles(outDir, (p) => /\.(ets|ts)$/.test(p) && !p.endsWith('.d.ts') && !SKIP.test(relative(outDir, p)) && /\/src\/main\//.test(p) && !/hvigorfile\.ts$/.test(p)).map((p) => ({ path: p, rel: relative(outDir, p), ex: { strings: new Set(), noCff: new Set(), noAll: new Set() } }))
  const guardRel = P.guard !== false ? injectGuard(outDir, policy, buildId) : null
  if (guardRel && integrityStats()) {
    if (policy.integrityToken?.enable && policy.server?.url) log.ok(`应用完整性令牌：${integrityStats()} 个 SlbIntegrity 占位实现换成真实实现，运行时向风控服务器申领令牌，每个请求带令牌 + 请求签名`)
    else log.warn('业务代码带 SlbIntegrity，但没有开启完整性令牌（integrityToken.enable）或没配风控服务器（server.url）：headers() 返回空表')
  }
  if (guardRel && !files.some((f) => f.rel === guardRel)) files.push({ path: join(outDir, guardRel), rel: guardRel, ex: { strings: new Set(), noCff: new Set(), noAll: new Set() } })
  for (const f of files) {
    f.src = readFileSync(f.path, 'utf8')
    f.real = realpathSync(f.path)
  }
  // 检测因子织入（A-15）：防护所在模块（entry）的业务文件，每个文件挑几个函数入口插入节流检测
  if (guardRel && P.weave !== 0) {
    const gAbs = join(outDir, guardRel)
    const modRoot = gAbs.slice(0, gAbs.indexOf('/src/main/ets/'))
    for (const f of files) {
      if (f.path === gAbs || !f.path.startsWith(modRoot + '/src/main/ets/') || /\/slbshield\//.test(f.path)) continue
      const r = relative(dirname(f.path), gAbs).replace(/\\/g, '/').replace(/\.ets$/, '')
      f.guardImport = r.startsWith('.') ? r : './' + r
    }
  }
  // 资产识别（policy.assets，按代码行为分级）：report 只列清单；apply 时 entry 模块里的核心函数全部织入检测因子
  const AS = policy.assets || {}
  let assetsRep = null
  if ((AS.mode || 'report') !== 'off') {
    const { gradeJs, tsFunctions } = await import('../../core/assets-js.mjs')
    const ts0 = arkts()
    const g = gradeJs(files.filter((f) => !/\/slbshield\//.test(f.path)).map((f) => ({ rel: f.rel, code: f.src, funcs: tsFunctions(ts0, f.src, f.path) })))
    const line = (x) => `${x.label}（${x.signals.join('、')}）`
    assetsRep = { mode: AS.mode === 'apply' ? 'apply' : 'report', counts: { core: g.byGrade.core.length, important: g.byGrade.important.length, basic: g.byGrade.basic.length }, core: g.byGrade.core.slice(0, 12).map(line), important: g.byGrade.important.slice(0, 12).map(line) }
    log.ok(`资产识别（按代码行为分级）：核心 ${g.byGrade.core.length} 个函数、重要 ${g.byGrade.important.length} 个、基础 ${g.byGrade.basic.length} 个${g.byGrade.core.length ? `；核心：${g.byGrade.core.slice(0, 6).map(line).join('；')}` : ''}`)
    if (AS.mode === 'apply') {
      for (const x of g.byGrade.core) {
        const f = files.find((y) => y.rel === x.file)
        if (f) (f.weavePrefer ||= new Set()).add(x.name)
      }
    } else if (g.byGrade.core.length) log.warn(`发现 ${g.byGrade.core.length} 个核心资产函数（加解密 / 签名 / 密钥常量等）：策略 assets.mode = "apply" 时把检测因子织入全部核心函数入口（被 hook / 模拟调用即触发检测）`)
  }
  // 数据保护辅助（每次加固随机内嵌秘密）：首选项透明加密（E-01）、证书 / 密钥文件加密（C-08）。用到的模块各放一份，业务文件只改调用处
  const secret = rand(32)
  const rawEnc = P.certEncrypt !== false ? encryptRawCerts(outDir, secret, P, cfiles0(outDir)) : []
  // 原生代码读的 rawfile（游戏引擎脚本 / 资源，GM-141～145）：编译时把 OH_ResourceManager_* 接到解密包装上
  const { applyNativeRaw } = await import('./rawnative.mjs')
  const { ek: rek, mk: rmk } = rawKeys(outDir, secret, P)
  const nraw = applyNativeRaw(outDir, P, rek, rmk, { findFiles, uiOrFd: rawUiOrFd(outDir), skip: (p) => SKIP.test(relative(outDir, p)) })
  // 资源文件清单（C-05）：rawfile 加密之后的最终内容，写进防护代码（之后随源码字符串加密）
  if (guardRel) {
    const gf = files.find((f) => f.rel === guardRel)
    const man = resManifest(join(outDir, guardRel).split('/src/main/ets/')[0], P)
    if (gf) gf.src = gf.src.replace("'__SLB_RESMAN__'", JSON.stringify(JSON.stringify(man)))
    if (man.length) log.ok(`资源文件完整性清单：${man.length} 个（rawfile ${man.filter((x) => x[0] === 'r').length}、media ${man.filter((x) => x[0] === 'm').length}），运行期逐个比对 SHA-256`)
  }
  if (P.prefsEncrypt !== false || rawEnc.length) {
    const helper = readFileSync(join(HERE, 'helpers', 'SlbData.ts'), 'utf8').replace('__SECRET__', [...secret].join(', ')).replace('__RAWBOUND__', P.fingerprint ? 'true' : 'false')
    const made = new Set()
    for (const f of [...files]) {
      const wantPrefs = P.prefsEncrypt !== false && /\.getPreferences(Sync)?\s*\(/.test(f.src) && /@ohos\.data\.preferences|@kit\.ArkData/.test(f.src)
      const wantRaw = rawEnc.length > 0 && /\.getRawFileContent(Sync)?\s*\(/.test(f.src)
      if (!wantPrefs && !wantRaw) continue
      const i = f.path.indexOf('/src/main/ets/')
      if (i < 0) continue
      const hp = join(f.path.slice(0, i), 'src', 'main', 'ets', 'slbshield', 'SlbData.ts')
      if (!made.has(hp)) {
        mkdirSync(dirname(hp), { recursive: true })
        writeFileSync(hp, helper)
        made.add(hp)
        files.push({ path: hp, rel: relative(outDir, hp), src: helper, real: hp, ex: { strings: new Set(), noCff: new Set(), noAll: new Set() } })
      }
      const r = relative(dirname(f.path), hp).replace(/\\/g, '/').replace(/\.ts$/, '')
      const imp = r.startsWith('.') ? r : './' + r
      if (wantPrefs) f.prefsImport = imp
      if (wantRaw) f.rawImport = imp
    }
  }

  // ArkTS ↔ C/C++（NAPI）调用层防护：接口名混淆（C 注册 / d.ts / ArkTS 调用处同步）+ 原生侧桥接层 hook 检测与代码段完整性（结果交给防护）
  const napi = P.native !== false ? napiProtect(outDir, P, files, { ts: arkts(), json5, findFiles, SKIP, guardFile: guardRel ? files.find((f) => f.rel === guardRel) : null, policy, atomic: atomicService }) : { renamed: [], skipped: [], protectedLibs: [], bridged: [] }
  if (napi.renamed.length) log.ok(`NAPI 接口名混淆：${napi.renamed.map((r) => `${r.lib}（${r.names.length} 个）`).join('、')}，C 注册 / 声明文件 / ArkTS 调用处同步改名`)
  for (const s of napi.skipped) log.warn(`NAPI 接口名未混淆：${s.lib}——${s.why}`)
  if (napi.protectedLibs.length) log.ok(`NAPI 桥接层防护：${napi.protectedLibs.join('、')}（napi 导入槽 / 函数入口 / 本库代码段与磁盘比对）${napi.bridged.length ? `；结果接入运行时防护（${napi.bridged.join('、')}）` : ''}`)
  const bound = P.nativeBind !== false && P.native !== false ? nativeBind(outDir, P) : []
  if (bound.length) log.ok(`原生库防盗用：${bound.join('、')}（加载时核对 appId 中的包名，不符即终止）${P.nativeHide !== false ? '；单库模块隐藏符号、去符号表' : ''}`)
  // LLVM 编译器级混淆（原生模块，叠加在源码级变换之上）
  const llvmStats = join(tmpdir(), `shield-llvm-${buildId}.jsonl`)
  rmSync(llvmStats, { force: true })
  let llvmDirs = P.native !== false && P.llvmObf !== false ? llvmObfOn(outDir, P, llvmStats) : []
  const llvmCfg = typeof P.llvmObf === 'object' ? P.llvmObf : {}
  const llvmKey = !!llvmCfg.funcs
  const llvmInd = String(llvmCfg.passes || 'sub,split,bcf,ind').includes('ind')
  if (llvmDirs.length) {
    log.ok(`LLVM 编译器级混淆：${llvmDirs.join('、')}（OHOS clang 生成 IR → 指令替换 / 基本块分裂 / 虚假控制流 / 控制流间接化 → 代码生成）；${llvmKey ? `只混淆关键函数：${llvmCfg.funcs}` : '全部函数'}`)
    if (!llvmKey && llvmInd) log.warn('原生代码全部混淆（最强）：原生代码运行会变慢（约 1～2 倍）。性能敏感的应用可改为只混淆关键函数：--native-obf key --key-funcs 函数名,类名::方法,Sign*（客户端 / DevEco 插件同样可选）')
  }
  // 原生模块 C/C++（src/main/cpp，第三方目录不处理）：复用 iOS 的 C/C++ 源到源变换（字符串加密 + 平坦化 + 虚假控制流）
  const cfiles = P.native === false ? [] : findFiles(outDir, (p) => /\/src\/main\/cpp\/.+\.(c|cc|cpp|cxx)$/.test(p) && !SKIP.test(relative(outDir, p)) && !/(^|\/)(third[-_]?party|thirdparty|vendor|external|deps)(\/|$)/i.test(relative(outDir, p)))
    .map((p) => ({ path: p, rel: relative(outDir, p), real: realpathSync(p), src: readFileSync(p, 'utf8'), ex: { strings: new Set(), noCff: new Set(), noAll: new Set() } }))
  log.ok(`ArkTS 源文件 ${files.length} 个（oh_modules / 测试目录已跳过）${cfiles.length ? `；C/C++ 原生源文件 ${cfiles.length} 个` : ''}` + (guardRel ? `；运行时防护注入 ${guardRel}` : ''))
  const samples = [...new Set(files.flatMap((f) => [...f.src.matchAll(/'([^'\\\n$]{8,40})'/g)].map((m) => m[1])).filter((s) => !/^[@.\/]|^(app|sys)\.|\.(png|jpg|json|ets)$/.test(s) && !/^\s|\s\+\s|\s$/.test(s)))].slice(0, 200)

  // 成员方法名混淆（ArkGuard 保留的 @Builder / 与系统 API 同名的方法）：只改能证明所有引用都在本类内的方法，新名与原名等长
  const memberExclude = new Set()
  let memberCount = 0
  const memberFiles = files.filter((f) => /\/src\/main\/ets\//.test(f.path) && !/\/slbshield\//.test(f.path) && f.path !== (guardRel && join(outDir, guardRel)))
  for (const f of memberFiles) {
    f.orig = f.src
    const mj = join(f.path.slice(0, f.path.indexOf('/src/main/ets/')), 'src', 'main', 'module.json5')
    f.lib = existsSync(mj) && /"type"\s*:\s*"(har|shared)"/.test(readFileSync(mj, 'utf8'))
  }
  // 编译器类型信息（建在加固前的原文上；成员改名新名与原名等长，位置在改名后仍有效）：数值操作数、名字解析、组件基类成员名
  const types = P.typeInfo !== false ? typeInfo(memberFiles.map((f) => ({ path: f.path, src: f.orig })), join(DEVECO, 'sdk')) : null
  if (types) log.ok(`编译器类型信息：${types.count} 处加减乘两边确定为 number；成员引用由编译器解析`)
  else if (P.typeInfo !== false) log.warn('编译器类型信息不可用，加减乘改写与成员改名退回本地规则')
  const applyMembers = () => {
    if (P.memberRename === false) return
    const { result, count } = memberRename(arkts(), memberFiles.map((f) => ({ path: f.path, src: f.orig, lib: f.lib })), { sdkRoot: join(DEVECO, 'sdk'), exclude: memberExclude, types })
    memberCount = count
    for (const f of memberFiles) {
      const r = result.get(f.path)
      f.src = r ? applyEdits(f.orig, r.edits) : f.orig
      f.memberRenames = r ? r.renames : {}
    }
  }
  applyMembers()

  // 硬编码密钥白盒化（E-05）：每个模块一个密钥库（HAR / HSP 不能跨模块相对引用），每次加固随机白盒密钥
  const vaults = new Map()
  if (P.keyProtect !== false) {
    for (const f of files) {
      const i = f.path.indexOf('/src/main/ets/')
      if (i < 0 || /\/slbshield\//.test(f.path)) continue
      const modRoot = f.path.slice(0, i)
      if (!vaults.has(modRoot)) {
        const v = { dir: join(modRoot, 'src', 'main', 'ets', 'slbshield'), wbKey: rand(16), entries: [], index: new Map(), where: new Map() }
        v.add = (kind, bytes, meta) => {
          const k = kind + ':' + bytes.toString('hex')
          if (!v.index.has(k)) {
            v.index.set(k, v.entries.length)
            v.entries.push({ kind, bytes, nonce: rand(12) })
          }
          const id = v.index.get(k)
          v.where.set(`${meta.file}:${meta.line}`, { id, kind, len: bytes.length, why: meta.why, file: meta.file, line: meta.line })
          return id
        }
        vaults.set(modRoot, v)
      }
      f.vault = vaults.get(modRoot)
      const r = relative(dirname(f.path), join(f.vault.dir, 'SlbKeys')).replace(/\\/g, '/')
      f.keysImport = r.startsWith('.') ? r : './' + r
    }
  }
  const writeVaults = () => {
    for (const v of vaults.values()) {
      if (!v.entries.length) continue
      mkdirSync(v.dir, { recursive: true })
      if (!v.tables) v.tables = wbGenerate(v.wbKey).toString('base64')
      const blobs = v.entries.map((e) => {
        const c = createCipheriv('aes-128-ctr', v.wbKey, Buffer.concat([e.nonce, Buffer.alloc(4)]))
        return `'${e.nonce.toString('hex')}:${Buffer.concat([c.update(e.bytes), c.final()]).toString('hex')}'`
      })
      writeFileSync(join(v.dir, 'SlbWb.ets'), readFileSync(join(HERE, '..', '..', 'core', 'kits', 'whitebox', 'runtime', 'WhiteBox.ets'), 'utf8'))
      writeFileSync(join(v.dir, 'SlbKeys.ets'), slbKeysModule(v.tables, blobs))
    }
  }

  // 类型预检基线：加固前已有的类型诊断（文件 + 消息），预检只把加固后新出现的当作问题
  const preKey = (e) => `${realpathSync(e.file)}|${e.msg}`
  const preBase = types ? new Set(types.check(new Map(files.map((f) => [f.path, f.src]))).map(preKey)) : null
  let preRounds = 0
  let attempt = 0
  let ctotals = { strings: 0, cff: 0, cffStmts: 0, op: 0, subst: 0 }
  let totals
  let result
  for (;;) {
    attempt++
    totals = { strings: 0, cff: 0, cffStmts: 0, op: 0, renamed: 0, numbers: 0, mba: 0, arith: 0, keys: 0, rdb: 0, prefs: 0, raw: 0, woven: 0, wovenCore: 0 }
    for (const f of files) {
      if (f.skip) {
        writeFileSync(f.path, f.src)
        continue
      }
      const r = transformArkTS(f.src, f.path, f.ex, { strings: P.strings !== false, cff: P.cff !== false, op: P.opaque !== false, rename: P.rename !== false, numbers: P.numbers !== false, expressions: P.expressions !== false, stringExclude: (P.stringExclude || []).map((x) => new RegExp(x)), rdbEncrypt: P.rdbEncrypt !== false, prefsImport: f.prefsImport, rawImport: f.rawImport, guardImport: f.guardImport, weave: P.weave ?? 2, weavePrefer: f.weavePrefer, keyVault: f.vault || null, keysImport: f.keysImport, numeric: types ? types.numeric.get(f.path) : null, nestedCff: P.nestedCff !== false })
      f.table = r.table
      f.keyRefs = r.keyRefs || []
      f.lines = r.lines
      f.renames = { ...r.renames, ...(f.memberRenames || {}) }
      f.funcs = r.funcs
      writeFileSync(f.path, r.code)
      for (const k of Object.keys(totals)) totals[k] += r.stats[k] || 0
    }
    ctotals = { strings: 0, cff: 0, cffStmts: 0, op: 0, subst: 0 }
    for (const f of cfiles) {
      if (f.skip) {
        writeFileSync(f.path, f.src)
        continue
      }
      // 最小细粒度基本块切割（B-01）：连续 2 条语句即切成独立分支
      const r = transformC(f.src, 'objc', f.ex, { c: true, cpp: /\.(cc|cpp|cxx)$/.test(f.path), subst: P.subst !== false, strings: P.strings !== false, cff: P.cff !== false, op: P.opaque !== false, minRun: 2 })
      f.table = r.table
      f.ctable = r.ctable
      writeFileSync(f.path, r.code)
      for (const k of Object.keys(ctotals)) ctotals[k] += r.stats[k]
    }
    writeVaults()
    if (opts.verify === false) break
    // 类型预检（几秒）：变换引入的类型错误先在内存里退回，不占真编译的轮次
    const pre = preBase && preRounds < 20 ? types.check(new Map(files.map((f) => [f.path, readFileSync(f.path, 'utf8')]))).filter((e) => !preBase.has(preKey(e))) : []
    if (pre.length) {
      preRounds++
      attempt--
      log.info(`类型预检第 ${preRounds} 轮：变换引入 ${pre.length} 个类型错误，先在内存中退回相应变换`)
      result = { ok: false, errors: pre.map((e) => ({ ...e, file: realpathSync(e.file) })), tail: pre.slice(0, 5).map((e) => `${e.file}:${e.line}: ${e.msg}`).join('\n') }
    } else {
      log.info(`第 ${attempt} 次编译验证…（ArkTS 字符串 ${totals.strings} 处，平坦化 ${totals.cff} 段 / ${totals.cffStmts} 条语句，虚假控制流 ${totals.op} 处${cfiles.length ? `；C/C++ 字符串 ${ctotals.strings} 处，平坦化 ${ctotals.cff} 段，虚假控制流 ${ctotals.op} 处，指令替换 ${ctotals.subst} 处` : ''}）`)
      rmSync(llvmStats, { force: true }) // 统计只取最后一轮编译
      result = buildAll(outDir)
    }
    if (result.ok) break
    if (result.llvm && llvmDirs.length) {
      if (attempt >= 12) throw new Error(`编译失败且无法自动回滚：\n${result.tail}`)
      log.warn(`LLVM 编译器级混淆在代码生成阶段出错，原生模块改为只做源码级变换后重试：${result.tail.split('\n')[0].slice(0, 160)}`)
      llvmObfOff(outDir)
      llvmDirs = []
      continue
    }
    for (const e of result.errors.slice(0, 4)) log.info(`  ${relative(outDir, e.file)}:${e.line}: ${e.msg.slice(0, 140)}`)
    let learned = 0
    const roundKeys = new Set()
    // 编译错误涉及改名后的成员名 → 该成员退回原名，重新计算改名
    let memberBack = false
    for (const e of result.errors) {
      const f = memberFiles.find((x) => x.real === e.file)
      const line = f ? (readFileSync(f.path, 'utf8').split('\n')[e.line - 1] || '') + ' ' + e.msg : e.msg
      for (const fm of memberFiles) for (const [nn, on] of Object.entries(fm.memberRenames || {})) if (new RegExp('\\b' + nn + '\\b').test(line) && !memberExclude.has(on)) {
        memberExclude.add(on)
        memberBack = true
      }
    }
    if (memberBack) {
      if (attempt >= 12) throw new Error(`编译失败且无法自动回滚：\n${result.tail}`)
      log.warn(`编译未通过，退回 ${memberExclude.size} 个成员方法名后重试`)
      applyMembers()
      continue
    }
    for (const e of result.errors) {
      const cf = cfiles.find((x) => x.real === e.file)
      if (cf) {
        // C/C++：出错行里有字符串表引用 → 退回这些字面量；否则找出错位置所在函数，先关平坦化，再不行整个函数不处理
        const code = readFileSync(cf.path, 'utf8')
        const ln = code.split('\n')[e.line - 1] || ''
        const refs = [...ln.matchAll(/__slb_(c?)s_[0-9a-f]+\((\d+)\)/g)].map((m) => (m[1] ? cf.ctable : cf.table)?.[+m[2]]).filter(Boolean)
        if (refs.length) {
          refs.forEach((t) => cf.ex.strings.add(t.off))
          learned++
          continue
        }
        const L = cLex(code, 'objc')
        const lines = code.split('\n')
        let off = 0
        for (let k = 0; k < e.line - 1; k++) off += lines[k].length + 1
        off += e.col - 1
        const b = cInternal.objcBodies(code, L.masked).filter((x) => off > x.open && off < x.close).sort((x, y) => x.close - x.open - (y.close - y.open))[0]
        if (b) {
          if (!cf.ex.noCff.has(b.key)) cf.ex.noCff.add(b.key)
          else cf.ex.noAll.add(b.key)
        } else cf.skip = true
        learned++
        continue
      }
      const f = files.find((x) => x.real === e.file)
      if (!f) continue
      const code = readFileSync(f.path, 'utf8')
      const line = code.split('\n')[e.line - 1] || ''
      const krefs = [...line.matchAll(/SlbKeys\.[sb]\((\d+)\)/g)].map((m) => +m[1])
      if (krefs.length && f.keyRefs?.length) {
        const hitK = f.keyRefs.filter((k) => krefs.includes(k.id))
        if (hitK.length) {
          f.ex.keys ??= new Set()
          hitK.forEach((k) => f.ex.keys.add(k.off))
          learned++
          continue
        }
      }
      const refs = [...line.matchAll(/SLB_[0-9a-f]+\.s\((\d+)\)/g)].map((m) => ({ i: +m[1], col: m.index + 1, end: m.index + m[0].length + 1 }))
      // 类型收窄类错误（可能为 undefined / null、使用前未赋值）由平坦化打断收窄引起，与这一行上的加密字符串无关：直接退回所在函数的平坦化
      const narrowing = /possibly '(undefined|null)'|is possibly (undefined|null)|used before being assigned|Object is possibly/.test(e.msg)
      if (refs.length && f.table && !narrowing) {
        // 只退回出错列上（或其后最近）的那一个字面量；定位不到再退回整行
        const hit = refs.find((r) => e.col >= r.col && e.col <= r.end) || refs.find((r) => r.col >= e.col)
        ;(hit ? [hit] : refs).forEach((r) => f.table[r.i] && f.ex.strings.add(f.table[r.i].off))
        learned++
        continue
      }
      const lines = code.split('\n')
      let off = 0
      for (let k = 0; k < e.line - 1; k++) off += lines[k].length + 1
      const fn = functionAt(code, f.path, off + e.col - 1)
      if (fn) {
        // 函数标识取自加固后的代码，其中函数名 / 参数名可能已被改成随机名：先还原成原名，才能与变换时的标识对上
        const un = (x) => (f.renames && f.renames[x]) || x
        const m = /^([^@]*)@([^:]*):(.*)$/.exec(fn.key)
        const key = m ? `${un(m[1])}@${m[2]}:${m[3] ? m[3].split(',').map(un).join(',') : ''}` : fn.key
        // 同一轮里同一函数的多个错误只升级一次（先关平坦化，下一轮仍报错再关该函数全部变换，再不行才整个文件不处理）
        if (roundKeys.has(f.path + '|' + key)) {
          learned++
          continue
        }
        roundKeys.add(f.path + '|' + key)
        if (!f.ex.noCff.has(key)) f.ex.noCff.add(key)
        else if (!f.ex.noAll.has(key)) f.ex.noAll.add(key)
        else f.skip = true
      } else f.skip = true
      learned++
    }
    log.warn(`编译未通过（${result.errors.length} 个错误），自动退回 ${learned} 处变换后重试`)
    if (!learned || attempt >= 12) throw new Error(`编译失败且无法自动回滚：\n${result.tail}`)
  }

  // ArkGuard（官方名称混淆）叠加
  let arkguard = false
  if (P.arkGuard !== false) {
    arkguard = enableArkGuard(outDir, policy, propKeeps)
    if (arkguard === true && opts.verify !== false) {
      result = buildAll(outDir)
      if (!result.ok) throw new Error(`开启 ArkGuard 后编译失败：\n${result.tail}`)
    }
  }
  // 库模块（HAR / HSP）：导出接口给外部调用，名字不能改 —— ArkGuard 只开压缩与删日志；HAR 改为字节码 HAR（交付物里不带源码），编不过退回源码 HAR
  const libs = libModules(outDir)
  let libNote = ''
  if (libs.length && P.arkGuard !== false) {
    const snaps = libs.map((m) => [join(m.dir, 'build-profile.json5'), readFileSync(join(m.dir, 'build-profile.json5'), 'utf8')])
    const rootBp = join(outDir, 'build-profile.json5')
    const rootSnap = readFileSync(rootBp, 'utf8')
    // 字节码 HAR 要求工程兼容版本 ≥ API 12（5.0.0）
    const compat = Math.min(...(json5(rootSnap).app?.products || [{}]).map((p) => +(/\((\d+)\)/.exec(p.compatibleSdkVersion || '') || [0, 99])[1]))
    const wantByte = P.harByteCode !== false && compat >= 12
    if (P.harByteCode !== false && !wantByte) libNote = `（工程兼容版本 API ${compat} 低于 12，不支持字节码 HAR）`
    for (const m of libs) enableLibProtection(m, policy, m.type === 'har' && wantByte)
    if (libs.some((m) => m.type === 'har') && wantByte) normalizedOhmUrl(outDir)
    if (opts.verify !== false) {
      let r2 = buildAll(outDir)
      if (!r2.ok && wantByte) {
        // 字节码 HAR 编不过（SDK 版本 / 工程配置不支持）：退回源码 HAR（源码本身已加密与平坦化）
        for (const [f, t] of snaps) writeFileSync(f, t)
        writeFileSync(rootBp, rootSnap)
        for (const m of libs) enableLibProtection(m, policy, false)
        r2 = buildAll(outDir)
        libNote = '（字节码 HAR 编译未通过，已退回源码 HAR）'
      }
      if (!r2.ok) throw new Error(`库模块开启保护后编译失败：\n${r2.tail}`)
      result = r2
    }
  }
  const excluded = [...files, ...cfiles].reduce((a, f) => a + f.ex.strings.size + f.ex.noCff.size + f.ex.noAll.size + (f.skip ? 1 : 0), 0)
  const audit = componentAudit(outDir, outDir)
  const findings = [
    { level: 'ok', id: 'strings', msg: `字符串加密 ${totals.strings} 处` },
    ...(atomicService ? [{ level: 'info', id: 'atomic', msg: '元服务（atomicService）：已按元服务 API 集生成防护代码。以下检测因系统不向元服务开放相应接口而未启用：防代理、防无障碍滥用、Frida 端口探测、开发者模式、云手机弱特征组合、应用分身、界面劫持通知提醒、风控通道客户端证书；其余检测（调试器、注入库与线程、Root、模拟器、云手机型号、签名与完整性、资源完整性、截屏录屏、变速等）照常' }] : []),
    { level: 'ok', id: 'cff', msg: `控制流平坦化 ${totals.cff} 段 / ${totals.cffStmts} 条语句` },
    { level: 'ok', id: 'opaque', msg: `虚假控制流（不透明谓词）${totals.op} 处` },
    ...(nraw.libs.length ? [{ level: 'ok', id: 'native-raw', msg: `原生代码读的 rawfile 加密：${nraw.files.length ? `${nraw.files.length} 个文件（${nraw.files.slice(0, 4).join('、')}${nraw.files.length > 4 ? ' 等' : ''}）` : '没有匹配的脚本文件（默认 .lua / .luac / .jsc，Cocos 加 .js；harmony.nativeRaw.include 补充）'}原地加密（与 ArkTS 侧同一格式），${nraw.libs.join('、')} 编译时把 OH_ResourceManager_OpenRawFile 等 17 个接口接到解密包装上（${nraw.readers.slice(0, 3).join('、')} 里的读取），密文整文件校验后解密进内存；按文件描述符读加密文件会失败（音视频请用 exclude 排除）` }] : []),
    ...(rawEnc.length ? [{ level: 'ok', id: 'cert', msg: `rawfile 加密（证书 / 密钥 + 代码读取的配置 / 数据文件）：${rawEnc.join('、')}（ChaCha20 + HMAC，${P.fingerprint ? '密钥绑定签名指纹，重签名后解不开' : '密钥为构建内嵌秘密'}；${totals.raw} 处读取接口自动解密）` }] : []),
    { level: audit.warns.length ? 'warn' : 'ok', id: 'sbom', msg: `第三方组件审计：${audit.count} 个组件，清单（CycloneDX SBOM）已写入 slb-sbom.json${audit.warns.length ? `；风险 ${audit.warns.length} 项：${audit.warns.slice(0, 6).join('；')}` : '；未发现来源 / 完整性 / 版本固定问题'}` },
    ...(assetsRep ? [{ level: 'ok', id: 'assets', msg: `资产识别（按代码行为分级）：核心 ${assetsRep.counts.core} 个函数、重要 ${assetsRep.counts.important} 个、基础 ${assetsRep.counts.basic} 个` }] : []),
    ...(assetsRep?.mode === 'apply' ? [{ level: totals.wovenCore ? 'ok' : 'warn', id: 'assets', msg: totals.wovenCore ? `按资产分级加固：${totals.wovenCore} 个核心函数入口织入检测因子（被 hook / 抠出来模拟调用即触发检测）` : '按资产分级加固：核心函数不在防护所在的 entry 模块里（或函数体太短），没有织入检测因子' }] : []),
    ...(totals.woven ? [{ level: 'ok', id: 'weave', msg: `检测因子织入：${totals.woven} 个业务函数入口插入节流的环境检测（调试 / 注入 / Root 等，3 秒内最多一次），去掉启动处的一次调用也绕不过` }] : []),
    ...(totals.prefs ? [{ level: 'ok', id: 'prefs', msg: `首选项加密：${totals.prefs} 处 getPreferences 接入，键名改为 HMAC、值用 ChaCha20 + HMAC 加密（密钥绑定签名指纹 + 构建内嵌秘密 + 每文件随机盐），旧明文值首次读取时转为密文` }] : []),
    ...(totals.rdb ? [{ level: 'ok', id: 'rdb', msg: `本地数据库加密：${totals.rdb} 处 getRdbStore 接入，新建的关系型数据库自动开启系统加密（HUKS 管理密钥）；已存在的明文库保持原样（系统不支持原地转换）` }] : []),
    ...(() => {
      const list = [...vaults.values()].flatMap((v) => [...v.where.values()].filter((w) => v.entries[w.id]))
      if (!list.length) return [{ level: 'info', id: 'keys', msg: '硬编码密钥：未发现（检查 convertKey / importKeyItem 的密钥数据，以及名字含 key / secret / salt / token、值像密钥的常量）' }]
      return [{ level: 'ok', id: 'keys', msg: `硬编码密钥白盒化（E-05，免改源码）：${list.length} 处改为白盒保护存放、用到时才还原（表里没有密钥，每次加固随机）：${list.slice(0, 12).map((w) => `${relative(outDir, w.file)}:${w.line}（${w.kind === 'b' ? '字节' : '字符串'} ${w.len} 字节，${w.why.startsWith('name:') ? '命名 ' + w.why.slice(5) : '传入 ' + w.why}）`).join('；')}${list.length > 12 ? ' 等' : ''}` }]
    })(),
    { level: memberCount ? 'ok' : 'info', id: 'members', msg: `成员方法名混淆：${memberCount} 个方法改为随机名（ArkGuard 保留的 @Builder 方法与系统 API 同名方法中，能证明只在本类内引用的部分；字符串里出现过、接口里声明过、可能覆写的都不改）${memberExclude.size ? `；编译验证退回 ${memberExclude.size} 个` : ''}` },
    { level: 'ok', id: 'deep', msg: `深度混淆：局部名称（参数 / 变量 / 局部函数）改名 ${totals.renamed} 个，整数常量改写 ${totals.numbers} 处，位运算表达式改写 ${totals.mba} 处，加减乘改写 ${totals.arith} 处（只改写可证明为数值的表达式）${(P.stringExclude || []).length ? `；字符串加密排除规则 ${P.stringExclude.length} 条（正则）` : ''}` },
    ...(llvmDirs.length ? [(() => {
      // 同一源文件可能被编译多次（后续 ArkGuard / 库模块编译）：按源文件取最后一条
      const last = new Map()
      if (existsSync(llvmStats)) for (const l of readFileSync(llvmStats, 'utf8').split('\n').filter(Boolean)) last.set(JSON.parse(l).src, JSON.parse(l))
      const t = [...last.values()].reduce((a, r) => ({ files: a.files + 1, funcs: a.funcs + r.funcs, sub: a.sub + r.sub, split: a.split + r.split, bcf: a.bcf + r.bcf, ind: a.ind + r.ind }), { files: 0, funcs: 0, sub: 0, split: 0, bcf: 0, ind: 0 })
      return { level: !llvmKey && llvmInd ? 'warn' : 'ok', id: 'llvm', msg: `LLVM 编译器级混淆（OHOS clang，IR 层，${llvmKey ? `只混淆关键函数 ${llvmCfg.funcs}` : '全部函数'}）：${t.files} 个源文件、${t.funcs} 个函数——指令替换 ${t.sub} 处、基本块分裂 ${t.split} 处、虚假控制流 ${t.bcf} 处、控制流间接化 ${t.ind} 处（叠加在源码级字符串加密 / 平坦化之上）${!llvmKey && llvmInd ? '。性能提示：全部混淆时原生代码运行约慢 1～2 倍，性能敏感请改为只混淆关键函数（--native-obf key --key-funcs …）' : llvmKey ? '；其余函数不经 LLVM 层，保持原性能' : ''}` }
    })()] : []),
    ...(napi.renamed.length || napi.protectedLibs.length ? [{ level: 'ok', id: 'napi', msg: `NAPI 调用层：${napi.renamed.length ? `接口名混淆 ${napi.renamed.reduce((a, r) => a + r.names.length, 0)} 个（${napi.renamed.map((r) => r.lib).join('、')}；C 注册 / 声明 / ArkTS 调用同步）` : '接口名未混淆'}${napi.skipped.length ? `，${napi.skipped.map((x) => x.lib).join('、')} 因用法无法追踪保留原名` : ''}；桥接层 hook 检测（napi 导入槽指向、napi 函数入口与磁盘比对）+ 本库代码段完整性：${napi.protectedLibs.join('、')}${napi.bridged.length ? '，命中按「注入」处置' : ''}` }] : []),
    ...(cfiles.length ? [{ level: 'ok', id: 'native', msg: `C/C++ 原生代码（${cfiles.length} 个文件）：字符串加密 ${ctotals.strings} 处，控制流平坦化 ${ctotals.cff} 段 / ${ctotals.cffStmts} 条语句（最小 2 条语句切块），虚假控制流 ${ctotals.op} 处，位运算指令替换 ${ctotals.subst} 处（运行时 volatile 密钥对，编译器无法折回）` }] : []),
    { level: excluded ? 'warn' : 'ok', id: 'rollback', msg: `编译验证 ${attempt} 次，自动回滚 ${excluded} 处` },
    { level: 'ok', id: 'arkguard', msg: arkguard === true ? 'ArkGuard 已开启（-compact -remove-log -enable-toplevel-obfuscation）' : arkguard === 'existing' ? '工程已有 ArkGuard 配置，保持原样' : '未开启 ArkGuard' },
    ...(arkguard === true && bytecodeObf ? [bytecodeObf === 'on' ? { level: 'ok', id: 'abc', msg: '方舟字节码混淆（abc 防护，华为官方）：已开启（含增强与 ArkUI 字节码混淆）' } : { level: 'info', id: 'abc', msg: `方舟字节码混淆（abc 防护）：工程兼容版本 API ${bytecodeObf.slice(5)} 低于 13，华为官方不支持，未开启（升到 API 13 及以上即自动开启）` }] : [])
  ]
  for (const har of result?.hars || []) {
    const c = harCheck(har, samples)
    findings.push({ level: c.sources || c.hits.length ? 'warn' : 'ok', id: 'har', msg: `HAR 产物 ${basename(har)}${libNote}：${c.abc ? `字节码 HAR（${c.abc} 个 .abc），不带源码` : c.sources ? `源码 HAR（${c.sources} 个 .ets，已经过字符串加密与平坦化）` : `ArkGuard 混淆后的 JS（${c.js} 个 .js + 类型声明），不带源码；代码已经过字符串加密与平坦化`}；抽查原文 ${samples.length} 段，${c.hits.length ? `仍可见 ${c.hits.length} 段：${c.hits.slice(0, 4).join(' / ')}` : '均未出现'}；导出接口名称保持不变` })
  }
  if (result?.haps?.length) {
    const c = abcCheck(result.haps[0], samples)
    findings.push({ level: c.hits.length ? 'warn' : 'ok', id: 'abc', msg: `产物复检：${c.abcFiles} 个 .abc 中抽查 ${c.checked} 段原文，${c.hits.length ? `仍能找到 ${c.hits.length} 段（多为必须保留字面量的位置）：${c.hits.slice(0, 5).join(' / ')}` : '均未出现'}` })
    // 隐私合规（权限理由 / 超范围申请 / 个人信息接口与启动即调用 / 第三方 SDK / 明文流量）：加固不改变业务行为，结论供上架与合规评估参考
    if (P.privacy !== false) for (const h of result.haps) for (const x of privacyOfHap(h, P)) findings.push({ level: x.level === 'ok' ? 'ok' : 'warn', id: x.id, msg: `合规：${x.msg}` })
  }
  for (const x of findings) log[x.level === 'warn' ? 'warn' : 'ok'](x.msg)
  // 应用标识用 bundleName（完整性令牌的受众、三端一致性按应用归组都靠它；与安卓包名 / iOS Bundle ID 对齐），工程目录名另存
  const bundleName = (() => {
    try {
      return /"bundleName"\s*:\s*"([^"]+)"/.exec(readFileSync(join(outDir, 'AppScope', 'app.json5'), 'utf8'))?.[1] || ''
    } catch {
      return ''
    }
  })()
  const rec = { buildId, platform: 'harmony-source', createdAt: new Date().toISOString(), app: { name: bundleName || basename(input), dir: basename(input) }, output: outDir, totals, expect: P.fingerprint ? { fingerprint: P.fingerprint } : {}, secrets: {}, platforms: {}, detections: Object.fromEntries(Object.entries(P.detections || {}).filter(([k, v]) => !k.startsWith('_') && v && v.action).map(([k, v]) => [k, v.action])) }
  saveBuild(rec)
  // 崩溃堆栈还原（H-07）：每个文件的「加固后行 → 原文行」映射、局部改名表，以及编译器生成的 sourceMaps 与 ArkGuard 名称缓存
  try {
    const hd = join(buildDir(buildId), 'harmony')
    mkdirSync(hd, { recursive: true })
    const lm = {}
    for (const f of files) if (f.lines && !f.skip) lm[relative(outDir, f.path).replace(/\\/g, '/')] = { lines: f.lines, renames: f.renames || {}, funcs: f.funcs || {} }
    // 堆栈还原映射（加固后行号 / 改名表 / sourceMaps / 名称缓存）：服务器部署时用主密钥加密存放
    writeMaybeSealed(join(hd, 'lines.json'), JSON.stringify(lm))
    const maps = {}
    const names = {}
    // 只取本次构建的产品 / 模式下的映射（build/<产品>/cache/<目标>/<目标>@CompileArkTS/esmodule/<模式>/）：多产品工程里其他产品的旧缓存不能混进来
    const prod = process.env.SHIELD_HARMONY_PRODUCT || 'default'
    const bmode = process.env.SHIELD_HARMONY_BUILDMODE || 'release'
    const inProd = (p) => p.replace(/\\/g, '/').includes(`/build/${prod}/`)
    for (const sm of findFiles(outDir, (p) => inProd(p) && p.replace(/\\/g, '/').includes(`@CompileArkTS/esmodule/${bmode}/`) && p.endsWith('sourceMaps.map'))) Object.assign(maps, JSON.parse(readFileSync(sm, 'utf8')))
    for (const nc of findFiles(outDir, (p) => inProd(p) && /[\\/]obfuscation[\\/]nameCache\.json$/.test(p))) Object.assign(names, JSON.parse(readFileSync(nc, 'utf8')))
    // 华为官方字节码混淆的最终名称缓存（outputs/<目标>/symbol/<模式>/<模块>-nameCache.json）：在源码级缓存之后合并，覆盖同一文件的条目
    for (const nc of findFiles(outDir, (p) => inProd(p) && p.replace(/\\/g, '/').includes(`/symbol/${bmode}/`) && /-nameCache\.json$/.test(p))) Object.assign(names, JSON.parse(readFileSync(nc, 'utf8')))
    if (!Object.keys(maps).length) log.warn(`没有找到产品 ${prod}（${bmode}）的编译器 sourceMaps，崩溃堆栈只能按加固行号映射还原`)
    writeMaybeSealed(join(hd, 'sourceMaps.json'), JSON.stringify(maps))
    writeMaybeSealed(join(hd, 'nameCache.json'), JSON.stringify(names))
  } catch (e) {
    log.warn(`崩溃堆栈还原映射保存失败：${e.message}`)
  }
  log.info(`报告：${writeReport({ kind: 'harmony-source', version: SHIELD_VERSION, buildId, createdAt: rec.createdAt, target: basename(input), ok: true, errors: 0, warns: findings.filter((x) => x.level === 'warn').length, ms: Date.now() - t0, findings, ...(assetsRep ? { assets: assetsRep } : {}) })}`)
  return { rec, result, outDir }
}

/** 模块的密钥库：白盒表（Base64）+ 各密钥的白盒 CTR 密文；用到时才还原，不缓存明文 */
function slbKeysModule(tablesB64, blobs) {
  return `// SLB-Shield 硬编码密钥白盒化（自动生成，每次加固不同）：表里没有密钥，密钥以白盒 CTR 密文存放，用到时才还原
import util from '@ohos.util';
import { WhiteBox } from './SlbWb';

const T: string = '${tablesB64}';
const E: string[] = [${blobs.join(', ')}];
let wb: WhiteBox | null = null;

function hex(s: string): Uint8Array {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(s.substring(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function raw(i: number): Uint8Array {
  if (wb === null) {
    wb = new WhiteBox(new util.Base64Helper().decodeSync(T));
  }
  const p: string[] = E[i].split(':');
  return wb.ctr(hex(p[0]), hex(p[1]));
}

function utf8(b: Uint8Array): string {
  let s = '';
  let i = 0;
  while (i < b.length) {
    const c = b[i++];
    let cp = c;
    if (c >= 0xf0) {
      cp = ((c & 7) << 18) | ((b[i] & 63) << 12) | ((b[i + 1] & 63) << 6) | (b[i + 2] & 63);
      i += 3;
    } else if (c >= 0xe0) {
      cp = ((c & 15) << 12) | ((b[i] & 63) << 6) | (b[i + 1] & 63);
      i += 2;
    } else if (c >= 0xc0) {
      cp = ((c & 31) << 6) | (b[i] & 63);
      i += 1;
    }
    s += String.fromCodePoint(cp);
  }
  b.fill(0);
  return s;
}

export class SlbKeys {
  /** 字节数组密钥（每次返回新数组，调用方用完可自行 fill(0)） */
  static b(i: number): Uint8Array {
    return raw(i);
  }

  /** 字符串密钥 */
  static s(i: number): string {
    return utf8(raw(i));
  }
}
`
}
