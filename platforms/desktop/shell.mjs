// C-01 代码加壳：主进程代码整体加密，运行时由加载器在内存中解密执行。
// 密钥 K = HKDF(sha256(种子), sha256(加载器文件), "slb-shield/v1|" + Fuse开关)，与 platforms/desktop/runtime/loader.js 中 deriveKey() 严格对应。
import { dynamicNames } from './obfuscate.mjs'
import { createRequire } from 'module'
import { createCipheriv, createDecipheriv, createHmac, timingSafeEqual } from 'crypto'
import { NATIVE_TARGETS, buildNatives, nativeToolchains } from './native.mjs'
import { readFileSync, writeFileSync } from 'fs'
import { basename, dirname, join } from 'path'
import { PROJECT_ROOT, SHIELD_DIR, SHIELD_VERSION, aesGcmEncrypt, ensureDir, hkdf, log, rand, rel, sha256, sha256Buf } from '../../core/util.mjs'
import { expand } from './obfuscate.mjs'

const req = createRequire(join(PROJECT_ROOT, 'package.json'))

/** 只取运行时需要的那部分策略写进加载器（不把扫描规则、私钥路径等打进安装包） */
export function runtimeConfig(policy, ctx) {
  const R = policy.runtime
  return {
    version: SHIELD_VERSION,
    buildId: ctx.buildId,
    // 全部平台都有原生核心时不放种子：纯 JS 环境无法解密业务代码
    seed: ctx.native && !ctx.native.jsFallback ? '' : ctx.seed.toString('base64'),
    native: ctx.native ? ctx.native.base : '',
    wraps: ctx.native ? ctx.native.wraps : '',
    pub: ctx.publicKeyPem,
    fusePrefix: policy.shell.fusePrefix,
    guard: ctx.guardName,
    everyNCalls: policy.weave?.everyNCalls || 2048,
    intervalSeconds: R.intervalSeconds,
    recheckMinutes: policy.seal?.recheckMinutes || 0,
    detections: R.detections,
    messages: R.messages,
    server: { url: policy.server.url || '', pub: policy.server.serverPublicKey || '', pins: policy.server.pins || [], timeoutMs: policy.server.timeoutMs || 8000 }
  }
}

function buildLoader(policy, ctx) {
  const tpl = readFileSync(join(SHIELD_DIR, 'platforms', 'desktop', 'runtime', 'loader.js'), 'utf8')
  if (!tpl.includes('/*@@CFG@@*/ {}')) throw new Error('加载器模板缺少配置占位符')
  const src = tpl.replace('/*@@CFG@@*/ {}', JSON.stringify(runtimeConfig(policy, ctx)))
  const JavaScriptObfuscator = req('javascript-obfuscator')
  const out = JavaScriptObfuscator.obfuscate(`(function(){${src}\n})();`, dynamicNames({
    target: 'node',
    compact: true,
    seed: rand(4).readUInt32BE(0) || 1,
    ...policy.obfuscate.heavy,
    // 加载器体积小、只跑一次，可以开到最强
    controlFlowFlatteningThreshold: 1,
    deadCodeInjectionThreshold: 0.4,
    renameGlobals: false,
    unicodeEscapeSequence: false
  })).getObfuscatedCode()
  return Buffer.from(`${policy.obfuscate.skipMarked || ''}${out}`)
}

/**
 * 加壳。root = 项目根（含 out/）。返回加壳记录（写进构建记录，供报告与服务端使用）。
 */
export function shellAll(root, policy, ctx) {
  const P = policy.shell
  const record = { loader: '', loaderHash: '', files: [] }
  if (!P.enabled) return record
  const excl = new Set(expand(root, P.exclude))
  const targets = expand(root, P.encrypt).filter((f) => !excl.has(f) && !f.includes('/_shield/'))
  if (!targets.length) throw new Error('加壳：没有找到要加密的文件（检查 shell.encrypt）')
  // 主进程目录：跟随应用入口（DemoApp 是 out/main；其他 Electron 应用按 package.json 的 main）
  const mainDir = join(root, dirname(policy.app.mainEntry))
  const dir = ensureDir(join(mainDir, '_shield'))
  const loaderName = `${rand(5).toString('hex')}.js`
  // 原生核心：能编译的平台走原生解密；全部平台都有原生核心时，加载器里不再放任何种子（纯 JS 无法解密）
  const nativeMode = P.native || 'auto'
  const tc = nativeToolchains()
  const missing = nativeMode === 'off' ? NATIVE_TARGETS.map((t) => t.key) : NATIVE_TARGETS.filter((t) => !tc[t.tool]).map((t) => t.key)
  if (nativeMode === 'required' && missing.length) throw new Error(`原生核心缺少编译工具链：${missing.join(', ')}（Windows / Linux 需要 zig，见 README）`)
  const nativeBase = rand(5).toString('hex')
  ctx.native = { base: nativeMode === 'off' ? '' : nativeBase, wraps: nativeBase, jsFallback: missing.length > 0 }
  const loader = buildLoader(policy, ctx)
  writeFileSync(join(dir, loaderName), loader)
  const loaderHash = sha256Buf(loader)
  const master = rand(32)
  const wraps = {}
  if (nativeMode !== 'off' && missing.length < NATIVE_TARGETS.length) {
    const nat = buildNatives({ outDir: dir, base: nativeBase, loaderName, loaderHash, fusePrefix: P.fusePrefix, master, denyAccess: P.nativeDenyProcessAccess !== false })
    Object.assign(wraps, nat.wraps)
    // secret 只留在本机构建记录（与 master 一样），复检时用来完整模拟各平台原生解密
    record.native = { base: nativeBase, files: nat.files, codeHashes: nat.codeHashes, missing, secret: nat.secret }
  }
  if (missing.length) {
    if (nativeMode !== 'off') log.warn(`以下平台暂无原生核心（缺编译工具链），退回 JS 派生密钥：${missing.join(', ')}；装好 zig 后重新加固即全平台原生化`)
    const d = hkdf(sha256Buf(ctx.seed), loaderHash, `slb-shield/v1|${P.fusePrefix}`)
    wraps.js = Buffer.from(master.map((b, i) => b ^ d[i])).toString('base64')
  }
  writeFileSync(join(dir, `${nativeBase}.w`), JSON.stringify(wraps))
  for (const f of targets) {
    if (dirname(f) !== mainDir) throw new Error(`加壳只支持主进程入口所在目录（${rel(root, mainDir)}）里的文件：${rel(root, f)}`)
    const plain = readFileSync(f)
    const id = rand(8).toString('hex')
    writeFileSync(join(dir, `${id}.bin`), sealPayload(master, plain, id))
    // 原文件只剩一行：交给加载器解密执行（保留标记，兼容现有产物自检）
    writeFileSync(f, `${policy.obfuscate.skipMarked || ''}"use strict";require("./_shield/${loaderName}")(module,__filename,"${id}");\n`)
    record.files.push({ file: rel(root, f), id, size: plain.length })
    log.ok(`加壳 ${rel(root, f)}  ${(plain.length / 1024).toFixed(0)}KB → _shield/${id}.bin`)
  }
  record.loader = rel(root, join(dir, loaderName))
  record.loaderHash = loaderHash.toString('hex')
  record.wraps = rel(root, join(dir, `${nativeBase}.w`))
  record.master = master.toString('base64') // 仅留在本机构建记录里，用于加壳自检
  log.ok(`加载器 ${record.loader}  ${(loader.length / 1024).toFixed(0)}KB  sha256=${record.loaderHash.slice(0, 16)}…`)
  return record
}

/** 业务代码密文：nonce(12) | HMAC-SHA256(32) | ChaCha20 密文；与 core.c open_payload() 及加载器 JS 回退路径一致 */
export function sealPayload(master, plain, id) {
  const ek = hkdf(master, Buffer.alloc(0), 'e')
  const mk = hkdf(master, Buffer.alloc(0), 'm')
  const nonce = rand(12)
  const c = createCipheriv('chacha20', ek, Buffer.concat([Buffer.alloc(4), nonce]))
  const ct = Buffer.concat([c.update(plain), c.final()])
  const mac = createHmac('sha256', mk).update(Buffer.concat([Buffer.from(id), nonce, ct])).digest()
  return Buffer.concat([nonce, mac, ct])
}

export function openPayload(master, blob, id) {
  const ek = hkdf(master, Buffer.alloc(0), 'e')
  const mk = hkdf(master, Buffer.alloc(0), 'm')
  const nonce = blob.subarray(0, 12)
  const ct = blob.subarray(44)
  const mac = createHmac('sha256', mk).update(Buffer.concat([Buffer.from(id), nonce, ct])).digest()
  if (!timingSafeEqual(mac, blob.subarray(12, 44))) throw new Error('mac')
  const d = createDecipheriv('chacha20', ek, Buffer.concat([Buffer.alloc(4), nonce]))
  return Buffer.concat([d.update(ct), d.final()])
}

export { basename, sha256 }
