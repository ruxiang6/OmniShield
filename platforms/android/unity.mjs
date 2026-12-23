// Unity（安卓）：
//   · IL2CPP：global-metadata.dat 存着全部类名 / 方法名 / 字符串常量，Il2CppDumper 配合 libil2cpp.so 就能还原出全部符号。
//     加密成密文（同路径同文件名，Unity 照常拷到外部存储，拷出去的也是密文）；UnityPlayer 每次 System.loadLibrary 之后插壳调用 A.u()，
//     原生核心接管应用库的 dlopen（libmain → libunity → libil2cpp 逐层接管）与 open：libil2cpp 读元数据时在内存里校验解密进 memfd，明文不落盘。
//     libil2cpp.so / libunity.so 本身随 SO 代码加壳加密。
//   · Mono：C# 代码是 Assembly-CSharp.dll（.NET IL），dnSpy 可直接反编译。android.unity.encryptMono 开启时，业务程序集
//     （默认 Assembly-CSharp*.dll，android.unity.monoAssemblies 可改）并入下方「资源加密」：APK 里原地加密、不压缩存放，
//     libunity / libmonobdwgc 读 APK 时原生核心按条目内偏移解密（原生核心对应用的所有库改写文件读取导入表，两条读取路径都覆盖）。
//     限制：Mono 加载后内存里是明文程序集（Mono 运行需要），防不住内存 dump；Mono 只有 32 位（armeabi-v7a），未在设备上实测，默认关闭。
//   策略：android.unity.encryptMetadata（默认开，需要原生核心）
import { createHmac, hkdfSync, randomBytes } from 'crypto'
import { existsSync, readFileSync, readdirSync } from 'fs'
import { join } from 'path'

export const META = join('assets', 'bin', 'Data', 'Managed', 'Metadata', 'global-metadata.dat')

/** 识别 Unity：{ il2cpp: 元数据路径或 null, mono: 是否 Mono 后端 } */
export function detectUnity(dec) {
  const libs = existsSync(join(dec, 'lib')) ? readdirSync(join(dec, 'lib')).flatMap((a) => (existsSync(join(dec, 'lib', a)) ? readdirSync(join(dec, 'lib', a)) : [])) : []
  const unity = libs.includes('libunity.so')
  if (!unity) return null
  const meta = join(dec, META)
  return { il2cpp: libs.includes('libil2cpp.so') && existsSync(meta) ? meta : null, mono: existsSync(join(dec, 'assets', 'bin', 'Data', 'Managed', 'Assembly-CSharp.dll')), version: unityVersion(dec) }
}

/** Unity 版本（libunity.so 里的「2019.2.0f1」这类串）；读不出返回 null */
export function unityVersion(dec) {
  for (const a of existsSync(join(dec, 'lib')) ? readdirSync(join(dec, 'lib')) : []) {
    const f = join(dec, 'lib', a, 'libunity.so')
    if (!existsSync(f)) continue
    // libunity 里可能夹着别的版本串（第三方组件），引擎自己的版本出现次数最多；次数相同取新的
    const cnt = new Map()
    for (const m of readFileSync(f).toString('latin1').matchAll(/\b(20[1-3]\d)\.(\d{1,2})\.(\d{1,3})[abfp]\d{1,2}\b/g)) cnt.set(m[0], (cnt.get(m[0]) || 0) + 1)
    const best = [...cnt.entries()].sort((x, y) => y[1] - x[1] || y[0].localeCompare(x[0], 'en', { numeric: true }))[0]
    if (best) {
      const [maj, min] = best[0].split('.')
      return { text: best[0], major: +maj, minor: +min }
    }
  }
  return null
}

/** 元数据加密默认开启的 Unity 版本：2021 及以前——IL2CPP 先把元数据拷到外部存储、再经 libc open 按文件路径读取（实测 2019.2、2021.3）。
 *  2022 起未实测（没有可在 arm64 上运行的样本），默认不加密，避免游戏起不来；策略 android.unity.forceMetadata 可强制开启 */
export const metadataSupported = (v) => !!v && v.major <= 2021

/** 元数据密钥（与壳里 L.unity() 一致）：ek = HKDF(dk, 'u', 'slb-unity-meta-e')，mk = HKDF(dk, 'u', 'slb-unity-meta-m') */
export const metaKeys = (dk) => ({ ek: Buffer.from(hkdfSync('sha256', dk, Buffer.from('u'), Buffer.from('slb-unity-meta-e'), 32)), mk: Buffer.from(hkdfSync('sha256', dk, Buffer.from('u'), Buffer.from('slb-unity-meta-m'), 32)) })

/** 格式：'SLBM1' | 随机数(16) | 原长 u64 LE | HMAC-SHA256(mk, 密文) | 密文；密钥流第 i 块 = HMAC-SHA256(ek, 随机数 ‖ i(u32 LE)) */
export function sealMetadata(plain, ek, mk) {
  const nonce = randomBytes(16)
  const ct = Buffer.alloc(plain.length)
  const blk = Buffer.alloc(20)
  nonce.copy(blk)
  for (let i = 0, c = 0; i < plain.length; i += 32, c++) {
    blk.writeUInt32LE(c, 16)
    const ks = createHmac('sha256', ek).update(blk).digest()
    for (let k = 0; k < 32 && i + k < plain.length; k++) ct[i + k] = plain[i + k] ^ ks[k]
  }
  const len = Buffer.alloc(8)
  len.writeBigUInt64LE(BigInt(plain.length))
  return Buffer.concat([Buffer.from('SLBM1'), nonce, len, createHmac('sha256', mk).update(ct).digest(), ct])
}

/** UnityPlayer 等的 System.loadLibrary / System.load 之后插入壳调用（让原生核心接管刚加载的库）；返回 { out, n } */
export function patchUnityLoads(src, stubCls) {
  if (!/Ljava\/lang\/System;->load(Library)?\(Ljava\/lang\/String;\)V/.test(src)) return { out: src, n: 0 }
  let n = 0
  const out = src.replace(/^(\s*)(invoke-static(?:\/range)? \{[^}]*\}, Ljava\/lang\/System;->load(?:Library)?\(Ljava\/lang\/String;\)V)$/gm, (m, ind, call) => {
    n++
    return `${ind}${call}\n${ind}invoke-static {}, ${stubCls}->u()V`
  })
  return { out, n }
}

// ── Unity 资源加密（AssetStudio / UABE 等直接从 data.unity3d、AssetBundle、.resS 里导出模型 / 贴图 / 音频 / 场景）──
//   安装包内：条目原地加密、不压缩存放（apktool doNotCompress），Unity 打开自身 APK 按偏移 read 时原生核心按「条目内偏移」解密
//   热更新：shield unity-seal 把下载用的资源包加密成 'SLBA1' 文件，LoadFromFile 打开时原生核心校验解密进 memfd
//   密钥：ek = HKDF(dk, 'u', 'slb-unity-asset-e')，mk = HKDF(dk, 'u', 'slb-unity-asset-m')；子密钥 k' = SHA256(ek ‖ 随机数16)；
//        第 b 块密钥流 = SHA256(k' ‖ b(u64 LE))
import { createHash } from 'crypto'
import { statSync, openSync, readSync, closeSync, mkdirSync, writeFileSync } from 'fs'
import { homedir } from 'os'
import { relative, sep } from 'path'

export const assetKeys = (dk) => ({ ek: Buffer.from(hkdfSync('sha256', dk, Buffer.from('u'), Buffer.from('slb-unity-asset-e'), 32)), mk: Buffer.from(hkdfSync('sha256', dk, Buffer.from('u'), Buffer.from('slb-unity-asset-m'), 32)) })
export const subKey = (ek, nonce) => createHash('sha256').update(ek).update(nonce).digest()
/** 原地异或密钥流（rel：在条目 / 文件内的起始偏移） */
export function uaXor(kp, buf, rel = 0) {
  const out = Buffer.from(buf)
  const bb = Buffer.alloc(8)
  let cur = -1
  let ks
  for (let i = 0; i < out.length; i++) {
    const p = rel + i
    const b = Math.floor(p / 32)
    if (b !== cur) {
      bb.writeBigUInt64LE(BigInt(b))
      ks = createHash('sha256').update(kp).update(bb).digest()
      cur = b
    }
    out[i] ^= ks[p % 32]
  }
  return out
}
// 不加密：引擎启动配置 / 程序集清单（文本，没有美术资源）、托管代码目录（元数据另有加密）
const KEEP = /(^|\/)(boot\.config|unity_app_guid|RuntimeInitializeOnLoads\.json|ScriptingAssemblies\.json|[^/]+\.json|[^/]+\.txt|[^/]+\.xml)$/
const isUnityFS = (f) => {
  try {
    const fd = openSync(f, 'r')
    const b = Buffer.alloc(8)
    readSync(fd, b, 0, 8, 0)
    closeSync(fd)
    return b.toString('latin1', 0, 7) === 'UnityFS'
  } catch {
    return false
  }
}
/** 要加密的条目（相对 APK 根的路径）：assets/bin/Data 下的数据文件（data.unity3d、*.assets(.splitN)、*.resource、*.resS、level*、globalgamemanagers 等），
 *  以及 assets 下任何 UnityFS 资源包（StreamingAssets、Addressables 的 aa/）；exclude 为正则串数组 */
export function assetCandidates(dec, exclude = []) {
  const out = []
  const ex = exclude.map((x) => new RegExp(x))
  const walk = (d) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name)
      if (e.isDirectory()) {
        walk(p)
        continue
      }
      const rel = relative(dec, p).split(sep).join('/')
      if (ex.some((r) => r.test(rel))) continue
      if (rel.startsWith('assets/bin/Data/Managed/')) continue
      if (KEEP.test(rel)) continue
      const size = statSync(p).size
      if (!size) continue
      if (rel.startsWith('assets/bin/Data/') || isUnityFS(p)) out.push({ rel, size })
    }
  }
  if (existsSync(join(dec, 'assets'))) walk(join(dec, 'assets'))
  return out
}
/** Mono 业务程序集（相对 APK 根的路径）：assets/bin/Data/Managed 下文件名匹配 include（正则串，默认 Assembly-CSharp*.dll）的 DLL；
 *  系统库（mscorlib / System.* / Mono.*）与 Unity 引擎程序集（UnityEngine.* / Unity.*）一律不加密（体积大、无业务逻辑，也降低兼容风险） */
export const MONO_DEFAULT = ['^Assembly-CSharp(-firstpass)?\\.dll$']
const MONO_SYSTEM = /^(mscorlib|netstandard|System(\..+)?|Mono\..+|UnityEngine(\..+)?|Unity\..+)\.dll$/i
export function monoCandidates(dec, include = MONO_DEFAULT) {
  const dir = join(dec, 'assets', 'bin', 'Data', 'Managed')
  if (!existsSync(dir)) return []
  const pats = (include && include.length ? include : MONO_DEFAULT).map((x) => new RegExp(x, 'i'))
  return readdirSync(dir)
    .filter((f) => /\.dll$/i.test(f) && !MONO_SYSTEM.test(f) && pats.some((r) => r.test(f)))
    .map((f) => ({ rel: `assets/bin/Data/Managed/${f}`, size: statSync(join(dir, f)).size }))
    .filter((x) => x.size > 0)
}

/** 热更新密钥（每个应用一把，跨版本通用：热更新资源要被多个 App 版本读取，不能用每个构建各自的密钥）：
 *  策略 android.unity.hotKey（64 位十六进制 / base64）优先；否则 ~/.slb-shield/unity-keys/<包名>.key（首次自动生成，权限 600）。
 *  这把密钥要和加固工程一起备份：丢了就要重新加密全部热更新资源并发新版 */
export function hotKeyFor(pkg, policyKey = '', home = join(homedir(), '.slb-shield')) {
  if (policyKey) {
    const t = String(policyKey).trim()
    const b = /^[0-9a-f]{64}$/i.test(t) ? Buffer.from(t, 'hex') : Buffer.from(t, 'base64')
    if (b.length !== 32) throw new Error('android.unity.hotKey 要 32 字节（64 位十六进制或 base64）')
    return { key: b, file: null }
  }
  const dir = join(home, 'unity-keys')
  const file = join(dir, `${String(pkg).replace(/[^\w.-]/g, '_')}.key`)
  if (!existsSync(file)) {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    writeFileSync(file, randomBytes(32).toString('hex') + '\n', { mode: 0o600 })
  }
  const b = Buffer.from(readFileSync(file, 'utf8').trim(), 'hex')
  if (b.length !== 32) throw new Error(`热更新密钥文件损坏：${file}`)
  return { key: b, file }
}
const hotSub = (hk, tag) => createHash('sha256').update(hk).update(tag).digest()
/** 热更新资源包加密：'SLBA1' | 随机数(16) | 原长 u64 | HMAC-SHA256(SHA256(hk‖'m'), 密文) | 密文；密钥流子密钥 = SHA256(SHA256(hk‖'e') ‖ 随机数) */
export function sealHotAsset(plain, hk) {
  const nonce = randomBytes(16)
  const ct = uaXor(subKey(hotSub(hk, 'e'), nonce), plain, 0)
  const len = Buffer.alloc(8)
  len.writeBigUInt64LE(BigInt(plain.length))
  return Buffer.concat([Buffer.from('SLBA1'), nonce, len, createHmac('sha256', hotSub(hk, 'm')).update(ct).digest(), ct])
}
/** 解开（测试 / 排查用）：校验失败抛错 */
export function openHotAsset(buf, hk) {
  if (buf.toString('latin1', 0, 5) !== 'SLBA1') throw new Error('不是 SLBA1 文件')
  const nonce = buf.subarray(5, 21)
  const len = Number(buf.readBigUInt64LE(21))
  const ct = buf.subarray(61)
  if (ct.length !== len || !createHmac('sha256', hotSub(hk, 'm')).update(ct).digest().equals(buf.subarray(29, 61))) throw new Error('校验失败：密钥不对或文件被改动')
  return uaXor(subKey(hotSub(hk, 'e'), nonce), ct, 0)
}
