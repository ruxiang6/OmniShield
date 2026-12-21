// Unity（安卓）：
//   · IL2CPP：global-metadata.dat 存着全部类名 / 方法名 / 字符串常量，Il2CppDumper 配合 libil2cpp.so 就能还原出全部符号。
//     加密成密文（同路径同文件名，Unity 照常拷到外部存储，拷出去的也是密文）；UnityPlayer 每次 System.loadLibrary 之后插壳调用 A.u()，
//     原生核心接管应用库的 dlopen（libmain → libunity → libil2cpp 逐层接管）与 open：libil2cpp 读元数据时在内存里校验解密进 memfd，明文不落盘。
//     libil2cpp.so / libunity.so 本身随 SO 代码加壳加密。
//   · Mono：C# 代码是 Assembly-CSharp.dll（.NET IL），dnSpy 可直接反编译——只在报告里提示改用 IL2CPP。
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
