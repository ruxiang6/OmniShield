// React Native 包加密（安卓）：assets 里的 JS 包 / Hermes 字节码包（index.android.bundle 等）加密存放，包里只有密文。
//   · 打包时：识别 RN 包（Hermes 魔数 / Metro 包特征），压缩后用业务 DEX 密钥（绑定签名证书与原生核心）AES-GCM 加密，换随机文件名，删原文件；
//   · 业务 DEX 里 RN 读包的 JNI 调用（旧架构 CatalystInstanceImpl.jniLoadScriptFromAssets、新架构 ReactInstance.loadJSBundleFromAssets，
//     JNI 方法名不会被 R8 改）前插一句壳调用 A.rn(url)；
//   · 运行时：壳解密后交给原生核心，原生核心改写已加载应用库（libreactnative.so 等）导入表里的 AAssetManager_open / AAsset_*，
//     RN 按资源名读包时从内存拿到明文——明文不落盘，其他资源照常走系统实现。
//   · 需要原生核心；没有原生核心或找不到读包调用时不加密（否则应用读不到包），报告里说明。
//   · 策略：android.rn.encrypt（默认开）
import { existsSync, readFileSync, readdirSync, statSync } from 'fs'
import { join } from 'path'

export const HERMES_MAGIC = Buffer.from([0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f])

/** 找 assets 顶层的 RN 包：Hermes 字节码（魔数）或 Metro 打的 JS 包 */
export function findRnBundles(assets) {
  if (!existsSync(assets)) return []
  const out = []
  for (const f of readdirSync(assets)) {
    const p = join(assets, f)
    if (!/\.(bundle|jsbundle|hbc)$/i.test(f) || !statSync(p).isFile()) continue
    const head = Buffer.alloc(4096)
    const fd = readFileSync(p)
    fd.copy(head, 0, 0, Math.min(4096, fd.length))
    if (head.subarray(0, 8).equals(HERMES_MAGIC)) out.push({ name: f, kind: 'hermes', size: fd.length })
    else if (/__BUNDLE_START_TIME__|__d\(function|__r\(\d|__fbBatchedBridge/.test(fd.subarray(0, Math.min(fd.length, 1 << 20)).toString('latin1'))) out.push({ name: f, kind: 'js', size: fd.length })
  }
  return out
}

const LOADERS = /^(\s*)invoke-(static|direct|virtual|super|interface)(\/range)? \{([^}]*)\}, L[^;]+;->(jniLoadScriptFromAssets|loadJSBundleFromAssets)\(Landroid\/content\/res\/AssetManager;Ljava\/lang\/String;/gm

/** 展开 smali 调用的参数寄存器列表（含 {v3 .. v6} 范围写法） */
function regsOf(list, range) {
  const s = list.trim()
  if (!s) return []
  if (range && s.includes('..')) {
    const [a, b] = s.split('..').map((x) => x.trim())
    const p = a[0]
    const out = []
    for (let i = +a.slice(1); i <= +b.slice(1); i++) out.push(`${p}${i}`)
    return out
  }
  return s.split(',').map((x) => x.trim())
}

/** 在 RN 读包的 JNI 调用前插入壳调用（url 参数原样传入）；返回 { out, n } */
export function patchRnLoaders(src, stubCls) {
  if (!src.includes('FromAssets(Landroid/content/res/AssetManager;Ljava/lang/String;')) return { out: src, n: 0 }
  let n = 0
  const out = src.replace(LOADERS, (m, ind, kind, range, list) => {
    const regs = regsOf(list, !!range)
    const r = regs[kind === 'static' ? 1 : 2]
    if (!r) return m
    n++
    return `${ind}invoke-static/range {${r} .. ${r}}, ${stubCls}->rn(Ljava/lang/String;)V\n${m}`
  })
  return { out, n }
}
