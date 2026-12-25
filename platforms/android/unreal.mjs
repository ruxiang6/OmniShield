// Unreal Engine（UE4 / UE5）安卓包资源加密（GM-050 / 051）：
//   UE 的游戏数据是 PAK（UE4 / UE5）与 IoStore 容器（UE5：.utoc / .ucas），UnrealPakViewer / FModel / umodel 能直接导出模型、贴图、蓝图。
//   安卓上勾选「Package game data inside .apk」时，整份 OBB 以 assets/main.obb.png（以及 patch.obb.png）存进 APK（.png 后缀让打包工具不压缩），
//   libUE4.so / libUnreal.so 运行时经 AAssetManager_open + AAsset_openFileDescriptor64 拿到 APK 的 fd 与偏移，再用 pread 按偏移读内层 zip 里的 PAK；
//   也有工程把 PAK 散放在 assets/<工程>/Content/Paks/ 下。
//   做法与 Unity 资源加密相同：这些条目原地加密、不压缩存放；原生核心登记 UE 打开的 APK fd（open / AAsset_openFileDescriptor），
//   在 read / pread / pread64 / mmap 读到加密条目时按「条目内偏移」解密，不落盘、不占额外内存。
//   不覆盖：OBB 放在外部存储（/sdcard/Android/obb，默认打包方式）或 Play Asset Delivery 资源包——那是 APK 以外的文件，报告里说明。
//   状态：没有 UE 实机样本，仿 UE 读法的演示应用（test/fixtures/android-ue）在模拟器上验证；真实 UE 游戏未实测，默认关闭（android.unreal.encryptPak）。
import { closeSync, existsSync, openSync, readSync, readdirSync, statSync } from 'fs'
import { join, relative, sep } from 'path'

const UE_LIBS = ['libUE4.so', 'libUnreal.so']

/** 识别 UE：lib/<ABI>/ 下有 libUE4.so（UE4）或 libUnreal.so（UE5）；返回 { lib, major, version, obbInApk } 或 null */
export function detectUnreal(dec) {
  const libDir = join(dec, 'lib')
  if (!existsSync(libDir)) return null
  let lib = null
  let file = null
  for (const a of readdirSync(libDir)) {
    for (const n of UE_LIBS) {
      const f = join(libDir, a, n)
      if (existsSync(f)) {
        lib = n
        file = f
        break
      }
    }
    if (lib) break
  }
  if (!lib) return null
  const assets = join(dec, 'assets')
  const obbInApk = existsSync(join(assets, 'main.obb.png'))
  return { lib, major: lib === 'libUnreal.so' ? 5 : 4, version: ueVersion(file), obbInApk }
}

/** 引擎版本（libUE4 / libUnreal 里的「++UE4+Release-4.27」「++UE5+Release-5.3」）；读不出返回 null。只看文件前 64 MB，避免整读几百 MB 的库 */
export function ueVersion(file) {
  try {
    const n = Math.min(statSync(file).size, 64 << 20)
    const b = Buffer.alloc(n)
    const fd = openSync(file, 'r')
    try {
      readSync(fd, b, 0, n, 0)
    } finally {
      closeSync(fd)
    }
    const buf = b.toString('latin1')
    const m = /\+\+UE([45])\+Release-(\d)\.(\d{1,2})/.exec(buf)
    return m ? { text: `${m[2]}.${m[3]}`, major: +m[2], minor: +m[3] } : null
  } catch {
    return null
  }
}

/** 要加密的条目（相对 APK 根）：assets/main.obb.png、assets/patch.obb.png（APK 内 OBB），以及 assets 下任意 .pak / .utoc / .ucas；exclude 为正则串 */
export function pakCandidates(dec, exclude = []) {
  const out = []
  const ex = exclude.map((x) => new RegExp(x))
  const root = join(dec, 'assets')
  if (!existsSync(root)) return out
  const walk = (d) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name)
      if (e.isDirectory()) {
        walk(p)
        continue
      }
      const rel = relative(dec, p).split(sep).join('/')
      if (ex.some((r) => r.test(rel))) continue
      const size = statSync(p).size
      if (!size) continue
      if (/^assets\/(main|patch)\.obb\.png$/.test(rel) || /\.(pak|utoc|ucas)$/i.test(rel)) out.push({ rel, size })
    }
  }
  walk(root)
  return out
}
