// 安卓包内嵌 H5（混合应用：Cordova 的 assets/www、Capacitor 的 assets/public、assets/h5、assets/web* 等）：
// 找到包里的 H5 目录，套用 H5 加固——JS 混淆（控制流平坦化、字符串加密等）+ 资源加密（缺失项 B10：页面与静态引用的 JS / CSS 加密进加载页，
// assets 里只有密文）。不加域名绑定（包内页面经 file:// 或 https://localhost 加载）。
//   · Cordova / Capacitor 的运行时（cordova.js、cordova_plugins.js、plugins/）不动：cordova.js 靠自己的 <script src> 推算插件目录；
//   · uni-app（assets/apps/__UNI__*/www）：逻辑层脚本由框架原生运行时直接读取、不经页面加载，不处理，只在报告里说明；
//   · 策略：android.h5.enable（默认开）、android.h5.encrypt（资源加密，默认开）、android.h5.web（覆盖 H5 加固选项）
import { existsSync, readFileSync, readdirSync, renameSync, rmSync, statSync } from 'fs'
import { join, relative } from 'path'

const toPosix = (p) => p.split('\\').join('/')

/** 找包里的 H5 根目录（含 .html 的目录；外层目录优先，里面的不重复算）；uni-app 单列 */
export function findEmbeddedH5(assets) {
  const roots = []
  const uni = []
  const visit = (d, depth) => {
    if (depth > 5) return
    let ents
    try {
      ents = readdirSync(d, { withFileTypes: true })
    } catch {
      return
    }
    const rel = toPosix(relative(assets, d))
    if (/(^|\/)apps\/__UNI__[^/]+(\/|$)/.test(rel) || (existsSync(join(d, 'manifest.json')) && /"id"\s*:\s*"__UNI__/.test(readFileSync(join(d, 'manifest.json'), 'utf8')))) {
      uni.push(rel)
      return
    }
    if (ents.some((e) => e.isFile() && /\.html?$/i.test(e.name)) && ents.some((e) => e.isFile() && /^index\.html?$/i.test(e.name))) {
      roots.push(d)
      return
    }
    for (const e of ents) if (e.isDirectory() && !/^(plugins|node_modules|cordova-js-src)$/.test(e.name)) visit(join(d, e.name), depth + 1)
  }
  if (existsSync(assets)) visit(assets, 0)
  return { roots, uni: [...new Set(uni.map((u) => u.replace(/(apps\/__UNI__[^/]+).*/, '$1')))] }
}

export async function hardenEmbeddedH5(assets, policy, F) {
  const H = policy.android?.h5 || {}
  if (H.enable === false) return []
  const { roots, uni } = findEmbeddedH5(assets)
  for (const u of uni) F.add('warn', 'h5', `检测到 uni-app（assets/${u}）：逻辑层脚本由框架原生运行时直接读取，未做混淆 / 加密；请在 HBuilderX 里开启 uni-app 自带的 JS 加密，或改用源码级加固`)
  if (!roots.length) return []
  const { hardenWeb } = await import('../web/harden.mjs')
  const done = []
  for (const root of roots) {
    const rel = toPosix(relative(join(assets, '..'), root))
    const tmp = `${root}.slbh5`
    const pol = { ...policy, web: { ...(policy.web || {}), ...(H.web || {}), domains: [], encrypt: H.encrypt !== false, shell: false } }
    const r = await hardenWeb(root, pol, { out: tmp, embedded: true })
    rmSync(root, { recursive: true, force: true })
    renameSync(tmp, root)
    const e = r.stats.encrypt
    if (r.stats.encryptNote) F.add('warn', 'h5', `内嵌 H5（${rel}）：${r.stats.encryptNote}`)
    F.add('ok', 'h5', `内嵌 H5（${rel}）：混淆 ${r.stats.files} 个 JS${r.stats.inline ? `、${r.stats.inline} 段内联脚本` : ''}（第三方库与 Cordova 运行时 ${r.stats.skipped} 个未处理）${e ? `；资源加密 ${e.pages} 个页面（连同 ${e.scripts} 个 JS、${e.styles} 个 CSS），包内只有密文，运行时解密校验后执行` : ''}`)
    if (e?.kept?.length) F.add('warn', 'h5', `内嵌 H5（${rel}）：${e.kept.length} 个文件别处还按文件名引用（可能是动态加载），保留混淆后的原文件：${e.kept.slice(0, 6).join('、')}`)
    done.push({ root: rel, stats: r.stats })
  }
  return done
}
