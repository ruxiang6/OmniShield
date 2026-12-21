// 脚本 / 资源加密（游戏招标 GM-028 / 040 / 041 / 042 / 044：Lua 热更脚本、Cocos JS / jsc、引擎资源，「使用时才动态解密」）：
//   适用于用 NDK AAssetManager 从 APK 读 assets 的引擎与原生代码（Cocos2d-x JS / Lua、Cocos Creator、自研引擎、内嵌 Lua 的原生游戏……）。
//   加固时：选中的 assets 文件原地加密（每个文件一个随机数，压缩照常）；
//   运行时：应用库每次 System.loadLibrary 之后壳调用原生核心，改写应用库导入表的 AAssetManager_open / AAsset_read / AAsset_getBuffer / AAsset_close 等——
//     打开加密文件后 AAsset_read 按读取位置解密，AAsset_getBuffer 返回解密后的副本（关闭时释放），明文不落盘、不经过 Java 层。
//   不加密：WebView 页面用的 .js（经 Java AssetManager 读，接管不到）——有 .html 的目录整个跳过；Unity 数据（另有资源加密）、
//   React Native 包（另有包加密）、Flutter 资源、壳自己的文件。
//   密钥：ek = HKDF(dk, 'a', 'slb-asset-e')；子密钥 k' = SHA256(ek ‖ 随机数16)；第 b 块密钥流 = SHA256(k' ‖ b(u64 LE))（与 Unity 资源加密同一构造）
import { hkdfSync } from 'crypto'
import { existsSync, readFileSync, readdirSync, statSync } from 'fs'
import { join, relative, sep } from 'path'
import { subKey, uaXor } from './unity.mjs'

export const aeKey = (dk) => Buffer.from(hkdfSync('sha256', dk, Buffer.from('a'), Buffer.from('slb-asset-e'), 32))

/** 引擎识别（按原生库名） */
export function detectEngine(dec) {
  const libs = existsSync(join(dec, 'lib')) ? readdirSync(join(dec, 'lib')).flatMap((a) => (statSync(join(dec, 'lib', a)).isDirectory() ? readdirSync(join(dec, 'lib', a)) : [])) : []
  const has = (re) => libs.some((l) => re.test(l))
  if (has(/^libcocos2djs\.so$/) || has(/^libcocos\.so$/)) return { name: 'cocos-js', libs }
  if (has(/^libcocos2dlua\.so$/)) return { name: 'cocos-lua', libs }
  if (has(/^libcocos2dcpp\.so$|^libcocos2d\.so$/)) return { name: 'cocos-cpp', libs }
  if (has(/^libunity\.so$/)) return { name: 'unity', libs }
  return { name: '', libs }
}

/** 应用库里有没有导入 AAssetManager_open（没有就接管不到读取，加密了也读不出来）：粗略按动态符号字符串判断 */
export function nativeAssetReaders(dec) {
  const out = []
  if (!existsSync(join(dec, 'lib'))) return out
  for (const a of readdirSync(join(dec, 'lib'))) {
    const d = join(dec, 'lib', a)
    if (!statSync(d).isDirectory()) continue
    for (const f of readdirSync(d)) {
      if (!f.endsWith('.so')) continue
      try {
        if (readFileSync(join(d, f)).includes(Buffer.from('\0AAssetManager_open\0'))) out.push(f)
      } catch {}
    }
  }
  return [...new Set(out)]
}

const SKIP_DIR = /^assets\/(bin\/Data\/|flutter_assets\/|www\/|public\/|web\/|h5\/|html\/)/
/** 要加密的 assets 文件（相对 APK 根）：默认 .lua / .luac / .jsc，Cocos JS 引擎再加 .js（有 .html 的目录跳过）；include / exclude 为正则串 */
export function assetEncCandidates(dec, { include = [], exclude = [], engine = '', skip = [] } = {}) {
  const root = join(dec, 'assets')
  if (!existsSync(root)) return []
  const inc = include.map((x) => new RegExp(x))
  const exc = exclude.map((x) => new RegExp(x))
  const skipSet = new Set(skip)
  const htmlDirs = new Set()
  const files = []
  const walk = (d) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name)
      if (e.isDirectory()) walk(p)
      else {
        const rel = relative(dec, p).split(sep).join('/')
        files.push(rel)
        if (/\.html?$/i.test(e.name)) htmlDirs.add(rel.slice(0, rel.lastIndexOf('/') + 1))
      }
    }
  }
  walk(root)
  const underHtml = (rel) => [...htmlDirs].some((h) => rel.startsWith(h))
  const def = engine === 'cocos-js' ? /\.(lua|luac|jsc|js)$/i : /\.(lua|luac|jsc)$/i
  return files
    .filter((rel) => !skipSet.has(rel) && !exc.some((r) => r.test(rel)))
    .filter((rel) => (inc.length && inc.some((r) => r.test(rel))) || (!SKIP_DIR.test(rel) && def.test(rel) && !underHtml(rel)))
    .filter((rel) => statSync(join(dec, ...rel.split('/'))).size > 0)
}

/** 加密一个文件内容（rel 起点 0） */
export const sealAsset = (ek, nonce, buf) => uaXor(subKey(ek, nonce), buf, 0)
