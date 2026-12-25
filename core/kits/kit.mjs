// 安全组件包（BK-065 安全键盘 + BK-083 密钥白盒）：按客户 / 应用生成一套白盒表，并输出各端 SDK。
//   out/
//     whitebox/wb.bin、wb-sm4.bin  AES / SM4（国密）白盒表（放进 App：安卓 assets、iOS bundle、鸿蒙 rawfile、H5 静态资源）
//     server/wb-key.hex          对应的 AES-128 密钥（只放服务端，务必保密）
//     server/decrypt.mjs         服务端解密示例（Node）；Java 示例见 README
//     android/slb-kit.aar        安卓：安全键盘 + 安全输入框 + 白盒（com.slbshield.kb / com.slbshield.wb）
//     c/slb_whitebox.{c,h}       C 版白盒（iOS / 安卓 NDK / 鸿蒙 NAPI）
//     harmony/*.ets              鸿蒙：白盒（AES / SM4）+ 安全键盘组件 + 国密 SDK（SlbGm：SM2 / SM3 / SM4）
//     ios/*                      iOS：白盒 + 安全键盘（Objective-C）
//     web/slb-kit.js             H5：白盒 + 安全键盘
//     server/module-sign-private.pem、sign-module.mjs   动态模块（热更新）签名私钥与签名脚本（BK-076，只放发布服务器）
//     ios/SLBModuleVerifier.{h,m}、安卓 com.slbshield.mod.ModuleVerifier   客户端模块校验（公钥编进源码）
import { createPublicKey } from 'crypto'
import { execFileSync } from 'child_process'
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'fs'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'
import { randomBytes } from 'crypto'
import { generate } from './whitebox/whitebox.mjs'
import { generateChannelKeys } from './channel/server/channel.mjs'
import { generate as generateSM4 } from './whitebox/sm4wb.mjs'
import { zipAdd } from '../cli.mjs'
import { moduleKeys, iosSources, javaSource, SERVER_SIGN_JS } from './module/module.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const walk = (d, o = []) => {
  for (const f of readdirSync(d, { withFileTypes: true })) f.isDirectory() ? walk(join(d, f.name), o) : o.push(join(d, f.name))
  return o
}

export function buildAndroidKit(t, out, extra = []) {
  const w = join(out, '.build-android')
  rmSync(w, { recursive: true, force: true })
  mkdirSync(join(w, 'classes'), { recursive: true })
  const srcs = [...extra, ...walk(join(HERE, 'keyboard', 'android', 'src')), join(HERE, 'whitebox', 'runtime', 'WhiteBox.java'), join(HERE, 'whitebox', 'runtime', 'WhiteBoxSM4.java'), join(HERE, 'whitebox', 'runtime', 'Sealer.java'), join(HERE, 'whitebox', 'runtime', 'BlockCipher.java'), join(HERE, 'whitebox', 'runtime', 'TxSign.java')].filter((f) => f.endsWith('.java'))
  execFileSync(t.javac, ['-nowarn', '-Xlint:-options', '-source', '8', '-target', '8', '-encoding', 'UTF-8', '-bootclasspath', t.androidJar, '-d', join(w, 'classes'), ...srcs], { stdio: 'pipe' })
  const jar = join(out, 'android', 'slb-kit.jar')
  mkdirSync(dirname(jar), { recursive: true })
  rmSync(jar, { force: true })
  execFileSync('jar', ['cf', jar, '-C', join(w, 'classes'), '.'])
  // AAR：classes.jar + 最小清单 + 空 R.txt
  const aw = join(w, 'aar')
  mkdirSync(aw, { recursive: true })
  copyFileSync(jar, join(aw, 'classes.jar'))
  writeFileSync(join(aw, 'AndroidManifest.xml'), '<?xml version="1.0" encoding="utf-8"?>\n<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.slbshield.kb">\n  <uses-sdk android:minSdkVersion="21" />\n  <uses-permission android:name="android.permission.HIDE_OVERLAY_WINDOWS" />\n</manifest>\n')
  writeFileSync(join(aw, 'R.txt'), '')
  writeFileSync(join(aw, 'proguard.txt'), '-keep class com.slbshield.kb.SecureInput { public *; }\n-keep class com.slbshield.kb.SecureInput$Listener { *; }\n-keep class com.slbshield.wb.WhiteBox { public *; }\n-keep class com.slbshield.mod.ModuleVerifier { public *; }\n-keep class com.slbshield.mod.ModuleVerifier$Rejected { public *; }\n')
  const aar = join(out, 'android', 'slb-kit.aar')
  rmSync(aar, { force: true })
  zipAdd(aar, aw, ['AndroidManifest.xml', 'classes.jar', 'R.txt', 'proguard.txt'])
  rmSync(w, { recursive: true, force: true })
  return { jar, aar }
}

const SERVER_JS = `// 服务端解密示例：node decrypt.mjs <base64 密文> [challenge] [aes|sm4]
// 密文 = nonce(12) ‖ AES-128-CTR / SM4-CTR(明文)，计数器块 = nonce ‖ 块号(4 字节大端，从 0 开始)
// 明文 = challenge(UTF-8) ‖ 0x00 ‖ 输入内容(UTF-8)
import { createCipheriv, createDecipheriv } from 'crypto'
import { readFileSync } from 'fs'
const keyOf = (alg) => Buffer.from(readFileSync(new URL(alg === 'sm4' ? './wb-sm4-key.hex' : './wb-key.hex', import.meta.url), 'utf8').trim(), 'hex')
export function open(b64, challenge, alg = 'aes') {
  const c = Buffer.from(b64, 'base64')
  const p = createDecipheriv(alg === 'sm4' ? 'sm4-ctr' : 'aes-128-ctr', keyOf(alg), Buffer.concat([c.subarray(0, 12), Buffer.alloc(4)])).update(c.subarray(12))
  const z = p.indexOf(0)
  if (z < 0) throw new Error('格式错误')
  const ch = p.subarray(0, z).toString('utf8')
  if (challenge !== undefined && ch !== challenge) throw new Error('challenge 不符（可能是重放）')
  return { challenge: ch, value: p.subarray(z + 1).toString('utf8') }
}

// 关键交易数据防篡改（E-07）核对：verifyTx(交易字段对象, 'ts.nonce.mac', challenge, 'aes'|'sm4', 有效期毫秒)
const esc = (v) => String(v).split('%').join('%25').split('&').join('%26').split('=').join('%3D')
export const canonicalTx = (fields, ts, nonce, challenge) => 'SLBTX1' + Object.keys(fields).sort().map((k) => '&' + esc(k) + '=' + esc(fields[k] ?? '')).join('') + '&_ts=' + ts + '&_n=' + nonce + '&_c=' + esc(challenge || '')
function cmac(alg, key, msg) {
  const enc = (b) => createCipheriv(alg === 'sm4' ? 'sm4-ecb' : 'aes-128-ecb', key, null).setAutoPadding(false).update(b)
  const sh = (b) => {
    const o = Buffer.alloc(16)
    let c = 0
    for (let i = 15; i >= 0; i--) {
      o[i] = ((b[i] << 1) | c) & 255
      c = b[i] >> 7
    }
    if (b[0] & 0x80) o[15] ^= 0x87
    return o
  }
  const k1 = sh(enc(Buffer.alloc(16)))
  const k2 = sh(k1)
  const n = Math.max(1, Math.ceil(msg.length / 16))
  const full = msg.length > 0 && msg.length % 16 === 0
  let x = Buffer.alloc(16)
  for (let i = 0; i < n; i++) {
    const blk = Buffer.alloc(16)
    msg.copy(blk, 0, i * 16, Math.min(msg.length, i * 16 + 16))
    if (i === n - 1) {
      if (full) for (let k = 0; k < 16; k++) blk[k] ^= k1[k]
      else {
        blk[msg.length - i * 16] = 0x80
        for (let k = 0; k < 16; k++) blk[k] ^= k2[k]
      }
    }
    for (let k = 0; k < 16; k++) blk[k] ^= x[k]
    x = enc(blk)
  }
  return x
}
export function verifyTx(fields, token, challenge, alg = 'aes', maxAgeMs = 5 * 60_000) {
  const [ts, nonce, mac] = String(token).split('.')
  if (!ts || !nonce || !/^[0-9a-f]{32}$/.test(mac || '')) return { ok: false, reason: 'format' }
  if (Math.abs(Date.now() - Number(ts)) > maxAgeMs) return { ok: false, reason: 'expired' }
  const want = cmac(alg, keyOf(alg), Buffer.from(canonicalTx(fields, ts, nonce, challenge)))
  return want.toString('hex') === mac ? { ok: true } : { ok: false, reason: 'tampered' }
}

if (process.argv[2] === 'tx') console.log(JSON.stringify(verifyTx(JSON.parse(process.argv[3]), process.argv[4], process.argv[5], process.argv[6] || 'aes')))
else if (process.argv[2]) console.log(JSON.stringify(open(process.argv[2], process.argv[3] || undefined, process.argv[4] || 'aes')))
`

/** 安卓通信加密组件的服务端公钥常量 */
const channelKeyJava = (b64) => `package com.slbshield.channel;\n\n/** 通信加密组件的服务端公钥（shield kit 生成；对应私钥在 server/channel-private.pem，只放服务端） */\npublic final class SlbChannelKey {\n    public static final String SERVER_KEY = "${b64}";\n    private SlbChannelKey() {}\n}\n`

export function buildKit({ out, key, sm4Key, moduleKey, platforms = ['android', 'c', 'harmony', 'ios', 'web', 'unity'], t }) {
  mkdirSync(out, { recursive: true })
  const k = key ? Buffer.from(key, 'hex') : randomBytes(16)
  if (k.length !== 16) throw new Error('--key 须为 32 位十六进制（AES-128）')
  const tables = generate(k)
  mkdirSync(join(out, 'whitebox'), { recursive: true })
  mkdirSync(join(out, 'server'), { recursive: true })
  writeFileSync(join(out, 'whitebox', 'wb.bin'), tables)
  writeFileSync(join(out, 'server', 'wb-key.hex'), k.toString('hex') + '\n', { mode: 0o600 })
  // SM4 白盒（国密）：独立密钥
  const k4 = sm4Key ? Buffer.from(sm4Key, 'hex') : randomBytes(16)
  if (k4.length !== 16) throw new Error('--sm4-key 须为 32 位十六进制')
  writeFileSync(join(out, 'whitebox', 'wb-sm4.bin'), generateSM4(k4))
  writeFileSync(join(out, 'server', 'wb-sm4-key.hex'), k4.toString('hex') + '\n', { mode: 0o600 })
  writeFileSync(join(out, 'server', 'decrypt.mjs'), SERVER_JS)
  // 动态模块签名（BK-076）：沿用 --module-key 指定的私钥（换密钥会让已发布的模块全部校验失败），否则新生成
  const mk = moduleKeys(moduleKey ? readFileSync(moduleKey, 'utf8') : existsSync(join(out, 'server', 'module-sign-private.pem')) ? readFileSync(join(out, 'server', 'module-sign-private.pem'), 'utf8') : null)
  writeFileSync(join(out, 'server', 'module-sign-private.pem'), mk.privPem, { mode: 0o600 })
  writeFileSync(join(out, 'server', 'module-sign-public.der'), mk.spki)
  writeFileSync(join(out, 'server', 'sign-module.mjs'), SERVER_SIGN_JS)
  // 通信加密组件（SlbChannel）：沿用已有的通道私钥（换密钥会让已发布的客户端全部连不上），否则新生成
  const chPem = join(out, 'server', 'channel-private.pem')
  const chKeys = existsSync(chPem) ? { privateKeyPem: readFileSync(chPem, 'utf8'), publicKeyBase64: createPublicKey(readFileSync(chPem, 'utf8')).export({ type: 'spki', format: 'der' }).toString('base64') } : generateChannelKeys()
  writeFileSync(chPem, chKeys.privateKeyPem, { mode: 0o600 })
  copyFileSync(join(HERE, 'channel', 'server', 'channel.mjs'), join(out, 'server', 'channel.mjs'))
  const res = { tables: join(out, 'whitebox', 'wb.bin'), moduleKey: join(out, 'server', 'module-sign-private.pem') }
  if (platforms.includes('android') && t) {
    const jd = join(out, '.build-mod', 'com', 'slbshield', 'mod')
    mkdirSync(jd, { recursive: true })
    writeFileSync(join(jd, 'ModuleVerifier.java'), javaSource(mk.spki))
    // 通信加密组件（安卓，与鸿蒙 / iOS 同一协议）：随 AAR 一起编译，另附源码
    const cd = join(out, '.build-mod', 'com', 'slbshield', 'channel')
    mkdirSync(cd, { recursive: true })
    copyFileSync(join(HERE, 'channel', 'android', 'SlbChannel.java'), join(cd, 'SlbChannel.java'))
    writeFileSync(join(cd, 'SlbChannelKey.java'), channelKeyJava(chKeys.publicKeyBase64))
    Object.assign(res, buildAndroidKit(t, out, [join(jd, 'ModuleVerifier.java'), join(cd, 'SlbChannel.java'), join(cd, 'SlbChannelKey.java')]))
    mkdirSync(join(out, 'android', 'src', 'com', 'slbshield', 'mod'), { recursive: true })
    copyFileSync(join(jd, 'ModuleVerifier.java'), join(out, 'android', 'src', 'com', 'slbshield', 'mod', 'ModuleVerifier.java'))
    mkdirSync(join(out, 'android', 'src', 'com', 'slbshield', 'channel'), { recursive: true })
    for (const f of ['SlbChannel.java', 'SlbChannelKey.java']) copyFileSync(join(cd, f), join(out, 'android', 'src', 'com', 'slbshield', 'channel', f))
    rmSync(join(out, '.build-mod'), { recursive: true, force: true })
  }
  if (platforms.includes('c')) {
    mkdirSync(join(out, 'c'), { recursive: true })
    for (const f of ['slb_whitebox.c', 'slb_whitebox.h', 'slb_whitebox_sm4.c', 'slb_whitebox_sm4.h']) copyFileSync(join(HERE, 'whitebox', 'runtime', f), join(out, 'c', f))
  }
  // Unity / C#：通信加密组件（纯 C# 实现，Mono / IL2CPP 都可用）
  if (platforms.includes('unity')) {
    mkdirSync(join(out, 'unity'), { recursive: true })
    copyFileSync(join(HERE, 'channel', 'unity', 'SlbChannel.cs'), join(out, 'unity', 'SlbChannel.cs'))
    writeFileSync(join(out, 'unity', 'SlbChannelKey.cs'), `// 通信加密组件的服务端公钥（shield kit 生成；对应私钥在 server/channel-private.pem，只放服务端）\nnamespace SlbChannel\n{\n    public static class SlbChannelKey\n    {\n        public const string ServerKey = "${chKeys.publicKeyBase64}";\n    }\n}\n`)
  }
  // H5 / 小程序：通信加密组件（纯 JS，不依赖 WebCrypto）
  if (platforms.includes('web')) {
    mkdirSync(join(out, 'web'), { recursive: true })
    copyFileSync(join(HERE, 'channel', 'web', 'slb-channel.js'), join(out, 'web', 'slb-channel.js'))
    writeFileSync(join(out, 'web', 'slb-channel-key.js'), `// 通信加密组件的服务端公钥（shield kit 生成；对应私钥在 server/channel-private.pem，只放服务端）\n;(function (k) { if (typeof module === 'object' && module && module.exports) module.exports = k; else (typeof globalThis !== 'undefined' ? globalThis : this).SLB_CHANNEL_SERVER_KEY = k })('${chKeys.publicKeyBase64}')\n`)
  }
  for (const [p, dir] of [['harmony', 'harmony'], ['ios', 'ios'], ['web', 'web']]) {
    if (!platforms.includes(p)) continue
    const src = join(HERE, 'keyboard', dir)
    mkdirSync(join(out, p), { recursive: true })
    if (p === 'harmony') {
      for (const f of ['WhiteBox.ets', 'WhiteBoxSM4.ets', 'TxSign.ets']) copyFileSync(join(HERE, 'whitebox', 'runtime', f), join(out, p, f))
      copyFileSync(join(HERE, 'gm', 'harmony', 'SlbGm.ets'), join(out, p, 'SlbGm.ets'))
      copyFileSync(join(HERE, 'channel', 'harmony', 'SlbChannel.ets'), join(out, p, 'SlbChannel.ets'))
      writeFileSync(join(out, p, 'SlbChannelKey.ets'), `// 通信加密组件的服务端公钥（shield kit 生成；对应私钥在 server/channel-private.pem，只放服务端）\nexport const SLB_CHANNEL_SERVER_KEY: string = '${chKeys.publicKeyBase64}';\n`)
    }
    if (p === 'ios') {
      for (const f of ['slb_whitebox.c', 'slb_whitebox.h', 'slb_whitebox_sm4.c', 'slb_whitebox_sm4.h']) copyFileSync(join(HERE, 'whitebox', 'runtime', f), join(out, p, f))
      const { h, m } = iosSources(mk.raw)
      writeFileSync(join(out, p, 'SLBModuleVerifier.h'), h)
      writeFileSync(join(out, p, 'SLBModuleVerifier.m'), m)
      for (const f of ['SLBChannel.h', 'SLBChannel.m']) copyFileSync(join(HERE, 'channel', 'ios', f), join(out, p, f))
      writeFileSync(join(out, p, 'SLBChannelKey.h'), `// 通信加密组件的服务端公钥（shield kit 生成；对应私钥在 server/channel-private.pem，只放服务端）\n#define SLB_CHANNEL_SERVER_KEY @"${chKeys.publicKeyBase64}"\n`)
    }
    if (existsSync(src)) for (const f of readdirSync(src)) copyFileSync(join(src, f), join(out, p, f))
  }
  return res
}
