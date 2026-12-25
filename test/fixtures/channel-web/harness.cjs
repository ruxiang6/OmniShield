// 通信加密组件（H5 / 小程序，纯 JS）测试程序：node harness.cjs <SDK 路径> <服务端公钥> <服务器地址> <明文> <node|miniprogram|norandom>
//   node：直接 require（等同浏览器 / Node 环境）
//   miniprogram：在隔离的 vm 环境里加载——没有 crypto / TextEncoder / btoa / atob，只有异步的 wx.getRandomValues（模拟微信小程序）
//   norandom：没有任何安全随机数来源，应当明确报错
// 网络请求由本程序在 vm 外发起（小程序里对应 wx.request）；输出格式同 ChannelTest.java
const fs = require('fs')
const vm = require('vm')
const crypto = require('crypto')
const [sdk, key, base, text, mode] = process.argv.slice(2)
let SC
if (mode === 'node') SC = require(sdk)
else {
  const ctx = { BigInt, Uint8Array, Uint32Array, JSON, Math, Promise, String, Number, Date, Error, Array, Object, RegExp, parseInt, module: { exports: {} } }
  if (mode === 'miniprogram') ctx.wx = { getRandomValues: (o) => setTimeout(() => o.success({ randomValues: crypto.randomBytes(o.length).buffer }), 1) }
  ctx.globalThis = ctx
  vm.createContext(ctx)
  vm.runInContext(fs.readFileSync(sdk, 'utf8'), ctx, { filename: 'slb-channel.js' })
  SC = ctx.module.exports
  console.log('ENV ' + ['crypto', 'TextEncoder', 'btoa', 'atob'].map((k) => k + '=' + (typeof ctx[k])).join(','))
}
const post = (p, body) => fetch(base + p, { method: 'POST', headers: { 'content-type': 'application/json' }, body }).then((r) => r.text())
;(async () => {
  const ch = new SC.Client(key)
  let s
  try { s = await ch.seal('/api/pay', text) } catch (e) { console.log('SEAL-ERROR ' + e.message); return }
  console.log('REPLY ' + (await ch.open(s, await post('/api/pay', s.envelope))))
  console.log('SPARE ' + (await ch.seal('/api/pay', text)).envelope)
  const s2 = await ch.seal('/api/tamper', text)
  try { await ch.open(s2, await post('/api/tamper', s2.envelope)); console.log('TAMPER-ACCEPTED') } catch { console.log('TAMPER-REJECTED') }
  const t0 = Date.now()
  for (let i = 0; i < 5; i++) await ch.seal('/api/pay', text)
  console.log('AVG-MS ' + ((Date.now() - t0) / 5).toFixed(1))
  for (const bad of ['AAAA', key.slice(0, -8) + 'AAAAAAA=']) { try { new SC.Client(bad); console.log('BADKEY-ACCEPTED') } catch { console.log('BADKEY-REJECTED') } }
})()
