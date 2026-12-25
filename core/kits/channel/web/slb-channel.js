/*
 * SLB-Shield 通信加密组件（H5 / 微信小程序 / 小游戏，纯 JS）：请求 / 响应报文加密，配套服务端 server/channel.mjs，
 * 与鸿蒙 / 安卓 / iOS / Unity 的 SlbChannel 同一协议。
 *   每次请求：一次性 ECC P-256 密钥对与服务端公钥做 ECDH → HKDF-SHA256（盐 = 随机数）派生请求 / 响应密钥 → AES-256-GCM；
 *   附加数据（AAD）绑定时间戳、随机数与接口路径：报文被篡改、挪到别的接口、超时或重放都会被服务端拒绝。
 *   不依赖 WebCrypto / btoa / TextEncoder（微信小程序都没有）：P-256 用 BigInt，AES / GCM / SHA-256 / HMAC / HKDF / Base64 / UTF-8 均为纯 JS。
 *   随机数：crypto.getRandomValues（浏览器 / Node）→ wx.getRandomValues（小程序，基础库 2.x）；都没有时抛错（不用 Math.random）。
 *   说明：BigInt 运算不是恒定时间；每个请求的密钥对都是一次性的，单次计时信息不足以还原服务端私钥。
 * 用法：
 *   小程序：const { Client } = require('./slb-channel.js')；网页：<script src="slb-channel.js"></script> 后用 SlbChannel.Client
 *   const ch = new Client(SERVER_KEY)                 // 服务端公钥（SPKI DER 的 Base64，shield kit 生成）
 *   const s = await ch.seal('/api/pay', JSON.stringify(body))   // s.envelope 作为请求体发送（Content-Type: application/json）
 *   const text = await ch.open(s, responseText)                // 解开服务端的加密响应；被篡改时抛错
 */
;(function (root, factory) {
  if (typeof module === 'object' && module && module.exports) module.exports = factory()
  else root.SlbChannel = factory()
})(typeof globalThis !== 'undefined' ? globalThis : typeof self !== 'undefined' ? self : this, function () {
  'use strict'
  // ── 编码 ───────────────────────────────────────────────
  var B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
  function b64e(b) {
    var s = ''
    for (var i = 0; i < b.length; i += 3) {
      var v = (b[i] << 16) | ((i + 1 < b.length ? b[i + 1] : 0) << 8) | (i + 2 < b.length ? b[i + 2] : 0)
      s += B64[(v >> 18) & 63] + B64[(v >> 12) & 63] + (i + 1 < b.length ? B64[(v >> 6) & 63] : '=') + (i + 2 < b.length ? B64[v & 63] : '=')
    }
    return s
  }
  function b64d(s) {
    s = String(s).replace(/[^A-Za-z0-9+/]/g, '')
    var out = [], v = 0, n = 0
    for (var i = 0; i < s.length; i++) {
      v = (v << 6) | B64.indexOf(s[i])
      if (++n === 4) { out.push((v >> 16) & 255, (v >> 8) & 255, v & 255); v = 0; n = 0 }
    }
    if (n === 2) out.push((v >> 4) & 255)
    if (n === 3) out.push((v >> 10) & 255, (v >> 2) & 255)
    return new Uint8Array(out)
  }
  function utf8(s) {
    var out = []
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i)
      if (c >= 0xd800 && c < 0xdc00 && i + 1 < s.length) { var d = s.charCodeAt(i + 1); if (d >= 0xdc00 && d < 0xe000) { c = 0x10000 + ((c - 0xd800) << 10) + (d - 0xdc00); i++ } }
      if (c < 0x80) out.push(c)
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63))
      else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63))
      else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63))
    }
    return new Uint8Array(out)
  }
  function unutf8(b) {
    var s = ''
    for (var i = 0; i < b.length; ) {
      var c = b[i++]
      if (c >= 0xf0) c = ((c & 7) << 18) | ((b[i++] & 63) << 12) | ((b[i++] & 63) << 6) | (b[i++] & 63)
      else if (c >= 0xe0) c = ((c & 15) << 12) | ((b[i++] & 63) << 6) | (b[i++] & 63)
      else if (c >= 0xc0) c = ((c & 31) << 6) | (b[i++] & 63)
      if (c >= 0x10000) { c -= 0x10000; s += String.fromCharCode(0xd800 + (c >> 10), 0xdc00 + (c & 1023)) } else s += String.fromCharCode(c)
    }
    return s
  }
  function cat() {
    var n = 0, i
    for (i = 0; i < arguments.length; i++) n += arguments[i].length
    var r = new Uint8Array(n), o = 0
    for (i = 0; i < arguments.length; i++) { r.set(arguments[i], o); o += arguments[i].length }
    return r
  }
  function hex(b) { var s = ''; for (var i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16); return s }

  // ── 随机数 ─────────────────────────────────────────────
  function random(n) {
    var g = typeof globalThis !== 'undefined' ? globalThis : {}
    if (g.crypto && typeof g.crypto.getRandomValues === 'function') return Promise.resolve(g.crypto.getRandomValues(new Uint8Array(n)))
    if (typeof wx !== 'undefined' && wx && typeof wx.getRandomValues === 'function')
      return new Promise(function (ok, no) { wx.getRandomValues({ length: n, success: function (r) { ok(new Uint8Array(r.randomValues)) }, fail: function (e) { no(new Error('wx.getRandomValues 失败：' + (e && e.errMsg))) } }) })
    return Promise.reject(new Error('没有安全随机数来源（crypto.getRandomValues / wx.getRandomValues）'))
  }

  // ── SHA-256 / HMAC / HKDF ──────────────────────────────
  var KT = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]
  function sha256(m) {
    var l = m.length, n = ((l + 9 + 63) >> 6) << 6, b = new Uint8Array(n), i
    b.set(m); b[l] = 128
    var hi = Math.floor(l / 0x20000000), lo = (l * 8) >>> 0
    b[n - 8] = (hi >>> 24) & 255; b[n - 7] = (hi >>> 16) & 255; b[n - 6] = (hi >>> 8) & 255; b[n - 5] = hi & 255
    b[n - 4] = (lo >>> 24) & 255; b[n - 3] = (lo >>> 16) & 255; b[n - 2] = (lo >>> 8) & 255; b[n - 1] = lo & 255
    var h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19], w = new Uint32Array(64)
    for (var o = 0; o < n; o += 64) {
      for (i = 0; i < 16; i++) w[i] = (b[o + i * 4] << 24) | (b[o + i * 4 + 1] << 16) | (b[o + i * 4 + 2] << 8) | b[o + i * 4 + 3]
      for (i = 16; i < 64; i++) { var x = w[i - 15], y = w[i - 2]; w[i] = (w[i - 16] + (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) + w[i - 7] + (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10))) >>> 0 }
      var A = h[0], B = h[1], C = h[2], D = h[3], E = h[4], F = h[5], G = h[6], H = h[7]
      for (i = 0; i < 64; i++) {
        var t1 = (H + (((E >>> 6) | (E << 26)) ^ ((E >>> 11) | (E << 21)) ^ ((E >>> 25) | (E << 7))) + ((E & F) ^ (~E & G)) + KT[i] + w[i]) >>> 0
        var t2 = ((((A >>> 2) | (A << 30)) ^ ((A >>> 13) | (A << 19)) ^ ((A >>> 22) | (A << 10))) + ((A & B) ^ (A & C) ^ (B & C))) >>> 0
        H = G; G = F; F = E; E = (D + t1) >>> 0; D = C; C = B; B = A; A = (t1 + t2) >>> 0
      }
      h[0] = (h[0] + A) >>> 0; h[1] = (h[1] + B) >>> 0; h[2] = (h[2] + C) >>> 0; h[3] = (h[3] + D) >>> 0; h[4] = (h[4] + E) >>> 0; h[5] = (h[5] + F) >>> 0; h[6] = (h[6] + G) >>> 0; h[7] = (h[7] + H) >>> 0
    }
    var r = new Uint8Array(32)
    for (i = 0; i < 8; i++) { r[i * 4] = h[i] >>> 24; r[i * 4 + 1] = (h[i] >>> 16) & 255; r[i * 4 + 2] = (h[i] >>> 8) & 255; r[i * 4 + 3] = h[i] & 255 }
    return r
  }
  function hmac(k, m) {
    if (k.length > 64) k = sha256(k)
    var ip = new Uint8Array(64 + m.length), op = new Uint8Array(96)
    for (var i = 0; i < 64; i++) { var kb = i < k.length ? k[i] : 0; ip[i] = kb ^ 0x36; op[i] = kb ^ 0x5c }
    ip.set(m, 64); op.set(sha256(ip), 64)
    return sha256(op)
  }
  function hkdf(ikm, salt, info) { return hmac(hmac(salt, ikm), cat(utf8(info), new Uint8Array([1]))) }

  // ── AES-256（只需加密方向：CTR 与 GHASH 用）────────────
  var SBOX = new Uint8Array(256)
  ;(function () {
    var p = 1, q = 1
    do {
      p = p ^ ((p << 1) & 255) ^ (p & 0x80 ? 0x1b : 0)
      q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 255; if (q & 0x80) q ^= 0x09
      var x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4))
      SBOX[p] = (x ^ 0x63) & 255
    } while (p !== 1)
    SBOX[0] = 0x63
  })()
  function xt(a) { return ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 255 }
  function expand(key) {
    var w = new Uint8Array(240), rc = 1, i
    w.set(key)
    for (i = 32; i < 240; i += 4) {
      var t = [w[i - 4], w[i - 3], w[i - 2], w[i - 1]]
      if (i % 32 === 0) { t = [SBOX[t[1]] ^ rc, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]]; rc = xt(rc) }
      else if (i % 32 === 16) t = [SBOX[t[0]], SBOX[t[1]], SBOX[t[2]], SBOX[t[3]]]
      for (var j = 0; j < 4; j++) w[i + j] = w[i - 32 + j] ^ t[j]
    }
    return w
  }
  function aesBlock(w, inp) {
    var s = new Uint8Array(16), t = new Uint8Array(16), r, c, i
    for (i = 0; i < 16; i++) s[i] = inp[i] ^ w[i]
    for (r = 1; r <= 14; r++) {
      for (i = 0; i < 16; i++) t[i] = SBOX[s[(i + 4 * (i % 4)) % 16]] // SubBytes + ShiftRows（列主序）
      if (r < 14) for (c = 0; c < 4; c++) {
        var a0 = t[c * 4], a1 = t[c * 4 + 1], a2 = t[c * 4 + 2], a3 = t[c * 4 + 3], e = a0 ^ a1 ^ a2 ^ a3
        s[c * 4] = a0 ^ e ^ xt(a0 ^ a1); s[c * 4 + 1] = a1 ^ e ^ xt(a1 ^ a2); s[c * 4 + 2] = a2 ^ e ^ xt(a2 ^ a3); s[c * 4 + 3] = a3 ^ e ^ xt(a3 ^ a0)
      }
      else s.set(t)
      for (i = 0; i < 16; i++) s[i] ^= w[r * 16 + i]
    }
    return s
  }

  // ── AES-256-GCM（96 位 IV、128 位标签）──────────────────
  function gfmul(x, h) {
    var z = new Uint8Array(16), v = h.slice(), i, k
    for (i = 0; i < 128; i++) {
      if (x[i >> 3] & (0x80 >> (i & 7))) for (k = 0; k < 16; k++) z[k] ^= v[k]
      var lsb = v[15] & 1
      for (k = 15; k > 0; k--) v[k] = (v[k] >> 1) | ((v[k - 1] & 1) << 7)
      v[0] >>= 1
      if (lsb) v[0] ^= 0xe1
    }
    x.set(z)
  }
  function ghash(x, h, d) { for (var i = 0; i < d.length; i += 16) { for (var k = 0; k < 16 && i + k < d.length; k++) x[k] ^= d[i + k]; gfmul(x, h) } }
  function gcm(enc, key, iv, aad, input) {
    var w = expand(key), h = aesBlock(w, new Uint8Array(16)), j0 = new Uint8Array(16), n = enc ? input.length : input.length - 16
    if (n < 0) return null
    j0.set(iv); j0[15] = 1
    var ek0 = aesBlock(w, j0), ctr = j0.slice(), body = new Uint8Array(n)
    for (var i = 0; i < n; i += 16) {
      for (var k = 15; k >= 12; k--) { ctr[k] = (ctr[k] + 1) & 255; if (ctr[k]) break }
      var ks = aesBlock(w, ctr)
      for (k = 0; k < 16 && i + k < n; k++) body[i + k] = input[i + k] ^ ks[k]
    }
    var ct = enc ? body : input.subarray(0, n), x = new Uint8Array(16), lens = new Uint8Array(16)
    ghash(x, h, aad); ghash(x, h, ct)
    var al = aad.length * 8, cl = n * 8
    for (k = 0; k < 4; k++) { lens[7 - k] = (al >>> (8 * k)) & 255; lens[15 - k] = (cl >>> (8 * k)) & 255 }
    lens[3] = Math.floor(al / 0x100000000) & 255; lens[11] = Math.floor(cl / 0x100000000) & 255
    ghash(x, h, lens)
    for (k = 0; k < 16; k++) x[k] ^= ek0[k]
    if (enc) return cat(body, x)
    var d = 0
    for (k = 0; k < 16; k++) d |= x[k] ^ input[n + k]
    return d ? null : body
  }

  // ── P-256（BigInt，雅可比坐标）──────────────────────────
  var P = BigInt('0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff')
  var N = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551')
  var Bc = BigInt('0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b')
  var GX = BigInt('0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296')
  var GY = BigInt('0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5')
  var Z0 = BigInt(0), Z1 = BigInt(1), Z2 = BigInt(2), Z3 = BigInt(3), Z4 = BigInt(4), Z8 = BigInt(8)
  function md(a) { a %= P; return a < Z0 ? a + P : a }
  function pow(b, e) { var r = Z1; b = md(b); while (e > Z0) { if (e & Z1) r = (r * b) % P; b = (b * b) % P; e >>= Z1 } return r }
  function toBig(b) { var v = Z0; for (var i = 0; i < b.length; i++) v = (v << Z8) | BigInt(b[i]); return v }
  function toBytes(v) { var r = new Uint8Array(32); for (var i = 31; i >= 0; i--) { r[i] = Number(v & BigInt(255)); v >>= Z8 } return r }
  function onCurve(x, y) { return x >= Z0 && y >= Z0 && x < P && y < P && md(y * y) === md(x * x * x - Z3 * x + Bc) }
  function dbl(p) {
    var X = p[0], Y = p[1], Z = p[2]
    if (Z === Z0 || Y === Z0) return [Z0, Z1, Z0]
    var delta = md(Z * Z), gamma = md(Y * Y), beta = md(X * gamma), alpha = md(Z3 * (X - delta) * (X + delta))
    var X3 = md(alpha * alpha - Z8 * beta)
    return [X3, md(alpha * (Z4 * beta - X3) - Z8 * gamma * gamma), md((Y + Z) * (Y + Z) - gamma - delta)]
  }
  function add(p, x2, y2) {
    var X1 = p[0], Y1 = p[1], Z1v = p[2]
    if (Z1v === Z0) return [x2, y2, Z1]
    var z1s = md(Z1v * Z1v), u2 = md(x2 * z1s), s2 = md(y2 * z1s * Z1v)
    if (X1 === u2) return Y1 === s2 ? dbl(p) : [Z0, Z1, Z0]
    var h = md(u2 - X1), r = md(s2 - Y1), hh = md(h * h), hhh = md(hh * h)
    var X3 = md(r * r - hhh - Z2 * X1 * hh)
    return [X3, md(r * (X1 * hh - X3) - Y1 * hhh), md(h * Z1v)]
  }
  function mul(k, x, y) {
    var R = [Z0, Z1, Z0]
    for (var i = BigInt(k.toString(2).length - 1); i >= Z0; i--) { R = dbl(R); if ((k >> i) & Z1) R = add(R, x, y) }
    if (R[2] === Z0) throw new Error('ECDH 结果为无穷远点')
    var zi = pow(R[2], P - Z2), zi2 = md(zi * zi)
    return [md(R[0] * zi2), md(R[1] * zi2 * zi)]
  }
  var SPKI = new Uint8Array([0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00])

  // ── 对外接口 ───────────────────────────────────────────
  function Client(serverKeyBase64) {
    var der = b64d(serverKeyBase64)
    if (der.length !== 91 || der[26] !== 4) throw new Error('服务端公钥无效')
    for (var i = 0; i < 26; i++) if (der[i] !== SPKI[i]) throw new Error('服务端公钥无效')
    this.sx = toBig(der.subarray(27, 59))
    this.sy = toBig(der.subarray(59, 91))
    if (!onCurve(this.sx, this.sy)) throw new Error('服务端公钥不在 P-256 曲线上')
  }
  Client.prototype.seal = function (path, plaintext, t) {
    var self = this
    t = t || Date.now()
    return random(40 + 16 + 12).then(function (rnd) {
      var d = toBig(rnd.subarray(0, 40)) % (N - Z1) + Z1
      var pub = mul(d, GX, GY), shared = toBytes(mul(d, self.sx, self.sy)[0])
      var nonce = rnd.subarray(40, 56), iv = rnd.subarray(56, 68), n = hex(nonce)
      var reqKey = hkdf(shared, nonce, 'slb-channel/v1 request'), respKey = hkdf(shared, nonce, 'slb-channel/v1 response')
      var ct = gcm(true, reqKey, iv, utf8('slb-channel/v1|' + t + '|' + n + '|' + path), utf8(plaintext))
      var envelope = JSON.stringify({ v: 1, k: b64e(cat(SPKI, new Uint8Array([4]), toBytes(pub[0]), toBytes(pub[1]))), t: t, n: n, p: path, i: b64e(iv), c: b64e(ct) })
      return { envelope: envelope, respKey: respKey }
    })
  }
  Client.prototype.open = function (sealed, response) {
    return Promise.resolve().then(function () {
      var r = typeof response === 'string' ? JSON.parse(response) : response
      if (!r || typeof r.i !== 'string' || typeof r.c !== 'string') throw new Error('响应不是加密信封')
      var iv = b64d(r.i)
      if (iv.length !== 12) throw new Error('响应不是加密信封')
      var pt = gcm(false, sealed.respKey, iv, utf8('slb-channel/v1|response'), b64d(r.c))
      if (!pt) throw new Error('响应被篡改或密钥不符')
      return unutf8(pt)
    })
  }
  return { Client: Client, _test: { aesBlock: aesBlock, expand: expand, gcm: gcm, sha256: sha256, hmac: hmac, utf8: utf8, unutf8: unutf8, b64e: b64e, b64d: b64d } }
})
