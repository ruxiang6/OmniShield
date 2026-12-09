/*! SLB-Shield 安全组件（H5）：密钥白盒 + 安全键盘。
 *  键盘按键画在 canvas 上（DOM 里没有按键文字），每次弹出随机布局；只接受用户真实触摸 / 点击（脚本伪造的事件 isTrusted=false 一律忽略）；
 *  输入内容只在闭包里按字符加随机掩码保存，页面上没有 input 元素、没有 value；取值只能白盒加密（seal），明文不交给业务代码。
 *  用法：
 *    const wb = await SLBKit.WhiteBox.load('/wb.bin')
 *    const pwd = SLBKit.secureInput(document.getElementById('pwd'), { mode: 'full' | 'number', shuffleLetters: true, maxLength: 20, hint: '登录密码' })
 *    const cipher = pwd.seal(wb, challenge)   // base64：nonce(12) ‖ AES-128-CTR(challenge ‖ 0x00 ‖ 输入)
 */
;(function (root) {
  'use strict'
  var SR = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11]
  var XT = 4 + 9 * 16 * 256 * 4
  var FT = XT + 9 * 4 * 8 * 3 * 256
  var SIZE = FT + 16 * 256

  function WhiteBox(t) {
    if (!(t instanceof Uint8Array) || t.length !== SIZE || ((t[0] | (t[1] << 8) | (t[2] << 16) | (t[3] << 24)) >>> 0) !== 0x31414257) throw new Error('whitebox table')
    this.t = t
    this.tt = new Uint32Array(9 * 16 * 256)
    for (var i = 0; i < this.tt.length; i++) {
      var o = 4 + i * 4
      this.tt[i] = (t[o] | (t[o + 1] << 8) | (t[o + 2] << 16) | (t[o + 3] << 24)) >>> 0
    }
  }
  WhiteBox.load = function (url) {
    return fetch(url).then(function (r) {
      if (!r.ok) throw new Error('whitebox ' + r.status)
      return r.arrayBuffer()
    }).then(function (b) {
      return new WhiteBox(new Uint8Array(b))
    })
  }
  WhiteBox.prototype.encryptBlock = function (inp) {
    var s = new Uint8Array(16), x = new Uint8Array(16), t = this.t, tt = this.tt, i, r, j, n
    for (i = 0; i < 16; i++) s[i] = inp[i]
    for (r = 0; r < 9; r++) {
      for (i = 0; i < 16; i++) x[i] = s[SR[i]]
      var o = new Uint8Array(16)
      for (j = 0; j < 4; j++) {
        var tb = (r * 16 + 4 * j) * 256
        var a = tt[tb + x[4 * j]], b = tt[tb + 256 + x[4 * j + 1]], c = tt[tb + 512 + x[4 * j + 2]], d = tt[tb + 768 + x[4 * j + 3]]
        for (n = 0; n < 8; n++) {
          var base = XT + ((r * 4 + j) * 8 + n) * 3 * 256, sh = 4 * n
          var p = t[base + ((((a >>> sh) & 15) << 4) | ((b >>> sh) & 15))]
          var q = t[base + 256 + ((((c >>> sh) & 15) << 4) | ((d >>> sh) & 15))]
          var v = t[base + 512 + ((p << 4) | q)]
          o[4 * j + (n >> 1)] |= n & 1 ? v << 4 : v
        }
      }
      s = o
    }
    var res = new Uint8Array(16)
    for (i = 0; i < 16; i++) res[i] = t[FT + i * 256 + s[SR[i]]]
    s.fill(0)
    x.fill(0)
    return res
  }
  WhiteBox.prototype.ctr = function (nonce, data) {
    var out = new Uint8Array(data.length), cb = new Uint8Array(16)
    cb.set(nonce.subarray(0, 12))
    for (var off = 0, n = 0; off < data.length; off += 16, n++) {
      cb[12] = (n >>> 24) & 255
      cb[13] = (n >>> 16) & 255
      cb[14] = (n >>> 8) & 255
      cb[15] = n & 255
      var ks = this.encryptBlock(cb)
      for (var k = 0; k < 16 && off + k < data.length; k++) out[off + k] = data[off + k] ^ ks[k]
    }
    return out
  }
  WhiteBox.prototype.seal = function (plain) {
    var nonce = new Uint8Array(12)
    crypto.getRandomValues(nonce)
    var c = this.ctr(nonce, plain), r = new Uint8Array(12 + c.length)
    r.set(nonce)
    r.set(c, 12)
    return r
  }

  // SM4 白盒（国密）：用法同 WhiteBox
  var SR4 = 8 * 6 * 256 + 4 * 256 * 4, OUT4 = 4 + 32 * SR4, SIZE4 = OUT4 + 4 * 8 * 16
  function WhiteBoxSM4(t) {
    if (!(t instanceof Uint8Array) || t.length !== SIZE4 || t[0] !== 87 || t[1] !== 66 || t[2] !== 83 || t[3] !== 49) throw new Error('sm4 whitebox table')
    this.t = t
  }
  WhiteBoxSM4.load = function (url) {
    return fetch(url).then(function (r) {
      if (!r.ok) throw new Error('whitebox ' + r.status)
      return r.arrayBuffer()
    }).then(function (b) {
      return new WhiteBoxSM4(new Uint8Array(b))
    })
  }
  WhiteBoxSM4.prototype.encryptBlock = function (inp) {
    var t = this.t, X = [], r, n, w
    var u32 = function (o) { return (t[o] | (t[o + 1] << 8) | (t[o + 2] << 16) | (t[o + 3] << 24)) >>> 0 }
    for (var i = 0; i < 4; i++) X.push(((inp[4 * i] << 24) | (inp[4 * i + 1] << 16) | (inp[4 * i + 2] << 8) | inp[4 * i + 3]) >>> 0)
    for (r = 0; r < 32; r++) {
      var base = 4 + r * SR4, a = X[r], b = X[r + 1], c = X[r + 2], d = X[r + 3], y = 0, nw = 0, xb, s
      for (n = 0; n < 8; n++) {
        xb = base + n * 1536
        s = 4 * n
        var t1 = t[xb + ((((b >>> s) & 15) << 4) | ((c >>> s) & 15))]
        y = (y | (t[xb + 256 + ((t1 << 4) | ((d >>> s) & 15))] << s)) >>> 0
      }
      var tb = base + 12288
      var q0 = u32(tb + (y & 255) * 4), q1 = u32(tb + (256 + ((y >>> 8) & 255)) * 4), q2 = u32(tb + (512 + ((y >>> 16) & 255)) * 4), q3 = u32(tb + (768 + (y >>> 24)) * 4)
      for (n = 0; n < 8; n++) {
        xb = base + n * 1536
        s = 4 * n
        var p = t[xb + 512 + ((((q0 >>> s) & 15) << 4) | ((q1 >>> s) & 15))]
        var q = t[xb + 768 + ((((q2 >>> s) & 15) << 4) | ((q3 >>> s) & 15))]
        var u = t[xb + 1024 + ((p << 4) | q)]
        nw = (nw | (t[xb + 1280 + ((u << 4) | ((a >>> s) & 15))] << s)) >>> 0
      }
      X.push(nw)
    }
    var out = new Uint8Array(16)
    for (w = 0; w < 4; w++) {
      var v = 0, x = X[35 - w]
      for (n = 0; n < 8; n++) v = (v | (t[OUT4 + (w * 8 + n) * 16 + ((x >>> (4 * n)) & 15)] << (4 * n))) >>> 0
      out[4 * w] = (v >>> 24) & 255
      out[4 * w + 1] = (v >>> 16) & 255
      out[4 * w + 2] = (v >>> 8) & 255
      out[4 * w + 3] = v & 255
    }
    return out
  }
  WhiteBoxSM4.prototype.ctr = WhiteBox.prototype.ctr
  WhiteBoxSM4.prototype.seal = WhiteBox.prototype.seal

  function rnd(n) {
    var a = new Uint32Array(1)
    crypto.getRandomValues(a)
    return a[0] % n
  }
  function shuffle(a) {
    for (var i = a.length - 1; i > 0; i--) {
      var j = rnd(i + 1), t = a[i]
      a[i] = a[j]
      a[j] = t
    }
    return a
  }
  function b64(u) {
    var s = ''
    for (var i = 0; i < u.length; i++) s += String.fromCharCode(u[i])
    return btoa(s)
  }
  var SYMBOLS = '!@#$%^&*()-_=+[]{};:\'",.<>/?`~\\|'

  function secureInput(host, opts) {
    opts = opts || {}
    var mode = opts.mode === 'number' ? 'number' : 'full'
    var maxLen = opts.maxLength || 20
    var buf = [], mask = []
    var upper = false, symbols = false, layout = [], panel = null, canvas = null
    var dpr = root.devicePixelRatio || 1
    host.setAttribute('aria-hidden', 'true')
    host.style.userSelect = 'none'
    host.style.webkitUserSelect = 'none'
    host.style.cursor = 'text'
    var show = document.createElement('span')
    host.textContent = ''
    host.appendChild(show)
    function render() {
      show.textContent = buf.length ? new Array(buf.length + 1).join('●') : opts.hint || ''
      show.style.color = buf.length ? '#111' : '#9ca3af'
      if (opts.onChange) opts.onChange(buf.length)
    }
    function keys() {
      var rows = []
      if (mode === 'number') {
        var d = shuffle('0123456789'.split(''))
        for (var r = 0; r < 3; r++) rows.push(d.slice(r * 3, r * 3 + 3).map(function (c) { return { l: c, c: c, w: 1 } }))
        rows.push([{ l: '删除', c: -1, w: 1 }, { l: d[9], c: d[9], w: 1 }, { l: '完成', c: -2, w: 1 }])
      } else if (symbols) {
        var s = SYMBOLS.split('')
        if (opts.shuffleLetters) shuffle(s)
        for (var i = 0; i < 3; i++) rows.push(s.slice(i * 10, i * 10 + 10).map(function (c) { return { l: c, c: c, w: 1 } }))
        if (s.length > 30) rows[2] = rows[2].concat(s.slice(30).map(function (c) { return { l: c, c: c, w: 1 } }))
        rows.push([{ l: 'ABC', c: -5, w: 1.5 }, { l: '删除', c: -1, w: 1.5 }, { l: '完成', c: -2, w: 1.5 }])
      } else {
        var lr = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm']
        if (opts.shuffleLetters) {
          var all = shuffle('qwertyuiopasdfghjklzxcvbnm'.split('')).join('')
          lr = [all.slice(0, 10), all.slice(10, 19), all.slice(19)]
        }
        rows.push(shuffle('1234567890'.split('')).map(function (c) { return { l: c, c: c, w: 1 } }))
        lr.forEach(function (row, ri) {
          var k = row.split('').map(function (c) {
            c = upper ? c.toUpperCase() : c
            return { l: c, c: c, w: 1 }
          })
          if (ri === 2) k = [{ l: upper ? '小写' : '大写', c: -3, w: 1.5 }].concat(k, [{ l: '删除', c: -1, w: 1.5 }])
          rows.push(k)
        })
        rows.push([{ l: '符号', c: -4, w: 1.5 }, { l: '空格', c: ' ', w: 4 }, { l: '完成', c: -2, w: 1.5 }])
      }
      return rows
    }
    function draw() {
      var W = root.innerWidth, rh = 48, gap = 4, rows = keys()
      var H = rows.length * rh + gap * 2
      canvas.width = W * dpr
      canvas.height = H * dpr
      canvas.style.width = W + 'px'
      canvas.style.height = H + 'px'
      var g = canvas.getContext('2d')
      g.setTransform(dpr, 0, 0, dpr, 0, 0)
      g.fillStyle = '#d1d5db'
      g.fillRect(0, 0, W, H)
      var maxW = 0
      rows.forEach(function (r) { maxW = Math.max(maxW, r.reduce(function (a, k) { return a + k.w }, 0)) })
      var unit = (W - gap) / maxW, y = gap
      layout = []
      rows.forEach(function (r) {
        var sw = r.reduce(function (a, k) { return a + k.w }, 0), x = (W - sw * unit) / 2 + gap / 2
        r.forEach(function (k) {
          var rect = { x: x + gap / 2, y: y, w: k.w * unit - gap, h: rh - gap, k: k }
          layout.push(rect)
          g.fillStyle = '#fff'
          g.fillRect(rect.x, rect.y, rect.w, rect.h)
          g.fillStyle = '#111827'
          g.font = (String(k.l).length > 1 ? 15 : 20) + 'px sans-serif'
          g.textAlign = 'center'
          g.textBaseline = 'middle'
          g.fillText(k.l, rect.x + rect.w / 2, rect.y + rect.h / 2)
          x += k.w * unit
        })
        y += rh
      })
      if (opts.debug) {
        var b = canvas.getBoundingClientRect()
        opts.debug(layout.map(function (r) { return { c: r.k.c, x: b.left + r.x + r.w / 2, y: b.top + r.y + r.h / 2 } }))
      }
    }
    function press(k) {
      if (k.c === -1) {
        if (buf.length) {
          buf.pop()
          mask.pop()
        }
      } else if (k.c === -2) return hide(true)
      else if (k.c === -3) {
        upper = !upper
        return draw()
      } else if (k.c === -4 || k.c === -5) {
        symbols = k.c === -4
        return draw()
      } else if (buf.length < maxLen) {
        var m = rnd(0xffff)
        mask.push(m)
        buf.push(String(k.c).charCodeAt(0) ^ m)
      }
      render()
    }
    function onUp(e) {
      e.preventDefault()
      if (!e.isTrusted) return // 脚本伪造的事件
      var b = canvas.getBoundingClientRect(), x = e.clientX - b.left, y = e.clientY - b.top
      for (var i = 0; i < layout.length; i++) {
        var r = layout[i]
        if (x >= r.x && x <= r.x + r.w && y >= r.y && y <= r.y + r.h) return press(r.k)
      }
    }
    function showKb() {
      if (!panel) {
        panel = document.createElement('div')
        panel.setAttribute('aria-hidden', 'true')
        panel.style.cssText = 'position:fixed;left:0;right:0;bottom:0;z-index:2147483647;touch-action:none;user-select:none;-webkit-user-select:none'
        canvas = document.createElement('canvas')
        canvas.addEventListener('pointerup', onUp)
        canvas.addEventListener('contextmenu', function (e) { e.preventDefault() })
        panel.appendChild(canvas)
      }
      if (!panel.parentNode) document.body.appendChild(panel)
      draw()
    }
    function hide(done) {
      if (panel && panel.parentNode) panel.parentNode.removeChild(panel)
      if (done && opts.onDone) opts.onDone()
    }
    host.addEventListener('click', function (e) {
      if (e.isTrusted) showKb()
    })
    render()
    return {
      show: showKb,
      hide: function () { hide(false) },
      length: function () { return buf.length },
      clear: function () {
        buf = []
        mask = []
        render()
      },
      sameAs: function (o) { return o._eq(buf, mask) },
      _eq: function (b2, m2) {
        if (b2.length !== buf.length) return false
        var d = 0
        for (var i = 0; i < buf.length; i++) d |= (buf[i] ^ mask[i]) ^ (b2[i] ^ m2[i])
        return d === 0
      },
      seal: function (wb, challenge) {
        var s = ''
        for (var i = 0; i < buf.length; i++) s += String.fromCharCode(buf[i] ^ mask[i])
        var enc = new TextEncoder(), ch = enc.encode(challenge || ''), v = enc.encode(s)
        s = ''
        var plain = new Uint8Array(ch.length + 1 + v.length)
        plain.set(ch)
        plain.set(v, ch.length + 1)
        v.fill(0)
        var r = b64(wb.seal(plain))
        plain.fill(0)
        return r
      }
    }
  }

  // 关键交易数据防篡改（E-07）：对交易字段计算白盒 CMAC；规范串与各端一致
  function esc(v) {
    return String(v).split('%').join('%25').split('&').join('%26').split('=').join('%3D')
  }
  function shiftK(inp) {
    var out = new Uint8Array(16), carry = 0
    for (var i = 15; i >= 0; i--) {
      out[i] = ((inp[i] << 1) | carry) & 255
      carry = inp[i] >> 7
    }
    if (inp[0] & 0x80) out[15] ^= 0x87
    return out
  }
  function cmac(c, msg) {
    var l = c.encryptBlock(new Uint8Array(16)), k1 = shiftK(l), k2 = shiftK(k1)
    var n = Math.max(1, Math.ceil(msg.length / 16)), full = msg.length > 0 && msg.length % 16 === 0, x = new Uint8Array(16)
    for (var i = 0; i < n; i++) {
      var blk = new Uint8Array(16), off = i * 16, k
      if (i === n - 1) {
        var len = msg.length - off
        blk.set(msg.subarray(off, off + Math.max(0, len)))
        if (full) for (k = 0; k < 16; k++) blk[k] ^= k1[k]
        else {
          blk[Math.max(0, len)] = 0x80
          for (k = 0; k < 16; k++) blk[k] ^= k2[k]
        }
      } else blk.set(msg.subarray(off, off + 16))
      for (k = 0; k < 16; k++) blk[k] ^= x[k]
      x = c.encryptBlock(blk)
    }
    return x
  }
  function canonical(fields, ts, nonce, challenge) {
    var s = 'SLBTX1'
    Object.keys(fields).sort().forEach(function (k) { s += '&' + esc(k) + '=' + esc(fields[k] == null ? '' : fields[k]) })
    return s + '&_ts=' + ts + '&_n=' + nonce + '&_c=' + esc(challenge || '')
  }
  function hexs(u) {
    var s = ''
    for (var i = 0; i < u.length; i++) s += (u[i] < 16 ? '0' : '') + u[i].toString(16)
    return s
  }
  var txSign = {
    canonical: canonical,
    cmac: cmac,
    /** 返回 ts.nonce.mac */
    sign: function (wb, fields, challenge) {
      var r = new Uint8Array(8)
      crypto.getRandomValues(r)
      var ts = Date.now(), nonce = hexs(r)
      return ts + '.' + nonce + '.' + hexs(cmac(wb, new TextEncoder().encode(canonical(fields, ts, nonce, challenge))))
    }
  }

  var api = { WhiteBox: WhiteBox, WhiteBoxSM4: WhiteBoxSM4, secureInput: secureInput, txSign: txSign }
  if (typeof module === 'object' && module.exports) module.exports = api
  else root.SLBKit = api
})(typeof window !== 'undefined' ? window : globalThis)
