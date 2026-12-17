// 业务脚本：签名算法（密钥串不能在包里明文出现）
var BankApp = {
  SECRET: 'H5-SECRET-KEY-2026',
  sum: function (a) { return a.reduce(function (x, y) { return x + y }, 0) },
  sign: function (o, amt) {
    var s = this.SECRET + '|' + o + '|' + amt, h = 2166136261
    for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0 }
    return ('00000000' + h.toString(16)).slice(-8)
  }
}
window.STEPS = (window.STEPS || []).concat('app')
