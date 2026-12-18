// 资产识别样本（H5）：名字不带语义，靠行为识别
//   核心：R.h（带密钥常量的请求签名）、index.html 内联脚本 v（WebCrypto）；重要：R.url（与核心同对象）、o（支付订单字段）、e（自动化环境检测）；基础：pad
var R = {
  h: function (path, ts) {
    var s = '9f3b7c1d2e4a6b8c9f3b7c1d2e4a6b8c' + '|' + path + '|timestamp=' + ts, x = 2166136261
    for (var i = 0; i < s.length; i++) { x ^= s.charCodeAt(i); x = Math.imul(x, 16777619) >>> 0 }
    return ('00000000' + x.toString(16)).slice(-8)
  },
  url: function (p) { return 'https://api.bank' + p }
}
function o(no, amounts, discount) {
  var sum = 0
  for (var i = 0; i < amounts.length; i++) sum += amounts[i]
  return 'orderNo=' + no + '&amount=' + Math.max(0, sum - discount)
}
function e() { return navigator.webdriver ? 1 : 0 }
function pad(s, n) { while (s.length < n) s += '.'; return s }
