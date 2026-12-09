// H5 业务脚本：包含接口地址、提示文案、计算逻辑
var BANK_API = 'https://api.bank.example.com/v2/transfer';
function fee(amount, vip) {
  var rate = vip ? 0.001 : 0.003;
  var f = amount * rate;
  if (f < 2) f = 2;
  if (f > 50) f = 50;
  return Math.round(f * 100) / 100;
}
window.__calc = function (n) { var s = 0; for (var i = 1; i <= n; i++) s += i * i; return s; };
document.getElementById('out').textContent = 'H5_OK fee=' + fee(10000, false) + ',' + fee(500, true) + ' api=' + BANK_API.length;
console.log('APP_LOG_SHOULD_BE_SILENCED');
