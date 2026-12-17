// 页面主逻辑（Cordova 默认 CSP 不允许内联脚本，所以放外部文件）
window.STEPS = (window.STEPS || []).concat('main')
document.getElementById('out').textContent = 'sum=' + BankApp.sum([1, 2, 3, 4]) + ' sig=' + BankApp.sign('ORD-9', 1999) + ' steps=' + window.STEPS.join('>')
