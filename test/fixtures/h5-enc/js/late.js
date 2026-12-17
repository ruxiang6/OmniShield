// defer：页面解析完才执行，能看到 #out
window.STEPS = (window.STEPS || []).concat('late')
document.title = 'ok:' + document.getElementById('out').textContent + ' steps=' + window.STEPS.join('>')
