// 桌面安装包加固的测试样本：主进程运行后在用户数据目录写一个标记文件（证明业务代码确实跑起来了）
const { app, BrowserWindow } = require('electron')
const fs = require('fs')
const path = require('path')
const SECRET_HINT = 'SAMPLE_MAIN_PROCESS_SOURCE_MARKER'
app.whenReady().then(() => {
  fs.writeFileSync(path.join(app.getPath('userData'), 'sample-main-ran.txt'), `${SECRET_HINT} ${process.platform}-${process.arch} ${Date.now()}`)
  const w = new BrowserWindow({ width: 480, height: 320, title: 'Shield Sample' })
  w.loadURL('data:text/html,<h2 style="font-family:sans-serif">SAMPLE_OK</h2>')
})
app.on('window-all-closed', () => app.quit())
