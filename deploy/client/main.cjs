// OmniShield 本地客户端（Electron）。两种启动方式：
//   1. 安装包运行：本进程直接启动内置加固引擎（只监听 127.0.0.1、随机端口、一次性令牌），数据写到用户目录
//   2. 开发模式：`node shield.mjs gui` 已经启动了引擎，把工具页地址作为参数传进来，这里只开窗口
const { app, BrowserWindow, shell, dialog } = require('electron')
const { join } = require('path')
const { pathToFileURL } = require('url')
const { randomBytes } = require('crypto')

let url = process.argv.find((a) => a.startsWith('http://127.0.0.1:'))

async function startEngine() {
  // 安装目录只读（macOS 已签名的 .app、Windows Program Files）：缓存、构建记录、报告、服务数据都放用户目录
  const data = app.getPath('userData')
  process.env.SHIELD_CACHE_DIR ||= join(data, 'shield-cache')
  process.env.SHIELD_BUILDS_DIR ||= join(data, 'builds')
  process.env.SHIELD_REPORTS_DIR ||= join(data, 'reports')
  process.env.SHIELD_PROJECT_ROOT ||= app.getAppPath()
  const engine = app.getAppPath()
  const token = randomBytes(18).toString('base64url')
  const { start } = await import(pathToFileURL(join(engine, 'server', 'server.mjs')).href)
  const srv = await start({ port: 0, local: true, token, data: join(data, 'server-data') })
  return `http://127.0.0.1:${srv.address().port}/tool#t=${token}`
}

app.whenReady().then(async () => {
  try {
    if (!url) url = await startEngine()
  } catch (e) {
    dialog.showErrorBox('OmniShield 启动失败', String(e && e.stack || e))
    app.quit()
    return
  }
  const w = new BrowserWindow({ width: 1000, height: 920, title: 'OmniShield 加固工具', autoHideMenuBar: true, webPreferences: { contextIsolation: true, sandbox: true } })
  w.loadURL(url)
  // 只允许加载本机工具页；其他链接交给系统浏览器
  w.webContents.setWindowOpenHandler(({ url: u }) => {
    if (u.startsWith('http://127.0.0.1:')) return { action: 'allow' }
    shell.openExternal(u)
    return { action: 'deny' }
  })
  w.webContents.on('will-navigate', (e, u) => {
    if (!u.startsWith('http://127.0.0.1:')) e.preventDefault()
  })
})
app.on('window-all-closed', () => app.quit())
