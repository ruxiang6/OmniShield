#!/usr/bin/env node
// 打包本地客户端：node deploy/client/build.mjs [--targets mac-arm64,mac-x64,win-x64,win-ia32]
//   每个目标单独准备一份引擎（npm 按目标系统 / CPU 安装依赖，esbuild 等带原生二进制的依赖才对得上），再用 electron-builder 出包：
//   macOS → .dmg（arm64 / x64 各一个），Windows → NSIS 安装包（x64 / ia32 各一个）。产物在 deploy/client/dist/
import { execFileSync } from 'child_process'
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { dirname, join, resolve } from 'path'
import { fileURLToPath } from 'url'
import { createRequire } from 'module'
import { tmpdir } from 'os'

const HERE = dirname(fileURLToPath(import.meta.url))
const ROOT = resolve(HERE, '..', '..')
const DIST = join(HERE, 'dist')
const argv = process.argv.slice(2)
const targets = (argv[argv.indexOf('--targets') + 1] && argv.includes('--targets') ? argv[argv.indexOf('--targets') + 1] : 'mac-arm64,mac-x64,win-x64,win-ia32').split(',')
const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'))
const electronVersion = process.env.ELECTRON_VERSION || '33.4.11'
// 找 electron-builder：先找本目录 / 引擎目录，再找上级工程（放在 DemoApp 里时复用它的 node_modules）
function builderCli() {
  for (const base of [HERE, ROOT, resolve(ROOT, '..', '..')]) {
    try {
      return createRequire(join(base, 'package.json')).resolve('electron-builder/cli.js')
    } catch {}
  }
  throw new Error('找不到 electron-builder：在引擎目录执行 npm install -D electron-builder')
}
// 引擎里随客户端发布的内容（测试、构建记录、报告、证书、文档、部署脚本以外）
const ENGINE = ['shield.mjs', 'policy.json', 'package.json', 'core', 'platforms', 'server', 'vendor', 'bin', 'hvigor-plugin', 'xcode-plugin', 'android-plugin', 'sdk', 'deploy/client/main.cjs', 'LICENSE'] // bin：LLVM 编译器级混淆（omni-clang）
// 引擎来源：发布用的商业版引擎（scripts/build-engine.mjs：去内部资料 + 交付保护——闭源实现与核心 C 源码加密、授权相关文件强混淆），不直接拷开发仓库
//   开源仓库里没有 build-engine.mjs（开源版没有需要保护的闭源实现）：直接用仓库本身
const hasRel = existsSync(join(ROOT, 'scripts', 'build-engine.mjs'))
const REL = hasRel ? join(tmpdir(), 'omnishield-client-engine') : ROOT // 不能放在引擎目录里（导出时会把自己拷进自己）
if (hasRel) execFileSync(process.execPath, [join(ROOT, 'scripts', 'build-engine.mjs'), REL], { stdio: 'inherit' })
const T = {
  'mac-arm64': { os: 'darwin', cpu: 'arm64', builder: ['--mac', 'dmg', '--arm64'] },
  'mac-x64': { os: 'darwin', cpu: 'x64', builder: ['--mac', 'dmg', '--x64'] },
  'win-x64': { os: 'win32', cpu: 'x64', builder: ['--win', 'nsis', '--x64'] },
  'win-ia32': { os: 'win32', cpu: 'ia32', builder: ['--win', 'nsis', '--ia32'] }
}
mkdirSync(DIST, { recursive: true })
const cli = builderCli()
for (const t of targets) {
  const c = T[t]
  if (!c) throw new Error(`未知目标 ${t}（可选：${Object.keys(T).join(', ')}）`)
  const stage = join(HERE, '.stage', t)
  if (!globalThis.__slbPluginPacked) {
    // 鸿蒙构建插件包（客户端「下载插件」直接提供）
    execFileSync(process.execPath, [join(ROOT, 'hvigor-plugin', 'pack.mjs')], { stdio: 'inherit' })
    globalThis.__slbPluginPacked = true
  }
  rmSync(stage, { recursive: true, force: true })
  mkdirSync(stage, { recursive: true })
  // 发布引擎：全部代码文件都参与密钥派生，整体原样拷（依赖另按目标平台安装）；开源仓库直接打包时按清单拷
  const skip = (s) => /(^|\/)(\.cache|builds|reports|server-data|node_modules|dist|\.stage|test)(\/|$)/.test(s.slice(REL.length))
  if (existsSync(join(REL, 'core', 'sealed.keys'))) cpSync(REL, stage, { recursive: true, filter: (s) => !skip(s) })
  else for (const e of ENGINE) if (existsSync(join(REL, e))) cpSync(join(REL, e), join(stage, e), { recursive: true, filter: (s) => !skip(s) })
  // 客户端的 package.json：入口指向 main.cjs，依赖沿用引擎
  writeFileSync(join(stage, 'package.json'), JSON.stringify({ name: 'omnishield', productName: 'OmniShield', version: pkg.version || '1.0.0', description: 'OmniShield 本地加固客户端', author: 'OmniShield contributors', license: 'AGPL-3.0-only', main: 'deploy/client/main.cjs', type: 'commonjs', dependencies: pkg.dependencies }, null, 2))
  console.log(`▶ ${t}：安装依赖（${c.os}/${c.cpu}）`)
  execFileSync('npm', ['install', '--omit=dev', '--no-audit', '--no-fund', `--os=${c.os}`, `--cpu=${c.cpu}`], { cwd: stage, stdio: 'inherit' })
  const config = {
    appId: 'io.github.omnishield.client',
    productName: 'OmniShield',
    asar: false, // 引擎要把 C 源码交给 clang、直接读写文件，不打 asar
    directories: { output: join(DIST, t) },
    electronVersion,
    files: ['**/*'],
    mac: { category: 'public.app-category.developer-tools', identity: process.env.CSC_NAME || null, target: ['dmg'] },
    win: { target: ['nsis'] },
    nsis: { oneClick: false, allowToChangeInstallationDirectory: true, perMachine: false, artifactName: '${productName}-Setup-${version}-${arch}.${ext}' },
    dmg: { artifactName: '${productName}-${version}-${arch}.${ext}' }
  }
  writeFileSync(join(stage, 'electron-builder.json'), JSON.stringify(config, null, 2))
  console.log(`▶ ${t}：打包`)
  execFileSync(process.execPath, [cli, ...c.builder, '--config', 'electron-builder.json', '--publish', 'never'], { cwd: stage, stdio: 'inherit', env: { ...process.env, ELECTRON_MIRROR: process.env.ELECTRON_MIRROR || 'https://npmmirror.com/mirrors/electron/', ELECTRON_BUILDER_BINARIES_MIRROR: process.env.ELECTRON_BUILDER_BINARIES_MIRROR || 'https://npmmirror.com/mirrors/electron-builder-binaries/', CSC_IDENTITY_AUTO_DISCOVERY: 'false' } })
}
console.log(`\n✔ 客户端安装包 → ${DIST}`)
