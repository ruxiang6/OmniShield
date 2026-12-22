// 桌面安装包加固（任意 Electron 应用，免源码）：拖进 .exe / .dmg / .AppImage / .deb，产出同格式的加固安装包。
//   解开安装包 → 解开 app.asar → 主进程入口：删日志 + 织入检测因子 + 深度混淆 + 加壳（6 平台原生核心）
//   → 重打 asar（保留原来的 unpacked 文件）→ 翻转 Fuse → 写入平台 asar 完整性记录 → 签名清单 → 重新打成安装包 → 复检（含解密模拟）
import { createRequire } from 'module'
import { execFileSync, spawnSync } from 'child_process'
import { cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { basename, dirname, join, resolve } from 'path'
import { PROJECT_ROOT, deepMerge, log } from '../../core/util.mjs'
import { prepare } from './prepare.mjs'
import { seal, asarHeaderHash } from './seal.mjs'
import { extractInstaller, scanApp, publicKeyFor } from './scan.mjs'

const req = createRequire(join(PROJECT_ROOT, 'package.json'))
const MARK = '/* demoapp-hardened */'

function layoutOf(dir) {
  const app = dir.endsWith('.app') ? dir : null
  if (app) {
    const info = JSON.parse(execFileSync('plutil', ['-convert', 'json', '-o', '-', join(app, 'Contents', 'Info.plist')], { encoding: 'utf8' }))
    return {
      platform: 'darwin',
      appOutDir: dirname(app),
      productFilename: basename(app, '.app'),
      res: join(app, 'Contents', 'Resources'),
      fuseFile: join(app, 'Contents', 'Frameworks', 'Electron Framework.framework', 'Versions', 'A', 'Electron Framework'),
      fuseTarget: app,
      plist: join(app, 'Contents', 'Info.plist'),
      app,
      exeName: info.CFBundleExecutable
    }
  }
  const files = readdirSync(dir)
  const exe = files.find((f) => /\.exe$/i.test(f) && !/uninstall|elevate/i.test(f))
  if (exe) return { platform: 'win32', appOutDir: dir, productFilename: exe.replace(/\.exe$/i, ''), res: join(dir, 'resources'), fuseFile: join(dir, exe), fuseTarget: join(dir, exe), exe: join(dir, exe), exeName: exe }
  const elf = files.find((f) => {
    const p = join(dir, f)
    return statSync(p).isFile() && readFileSync(p).subarray(0, 4).toString('hex') === '7f454c46' && !/chrome|crashpad|\.so/.test(f)
  })
  if (!elf) throw new Error(`认不出应用目录：${dir}`)
  return { platform: 'linux', appOutDir: dir, productFilename: elf, res: join(dir, 'resources'), fuseFile: join(dir, elf), fuseTarget: join(dir, elf), exeName: elf }
}

function archOf(file) {
  const b = readFileSync(file)
  if (b[0] === 0x4d && b[1] === 0x5a) return { 0x8664: 'x64', 0x14c: 'ia32', 0xaa64: 'arm64' }[b.readUInt16LE(b.readUInt32LE(0x3c) + 4)]
  if (b.readUInt32BE(0) === 0x7f454c46) return { 62: 'x64', 183: 'arm64', 40: 'armv7l' }[b.readUInt16LE(18)]
  if (b.readUInt32LE(0) === 0xfeedfacf) return b.readUInt32LE(4) === 0x0100000c ? 'arm64' : 'x64'
  return 'x64'
}

/** Windows：替换（而不是追加）exe 里的 asar 完整性资源 */
function writeWinIntegrity(exe, hash) {
  const ResEdit = req('resedit')
  const pe = ResEdit.NtExecutable.from(readFileSync(exe))
  const rs = ResEdit.NtExecutableResource.from(pe)
  const vi = ResEdit.Resource.VersionInfo.fromEntries(rs.entries)
  const lang = vi[0]?.getAllLanguagesForStringValues()[0] || { lang: 1033, codepage: 1200 }
  rs.entries = rs.entries.filter((e) => String(e.type).toUpperCase() !== 'INTEGRITY')
  rs.entries.push({ type: 'INTEGRITY', id: 'ELECTRONASAR', bin: Buffer.from(JSON.stringify([{ file: 'resources\\app.asar', alg: 'SHA256', value: hash }])), lang: lang.lang, codepage: lang.codepage })
  rs.outputResource(pe)
  writeFileSync(exe, Buffer.from(pe.generate()))
}

/** 原 asar 里哪些文件是解包存放的（原生模块等），重打时保持解包 */
function unpackedPaths(asarFile) {
  const asar = req('@electron/asar')
  const out = []
  const walk = (node, p) => {
    for (const [k, v] of Object.entries(node.files || {})) {
      const q = p ? `${p}/${k}` : k
      if (v.files) walk(v, q)
      else if (v.unpacked) out.push(q)
    }
  }
  walk(asar.getRawHeader(asarFile).header, '')
  return out
}

async function hardenApp(dir, policy, work, i) {
  const L = layoutOf(dir)
  const arch = archOf(L.platform === 'darwin' ? L.fuseFile : L.fuseFile)
  const asar = req('@electron/asar')
  const asarFile = join(L.res, 'app.asar')
  if (!existsSync(asarFile)) throw new Error('没有 app.asar（未打包成 asar 的 Electron 应用暂不支持）')
  const root = join(work, `asar-${i}`)
  const unpacked = unpackedPaths(asarFile)
  asar.extractAll(asarFile, root)
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))
  let main = (pkg.main || 'index.js').replace(/^\.\//, '')
  if (!existsSync(join(root, main)) && existsSync(join(root, `${main}.js`))) main += '.js'
  if (!existsSync(join(root, main))) throw new Error(`找不到主进程入口 ${main}`)
  if (readFileSync(join(root, main), 'utf8').startsWith(MARK)) throw new Error('这个安装包已经加固过')
  // 只处理主进程入口文件本身：同目录的其他脚本可能是 preload / worker（运行在别的进程里），不能改成 require 加载器
  const P = deepMerge(policy, {
    app: { outDir: dirname(main) === '.' ? '.' : dirname(main), mainEntry: main },
    obfuscate: { targets: [main], light: [], hot: [], stripLogsIn: [main], skipMarked: MARK },
    weave: { targets: [main] },
    shell: { encrypt: [main], exclude: [] },
    // 第三方应用：不套用 DemoApp 自己的关键字 / 身份词；node_modules 里的测试密钥等不作为阻断项
    scan: { plaintextKeywords: [], keywordStrict: [], forbiddenWords: [], secretPatterns: [] }
  })
  log.step(`${L.platform}-${arch}：${pkg.productName || pkg.name} ${pkg.version || ''}，主进程入口 ${main}`)
  const rec = await prepare(root, P, { label: `package:${basename(dir)}` })

  // 重打 asar：原来解包的文件 + 原生核心保持解包
  rmSync(asarFile, { force: true })
  rmSync(`${asarFile}.unpacked`, { recursive: true, force: true })
  const pats = [...unpacked, '**/_shield/*.node']
  await asar.createPackageWithOptions(root, asarFile, { unpack: pats.length > 1 ? `{${pats.join(',')}}` : pats[0] })
  // @electron/asar 按路径缓存文件头：前面读过原 asar，同一路径重打后必须清缓存，否则后续读取拿到的是旧头部
  asar.uncache(asarFile)
  log.ok(`asar 已重打（保持解包 ${unpacked.length} 个原有文件 + 6 个原生核心）`)

  // Fuse（RunAsNode 关 / Cookie 加密开 / NODE_OPTIONS 关 / --inspect 关 / asar 校验开 / 仅 asar 开）
  const { flipFuses, FuseVersion, FuseV1Options } = req('@electron/fuses')
  await flipFuses(L.fuseTarget, {
    version: FuseVersion.V1,
    resetAdHocDarwinSignature: L.platform === 'darwin',
    [FuseV1Options.RunAsNode]: false,
    [FuseV1Options.EnableCookieEncryption]: true,
    [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false,
    [FuseV1Options.EnableNodeCliInspectArguments]: false,
    [FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: true,
    [FuseV1Options.OnlyLoadAppFromAsar]: true
  })

  // 平台 asar 完整性记录
  const h = asarHeaderHash(asarFile)
  if (L.platform === 'win32') writeWinIntegrity(L.exe, h)
  if (L.platform === 'darwin') execFileSync('plutil', ['-convert', 'xml1', L.plist])
  if (L.platform === 'darwin') execFileSync('plutil', ['-replace', 'ElectronAsarIntegrity', '-json', JSON.stringify({ 'Resources/app.asar': { algorithm: 'SHA256', hash: h } }), L.plist])
  log.ok(`Fuse 已翻转，asar 完整性记录已写入（${L.platform === 'linux' ? 'Linux 无此机制，靠签名清单 + 原生核心' : h.slice(0, 12) + '…'}）`)

  // 签名清单（与打包流程同一个函数）
  await seal({ appOutDir: L.appOutDir, electronPlatformName: L.platform, arch: { ia32: 0, x64: 1, armv7l: 2, arm64: 3 }[arch], packager: { appInfo: { productFilename: L.productFilename, version: pkg.version || '0.0.0' }, executableName: L.exeName } }, P)
  if (L.platform === 'darwin') {
    execFileSync('codesign', ['--force', '--deep', '--sign', '-', L.app], { stdio: 'pipe' })
  }
  return { L, arch, pkg, rec }
}

/** 去掉 AppImage 外壳文件，返回保留下来的应用图标路径（没有则 null） */
function stripAppImageShell(dir, work) {
  let icon = null
  let best = 0
  const iconRoot = join(dir, 'usr', 'share', 'icons', 'hicolor')
  if (existsSync(iconRoot)) {
    for (const sz of readdirSync(iconRoot)) {
      const n = parseInt(sz, 10) || 0
      const d = join(iconRoot, sz, 'apps')
      const f = existsSync(d) && readdirSync(d).find((x) => x.endsWith('.png'))
      if (f && n > best) (best = n), (icon = join(d, f))
    }
  }
  if (icon) {
    const keep = join(work, 'appimage-icon.png')
    cpSync(icon, keep)
    icon = keep
  }
  for (const f of readdirSync(dir)) {
    if (f === 'AppRun' || f === '.DirIcon' || f === 'usr' || /\.desktop$/.test(f) || (/\.(png|svg)$/.test(f) && lstatSync(join(dir, f)).isSymbolicLink())) rmSync(join(dir, f), { recursive: true, force: true })
  }
  return icon
}

/** 重新打成安装包：Windows NSIS / Linux AppImage、deb 用 electron-builder 的 prepackaged 模式；mac 用 hdiutil 做 dmg */
function rebuild(kind, results, out, work) {
  const { L, arch, pkg } = results[0]
  const name = pkg.productName || pkg.name || 'App'
  if (kind === 'dmg') {
    const stage = join(work, 'dmg-stage')
    mkdirSync(stage, { recursive: true })
    execFileSync('ditto', [L.app, join(stage, basename(L.app))])
    execFileSync('ln', ['-s', '/Applications', join(stage, 'Applications')])
    rmSync(out, { force: true })
    execFileSync('hdiutil', ['create', '-volname', name, '-srcfolder', stage, '-ov', '-format', 'UDZO', out], { stdio: 'pipe' })
    return [out]
  }
  const proj = join(work, 'eb-proj')
  mkdirSync(proj, { recursive: true })
  writeFileSync(join(proj, 'package.json'), JSON.stringify({ name: (pkg.name || 'app').replace(/[^a-z0-9-]/gi, '-').toLowerCase(), productName: name, version: pkg.version || '1.0.0', description: pkg.description || name, author: pkg.author || { name, email: 'noreply@example.com' }, homepage: pkg.homepage || (typeof pkg.repository === 'string' ? pkg.repository : pkg.repository?.url) || 'https://localhost/' }))
  const electronVersion = existsSync(join(L.appOutDir, 'version')) ? readFileSync(join(L.appOutDir, 'version'), 'utf8').trim() : '33.0.0'
  const outs = []
  for (const r of results) {
    const dist = join(work, `eb-out-${r.arch}`)
    const cfg = {
      appId: pkg.build?.appId || `com.slbshield.${(pkg.name || 'app').replace(/[^a-z0-9]/gi, '').toLowerCase()}`,
      productName: name,
      electronVersion,
      directories: { output: dist },
      publish: null,
      win: { target: 'nsis', signAndEditExecutable: false },
      nsis: { oneClick: false, allowToChangeInstallationDirectory: true },
      linux: { target: kind === 'deb' ? 'deb' : 'AppImage', executableName: r.L.exeName, maintainer: name, category: 'Utility', ...(r.icon ? { icon: r.icon } : {}) }
    }
    writeFileSync(join(proj, 'cfg.json'), JSON.stringify(cfg))
    const args = [req.resolve('electron-builder/cli.js'), '--projectDir', proj, '--config', join(proj, 'cfg.json'), '--prepackaged', r.L.appOutDir, kind === 'exe' ? '--win' : '--linux', `--${r.arch}`]
    const p = spawnSync(process.execPath, args, { encoding: 'utf8', maxBuffer: 64 << 20 })
    if (p.status !== 0) {
      const all = `${p.stdout || ''}\n${p.stderr || ''}`
      const why = all.split('\n').filter((l) => /⨯|Error:/.test(l)).slice(0, 3).join('\n') || all.split('\n').slice(-8).join('\n')
      throw new Error(`重新打安装包失败：${why}`)
    }
    const f = readdirSync(dist).find((x) => (kind === 'exe' ? /\.exe$/i : kind === 'deb' ? /\.deb$/i : /\.AppImage$/i).test(x))
    const target = results.length > 1 ? out.replace(/(\.[^.]+)$/, `-${r.arch}$1`) : out
    cpSync(join(dist, f), target)
    outs.push(target)
  }
  return outs
}

export async function hardenElectronPackage(input, policy, opts = {}) {
  const t0 = Date.now()
  input = resolve(input)
  const kind = opts.kind || (/\.(exe|dmg|appimage|deb)$/i.exec(input)?.[1] || '').toLowerCase()
  if (!kind) throw new Error('只支持 .exe / .dmg / .AppImage / .deb')
  const out = resolve(opts.out || input.replace(/(\.[^.]+)$/, '-shield$1'))
  const work = mkdtempSync(join(tmpdir(), 'shield-desk-'))
  const ex = extractInstaller(input)
  try {
    log.step(`桌面安装包加固 ${basename(input)}`)
    if (!ex.apps.length) throw new Error('安装包里没有 Electron 应用（app.asar）')
    const results = []
    let i = 0
    for (const dir of ex.apps) {
      // 把解出来的应用复制到可写的工作目录（dmg / squashfs 解出来的可能带只读权限）
      const local = join(work, `app-${i}`, basename(dir))
      mkdirSync(dirname(local), { recursive: true })
      execFileSync('ditto', [dir, local])
      execFileSync('chmod', ['-R', 'u+w', local])
      // AppImage 解出来的是整个镜像根目录：AppRun / .desktop / .DirIcon / usr/ 是 AppImage 外壳，重新打包时 electron-builder 会再生成一份，
      // 留着会冲突（EEXIST）。在生成签名清单之前去掉，原图标取最大一张交给重新打包
      const icon = kind === 'appimage' ? stripAppImageShell(local, work) : null
      results.push({ ...(await hardenApp(local, policy, work, i++)), icon })
    }
    // 一个 NSIS 里同时有 ia32 / x64 时：先打 x64
    results.sort((a, b) => (a.arch === 'x64' ? -1 : b.arch === 'x64' ? 1 : 0))
    const outs = rebuild(kind === 'appimage' ? 'appimage' : kind, results, out, work)
    // 复检：解开刚产出的安装包，静态检查 + 原生解密模拟
    const pub = publicKeyFor(policy)
    let errors = 0
    for (const o of outs) {
      const ex2 = extractInstaller(o)
      try {
        for (const a of ex2.apps) {
          const r = scanApp(a, policy, pub)
          for (const x of r.F.items.filter((y) => y.level !== 'ok' || /解密模拟|签名清单|Fuse/.test(y.msg))) log[x.level === 'error' ? 'bad' : x.level === 'warn' ? 'warn' : 'ok'](`[复检 ${basename(o)}] ${x.msg}`)
          errors += r.F.errors.length
        }
      } finally {
        ex2.cleanup()
      }
    }
    if (errors) throw new Error(`产出的安装包复检有 ${errors} 个错误，不能发布`)
    log.ok(`输出 ${outs.join('、')}，用时 ${((Date.now() - t0) / 1000).toFixed(1)}s`)
    return { outs }
  } finally {
    ex.cleanup()
    rmSync(work, { recursive: true, force: true })
  }
}
