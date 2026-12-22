// H-13 加固时自动安全扫描 + 安装包复检（Windows setup.exe / macOS dmg / Linux AppImage、deb）。
// 结果分 error / warn / ok 三级，error 会让加固或打包失败。
import { createRequire } from 'module'
import { execFileSync, spawnSync } from 'child_process'
import { createDecipheriv, createPublicKey, createPrivateKey, verify } from 'crypto'
import { existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, readSync, closeSync, rmSync, statSync, writeFileSync, readdirSync } from 'fs'
import { tmpdir } from 'os'
import { basename, dirname, join, relative } from 'path'
import vm from 'vm'
import { PROJECT_ROOT, canonical, hkdf, matchAny, posix, sha256, sha256Buf, walk } from '../../core/util.mjs'
import { asarHeaderHash, findFuse } from './seal.mjs'
import { openPayload } from './shell.mjs'
import { simulateNative } from './native.mjs'
import { loadBuild } from '../../core/build-record.mjs'
import { which } from '../../core/cli.mjs'

const req = createRequire(join(PROJECT_ROOT, 'package.json'))

class Findings {
  constructor() {
    this.items = []
  }
  add(level, id, msg) {
    this.items.push({ level, id, msg })
  }
  get errors() {
    return this.items.filter((x) => x.level === 'error')
  }
}

const needles = (words) => {
  const out = []
  for (const w of words) for (const v of new Set([w, w.toUpperCase(), w[0].toUpperCase() + w.slice(1)])) out.push([w, Buffer.from(v, 'latin1')], [w, Buffer.from(v, 'utf16le')])
  return out
}

function contentChecks(F, name, buf, policy, { keywords = true } = {}) {
  const S = policy.scan
  const txt = buf.toString('latin1')
  // 第三方开源库单独成块（vendor-*.js，如 ssh2 / IronRDP 的 WASM 包）：内容是公开的、不可能含本软件的密钥。
  // 跳过「密钥特征」误报（ssh2 解析密钥用的 PEM 头字符串、WASM base64 里碰巧匹配 AKIA 的随机串）。
  const thirdParty = /(^|\/)vendor-[^/]*\.(m?js|cjs)$/.test(name)
  if (!thirdParty) for (const p of S.secretPatterns || []) if (new RegExp(p).test(txt)) F.add('error', 'secret', `${name}：疑似密钥/凭据（规则 ${p.slice(0, 30)}）`)
  if (keywords) {
    const leaked = (S.plaintextKeywords || []).filter((k) => buf.includes(Buffer.from(k)))
    // 主进程（授权、完整性逻辑所在）必须零泄露；preload / 渲染层暴露给界面的 API 名无法改名，只提示
    const strict = matchAny(name, S.keywordStrict || ['out/main/**'])
    if (leaked.length) F.add(strict ? 'error' : 'warn', 'plaintext', `${name}：关键字明文可搜：${leaked.join(', ')}${strict ? '' : '（界面 API 名，属预期）'}`)
  }
  const hit = needles(S.forbiddenWords || []).find(([, n]) => buf.indexOf(n) !== -1)
  if (hit) F.add('error', 'identity', `${name}：含身份信息「${hit[0]}」`)
}

/** 自检：用「期望 Fuse 开关」派生密钥，逐个解密密文并做语法编译——确认加壳产物在正版环境里一定能跑 */
function payloadRoundTrip(F, root, build, policy) {
  if (!build?.shell?.loader) return
  const loaderBuf = readFileSync(join(root, build.shell.loader))
  if (sha256(loaderBuf) !== build.shell.loaderHash) return F.add('error', 'shell', '加载器哈希与加固记录不一致')
  const master = Buffer.from(build.shell.master || '', 'base64')
  for (const { file, id } of build.shell.files) {
    const blob = readFileSync(join(root, dirname(build.shell.loader), `${id}.bin`))
    try {
      const code = openPayload(master, blob, id).toString('utf8')
      new vm.Script(`(function(exports,require,module,__filename,__dirname){${code}\n})`, { filename: file })
    } catch (e) {
      F.add('error', 'shell', `${file}：密文自检失败（${e.message.slice(0, 80)}）`)
    }
  }
  const nat = build.shell.native
  F.add('ok', 'shell', `加壳自检：${build.shell.files.length} 个密文可解密、可编译` + (nat ? `；原生核心 ${Object.keys(nat.files).join(' / ')}` + (nat.missing.length ? `（缺 ${nat.missing.join(' / ')}，这些平台暂走 JS 派生）` : '（全平台原生，加载器内无种子）') : ''))
  if (nat?.missing.length) F.add('warn', 'native', `缺原生核心的平台：${nat.missing.join(', ')}——此类构建里 JS 回退路径可推出主密钥，全平台原生化后才达到最高强度`)
}

/** 加固后（打包前）扫描 out/ */
export function scanOut(root, policy, build) {
  const F = new Findings()
  const out = join(root, policy.app.outDir)
  const files = walk(out)
  const maps = files.filter((f) => f.endsWith('.map'))
  if (maps.length) F.add('error', 'sourcemap', `out/ 中有 source map：${maps.map((f) => relative(root, f)).join(', ')}`)
  const marker = policy.obfuscate.skipMarked
  for (const f of files.filter((x) => /\.(m?js|cjs)$/.test(x))) {
    const r = posix(relative(root, f))
    const buf = readFileSync(f)
    // 只要求「被选为混淆目标」的文件已混淆（其他应用的 node_modules 等第三方代码按规则不处理）
    const targeted = matchAny(r, [...(policy.obfuscate.targets || []), ...(policy.obfuscate.light || [])])
    if (marker && targeted && !buf.toString('utf8', 0, marker.length).startsWith(marker)) F.add('error', 'obfuscate', `${r} 未混淆`)
    contentChecks(F, r, buf, policy)
  }
  for (const f of files.filter((x) => /\.(html|json|txt)$/.test(x))) contentChecks(F, posix(relative(root, f)), readFileSync(f), policy, { keywords: false })
  payloadRoundTrip(F, root, build, policy)
  if (!F.errors.length) F.add('ok', 'out', `out/ 扫描通过（${files.length} 个文件）`)
  return F
}

function readManifest(res, pubPem) {
  const f = join(res, 'shield.manifest')
  if (!existsSync(f)) return { error: '缺少 shield.manifest' }
  const m = JSON.parse(readFileSync(f, 'utf8'))
  const ok = verify(null, Buffer.from(canonical(m.body)), createPublicKey(pubPem), Buffer.from(m.sig, 'base64url'))
  return ok ? { body: m.body } : { error: 'shield.manifest 签名无效' }
}

function codeSigned(file, platform) {
  if (platform === 'win32') {
    const b = readFileSync(file)
    const pe = b.readUInt32LE(0x3c)
    const magic = b.readUInt16LE(pe + 24)
    const dd = pe + 24 + (magic === 0x20b ? 112 : 96)
    return b.readUInt32LE(dd + 4 * 8 + 4) > 0 // IMAGE_DIRECTORY_ENTRY_SECURITY 的大小
  }
  return null
}

/** 扫描一个解包后的应用目录（win-unpacked / *.app / linux-unpacked） */
export function scanApp(appDir, policy, pubPem) {
  const F = new Findings()
  let res, platform, fuseFile, exe
  const app = existsSync(appDir) && appDir.endsWith('.app') ? appDir : readdirSync(appDir).map((x) => join(appDir, x)).find((x) => x.endsWith('.app'))
  if (app) {
    platform = 'darwin'
    res = join(app, 'Contents', 'Resources')
    fuseFile = join(app, 'Contents', 'Frameworks', 'Electron Framework.framework', 'Versions', 'A', 'Electron Framework')
  } else {
    res = join(appDir, 'resources')
    exe = readdirSync(appDir).map((x) => join(appDir, x)).find((x) => /\.exe$/i.test(x) && !/uninstall/i.test(x))
    platform = exe ? 'win32' : 'linux'
    if (!exe) exe = readdirSync(appDir).map((x) => join(appDir, x)).find((x) => statSync(x).isFile() && readFileSync(x).subarray(0, 4).toString('hex') === '7f454c46' && !/chrome|crashpad|\.so/.test(basename(x)))
    fuseFile = exe
  }
  const asar = join(res, 'app.asar')
  if (!existsSync(asar)) {
    F.add('error', 'layout', `找不到 app.asar：${res}`)
    return { F, platform }
  }
  // 1. 签名清单
  const man = readManifest(res, pubPem)
  if (man.error) F.add('error', 'manifest', man.error)
  else {
    const bad = Object.entries(man.body.files).filter(([r, h]) => !existsSync(join(res, r)) || sha256(readFileSync(join(res, r))) !== h)
    if (bad.length) F.add('error', 'manifest', `文件与签名清单不一致：${bad.map(([r]) => r).slice(0, 5).join(', ')}`)
    else F.add('ok', 'manifest', `签名清单有效，${Object.keys(man.body.files).length} 个文件全部一致（build ${man.body.buildId}）`)
    if (man.body.asarHeaderHash !== asarHeaderHash(asar)) F.add('error', 'manifest', 'asar 头部哈希与清单不一致')
  }
  // 2. Fuse
  const fuse = fuseFile && existsSync(fuseFile) ? findFuse(fuseFile) : null
  if (!fuse) F.add('error', 'fuse', '找不到 Fuse 线')
  else if (!fuse.wire.startsWith(policy.shell.fusePrefix)) F.add('error', 'fuse', `Fuse 开关 ${fuse.wire} 不符合期望 ${policy.shell.fusePrefix}…`)
  else {
    F.add('ok', 'fuse', `Fuse 开关 ${fuse.wire}（RunAsNode 关 / Cookie 加密开 / NODE_OPTIONS 关 / --inspect 关 / asar 校验开 / 仅 asar 开）`)
    if (man.body && man.body.fuse.offset !== fuse.offset) F.add('warn', 'fuse', 'Fuse 偏移与清单记录不同（加载器会退回整文件查找，启动略慢）')
  }
  // 3. asar 内容
  const asarLib = req('@electron/asar')
  const list = asarLib.listPackage(asar).map((x) => x.replace(/\\/g, '/').replace(/^\//, ''))
  if (list.some((x) => x.endsWith('.map'))) F.add('error', 'sourcemap', 'asar 中有 source map')
  if (list.some((x) => /\.pem$|private|keygen|签发记录|打包工具|密钥与密钥生成/.test(x))) F.add('error', 'secret', 'asar 中有私钥 / 发行脚本')
  const shieldDir = list.filter((x) => /(^|\/)_shield\//.test(x))
  if (!shieldDir.some((x) => x.endsWith('.bin'))) F.add('error', 'shell', '主进程代码未加壳（asar 中没有密文）')
  else F.add('ok', 'shell', `主进程代码已加壳（${shieldDir.filter((x) => x.endsWith('.bin')).length} 个密文 + 加载器）`)
  for (const f of list.filter((x) => x.startsWith('out/') && /\.(m?js|cjs)$/.test(x))) {
    let buf
    try {
      buf = asarLib.extractFile(asar, f)
    } catch {
      continue
    }
    contentChecks(F, f, buf, policy)
  }
  // 3.5 原生核心（静态）：本平台的 .node 在 app.asar.unpacked 里、格式与架构对得上、导出 Node-API 入口；包装值里没有 JS 回退
  {
    // _shield 目录跟随主进程入口：从 asar 列表里找（DemoApp 是 out/main/_shield）
    const shieldRel = (list.find((x) => /(^|\/)_shield\/[^/]+\.js$/.test(x)) || 'out/main/_shield/x.js').replace(/\/[^/]+$/, '')
    const shieldDir = join(res, 'app.asar.unpacked', ...shieldRel.split('/'))
    const nodes = existsSync(shieldDir) ? readdirSync(shieldDir).filter((f) => f.endsWith('.node')) : []
    let wraps = null
    const wname = list.find((x) => /(^|\/)_shield\/[0-9a-f]+\.w$/.test(x))
    if (wname) {
      try {
        wraps = JSON.parse(asarLib.extractFile(asar, wname).toString('utf8'))
      } catch {}
    }
    if (!nodes.length) F.add('error', 'native', `没有原生核心（app.asar.unpacked/${shieldRel}/*.node）`)
    else {
      const desc = []
      let bad = 0
      for (const f of nodes) {
        const key = (/\.([a-z0-9]+-[a-z0-9]+)\.node$/.exec(f) || [])[1]
        const b = readFileSync(join(shieldDir, f))
        let fmt = '?'
        let arch = '?'
        if (b[0] === 0x4d && b[1] === 0x5a) {
          fmt = 'PE'
          const m = b.readUInt16LE(b.readUInt32LE(0x3c) + 4)
          arch = m === 0x8664 ? 'x64' : m === 0x14c ? 'ia32' : m === 0xaa64 ? 'arm64' : m.toString(16)
        } else if (b.readUInt32BE(0) === 0x7f454c46) {
          fmt = 'ELF'
          const m = b.readUInt16LE(18)
          arch = m === 62 ? 'x64' : m === 183 ? 'arm64' : String(m)
        } else if (b.readUInt32LE(0) === 0xfeedfacf) {
          fmt = 'Mach-O'
          const c = b.readUInt32LE(4)
          arch = c === 0x0100000c ? 'arm64' : c === 0x01000007 ? 'x64' : c.toString(16)
        }
        const plat = { PE: 'win32', ELF: 'linux', 'Mach-O': 'darwin' }[fmt]
        const okFmt = key === `${plat}-${arch}`
        const okExport = b.includes(Buffer.from('napi_register_module_v1'))
        if (!okFmt || !okExport) bad++
        desc.push(`${key}${okFmt && okExport ? '' : `（✖ 实际 ${fmt} ${arch}${okExport ? '' : '，缺 Node-API 入口'}）`}`)
      }
      const mine = platform === 'darwin' ? ['darwin-arm64', 'darwin-x64'] : platform === 'win32' ? ['win32-x64', 'win32-ia32'] : ['linux-x64', 'linux-arm64']
      const has = mine.filter((k) => nodes.some((f) => f.includes(`.${k}.node`)))
      F.add(bad ? 'error' : 'ok', 'native', `原生核心 ${nodes.length} 个：${desc.join(' / ')}`)
      if (!has.length) F.add('error', 'native', `缺少本平台（${mine.join(' / ')}）的原生核心`)
    }
    if (wraps) {
      if (wraps.js) F.add('warn', 'native', '包装值里仍有 JS 回退路径（部分平台缺原生核心）：这些平台的主密钥可从 JS 推出')
      else F.add('ok', 'native', `全平台原生解密，无 JS 回退（${Object.keys(wraps).join(' / ')}）`)
    }
    // 3.6 解密模拟：按原生核心算法，用本安装包真实的 exe / asar / 本平台原生核心算出密钥并解密全部业务密文
    if (wraps && man.body) {
      let rec = null
      try {
        rec = loadBuild(man.body.buildId)
      } catch {}
      if (!rec?.shell?.native?.secret) F.add('warn', 'native-sim', `本机没有构建 ${man.body.buildId} 的记录（或记录里没有原生秘密），无法模拟解密`)
      else {
        const bin = readFileSync(fuseFile)
        let arch = '?'
        if (bin[0] === 0x4d && bin[1] === 0x5a) arch = { 0x8664: 'x64', 0x14c: 'ia32', 0xaa64: 'arm64' }[bin.readUInt16LE(bin.readUInt32LE(0x3c) + 4)]
        else if (bin.readUInt32BE(0) === 0x7f454c46) arch = { 62: 'x64', 183: 'arm64' }[bin.readUInt16LE(18)]
        else if (bin.readUInt32LE(0) === 0xfeedfacf) arch = bin.readUInt32LE(4) === 0x0100000c ? 'arm64' : 'x64'
        const key = `${platform}-${arch}`
        const nodeName = rec.shell.native.files[key]
        if (!nodeName || !wraps[key]) F.add('error', 'native-sim', `没有 ${key} 的原生核心或包装值`)
        else {
          const sim = simulateNative({
            asarFile: asar,
            fuseFile,
            platform,
            plistFile: app ? join(app, 'Contents', 'Info.plist') : null,
            nodeFile: join(shieldDir, nodeName),
            wrapB64: wraps[key],
            secretB64: rec.shell.native.secret,
            loaderName: basename(rec.shell.loader),
            payloads: rec.shell.files.map((f) => ({ id: f.id }))
          })
          F.add(sim.ok ? 'ok' : 'error', 'native-sim', sim.ok ? `解密模拟通过（${key}）：用本安装包的真实文件按原生算法解开了全部 ${rec.shell.files.length} 个业务密文` : `解密模拟失败（${key}）：${sim.reason} —— 这个安装包在 ${key} 上会被判 D06，不能发布`)
        }
      }
    }
  }

  // 4. 代码签名（建议项）
  if (platform === 'win32' && exe) {
    const s = codeSigned(exe, platform)
    if (!s) F.add('warn', 'codesign', 'exe 没有 Authenticode 代码签名：攻击者改 exe 后系统不会拦截（强烈建议购买代码签名证书，见 README）')
    else F.add('ok', 'codesign', 'exe 已签名')
  }
  if (platform === 'darwin') {
    const r = spawnSync('codesign', ['-dv', app], { encoding: 'utf8' })
    const o = `${r.stdout || ''}${r.stderr || ''}`
    if (/adhoc/i.test(o)) F.add('warn', 'codesign', 'mac 为 ad-hoc 签名：建议使用 Developer ID 签名 + 公证（hardened runtime）')
    else if (/Authority=Developer ID/.test(o)) F.add('ok', 'codesign', 'mac 已使用 Developer ID 签名')
  }
  return { F, platform }
}

// ── 安装包解包（全部平台） ───────────────────────────────────

function find7z() {
  for (const c of ['7zz', '7z']) {
    try {
      if (!which(c)) throw new Error(c)
      return c
    } catch {}
  }
  const cache = join(process.env.HOME || '', 'Library/Caches/electron-builder')
  if (existsSync(cache)) {
    const r = execFileSync('/usr/bin/find', [cache, '-name', '7zz', '-type', 'f'], { encoding: 'utf8' }).trim().split('\n')[0]
    if (r) return r
  }
  const nm = join(PROJECT_ROOT, 'node_modules', '7zip-bin')
  if (existsSync(nm)) return req('7zip-bin').path7za
  throw new Error('找不到 7-Zip（7zz/7z），无法解开安装包')
}

/** AppImage = ELF 运行器 + squashfs：按 ELF 节表算出 squashfs 起点 */
function appImageOffset(file) {
  const fd = openSync(file, 'r')
  const h = Buffer.alloc(64)
  readSync(fd, h, 0, 64, 0)
  closeSync(fd)
  const is64 = h[4] === 2
  const shoff = is64 ? Number(h.readBigUInt64LE(0x28)) : h.readUInt32LE(0x20)
  const shentsize = is64 ? h.readUInt16LE(0x3a) : h.readUInt16LE(0x2e)
  const shnum = is64 ? h.readUInt16LE(0x3c) : h.readUInt16LE(0x30)
  return shoff + shentsize * shnum
}

export function extractInstaller(file) {
  const Z = find7z()
  const W = mkdtempSync(join(tmpdir(), 'slb-shield-'))
  const x = (src, dst) => execFileSync(Z, ['x', '-y', `-o${dst}`, src], { stdio: 'ignore' })
  const findApp = (d) => {
    const all = walk(d)
    const asar = all.find((f) => /[\\/](resources|Resources)[\\/]app\.asar$/.test(f))
    if (!asar) return null
    const res = dirname(asar)
    return basename(res) === 'Resources' ? dirname(dirname(res)) : dirname(res)
  }
  if (/\.exe$/i.test(file)) {
    x(file, join(W, 'nsis'))
    for (const z of walk(join(W, 'nsis')).filter((f) => /app-(64|32|arm64)\.7z$/.test(f))) x(z, join(W, basename(z, '.7z')))
  } else if (/\.dmg$/i.test(file)) {
    if (process.platform === 'darwin') {
      const mnt = join(W, 'mnt')
      mkdirSync(mnt)
      execFileSync('hdiutil', ['attach', '-nobrowse', '-readonly', '-mountpoint', mnt, file], { stdio: 'ignore' })
      try {
        const app = readdirSync(mnt).find((n) => n.endsWith('.app'))
        mkdirSync(join(W, 'mac'))
        execFileSync('/bin/cp', ['-R', join(mnt, app), join(W, 'mac', app)], { stdio: 'ignore' })
      } finally {
        execFileSync('hdiutil', ['detach', mnt, '-quiet'], { stdio: 'ignore' })
      }
    } else x(file, join(W, 'dmg'))
  } else if (/\.AppImage$/i.test(file)) {
    const off = appImageOffset(file)
    const sq = join(W, 'fs.squashfs')
    writeFileSync(sq, readFileSync(file).subarray(off))
    x(sq, join(W, 'appimage'))
  } else if (/\.deb$/i.test(file)) {
    x(file, join(W, 'deb'))
    const data = walk(join(W, 'deb')).find((f) => /data\.tar/.test(f))
    x(data, join(W, 'deb2'))
    const tar = walk(join(W, 'deb2')).find((f) => f.endsWith('.tar'))
    if (tar) x(tar, join(W, 'deb3'))
  } else throw new Error(`不认识的安装包格式：${basename(file)}（支持 .exe / .dmg / .AppImage / .deb）`)
  const apps = []
  // 一个 NSIS 包里可能同时有 64 位和 32 位
  for (const d of readdirSync(W).map((n) => join(W, n))) {
    if (!statSync(d).isDirectory()) continue
    const a = findApp(d)
    if (a) apps.push(a)
  }
  return { work: W, apps: [...new Set(apps)], cleanup: () => rmSync(W, { recursive: true, force: true }) }
}

export function scanInstaller(file, policy, pubPem) {
  const { apps, cleanup } = extractInstaller(file)
  try {
    if (!apps.length) {
      const F = new Findings()
      F.add('error', 'layout', '安装包里没有找到 Electron 应用（app.asar）')
      return [{ app: basename(file), F }]
    }
    return apps.map((a) => ({ app: `${basename(file)} → ${posix(a).split('/').slice(-1)[0]}`, ...scanApp(a, policy, pubPem) }))
  } finally {
    cleanup()
  }
}

export function publicKeyFor(policy) {
  const pubFile = join(PROJECT_ROOT, '密钥与密钥生成与步骤', '私钥', 'public.pem')
  if (process.env.SLBAGENT_SIGN_KEY) return createPublicKey(createPrivateKey(process.env.SLBAGENT_SIGN_KEY)).export({ type: 'spki', format: 'pem' }).toString()
  if (existsSync(pubFile)) return readFileSync(pubFile, 'utf8')
  if (policy?.signing?.publicKeyFile) return readFileSync(join(PROJECT_ROOT, policy.signing.publicKeyFile), 'utf8')
  throw new Error('找不到公钥（用于验证签名清单）')
}

export { Findings }
