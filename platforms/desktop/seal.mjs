// 封装（electron-builder afterPack 阶段，Fuses 翻转之后、mac 整体签名之前调用）：
//  1. 定位 Electron 二进制里的 Fuse 线，核对开关 → 记录偏移（加载器用它派生密钥）
//  2. 核对平台内建 asar 完整性记录（Windows exe 资源 / mac Info.plist）与 asar 实际头部一致
//  3. 核对 asar 里的加载器就是本次加固生成的那一份
//  4. 资源目录全部文件 SHA-256 → 签名清单 Resources/shield.manifest（Ed25519）
// Windows / macOS / Linux 全部平台通用。
import { createRequire } from 'module'
import { existsSync, openSync, readFileSync, readSync, closeSync, writeFileSync } from 'fs'
import { join, relative } from 'path'
import { PROJECT_ROOT, canonical, edSign, log, matchAny, posix, sha256, signingKey, walk } from '../../core/util.mjs'
import { loadBuild, saveBuild } from '../../core/build-record.mjs'

const req = createRequire(join(PROJECT_ROOT, 'package.json'))
const SENTINEL = Buffer.from('dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX')

export function asarHeaderHash(asarFile) {
  const fd = openSync(asarFile, 'r')
  try {
    const h = Buffer.alloc(16)
    readSync(fd, h, 0, 16, 0)
    const len = h.readUInt32LE(12)
    const hs = Buffer.alloc(len)
    readSync(fd, hs, 0, len, 16)
    return sha256(hs)
  } finally {
    closeSync(fd)
  }
}

export function findFuse(file) {
  const bin = readFileSync(file)
  const i = bin.indexOf(SENTINEL)
  if (i < 0) return null
  const len = bin[i + 33]
  const offset = i + 34
  return { offset, wire: bin.subarray(offset, offset + len).toString('latin1') }
}

const isMachO = (f) => {
  try {
    const fd = openSync(f, 'r')
    const b = Buffer.alloc(4)
    readSync(fd, b, 0, 4, 0)
    closeSync(fd)
    return ['feedfacf', 'cffaedfe', 'feedface', 'cefaedfe', 'cafebabe', 'bebafeca'].includes(b.toString('hex'))
  } catch {
    return false
  }
}

/** 各平台布局：资源目录、Fuse 所在二进制、需要纳入清单的可执行文件 */
export function layout({ appOutDir, platform, productFilename, executableName }) {
  if (platform === 'darwin' || platform === 'mas') {
    const app = join(appOutDir, `${productFilename}.app`)
    const res = join(app, 'Contents', 'Resources')
    return { res, fuseFile: join(app, 'Contents', 'Frameworks', 'Electron Framework.framework', 'Versions', 'A', 'Electron Framework'), plist: join(app, 'Contents', 'Info.plist'), extra: [] }
  }
  if (platform === 'win32') {
    const exe = join(appOutDir, `${productFilename}.exe`)
    // Windows exe 不纳入整文件哈希：开启代码签名 / 改图标时 electron-builder 会在 afterPack 之后改写它。
    // exe 的防篡改由三层兜底：Fuse 开关参与密钥派生、INTEGRITY 资源与 asar 头一致性复检、（建议）Authenticode 签名
    return { res: join(appOutDir, 'resources'), fuseFile: exe, exe, extra: [] }
  }
  const exe = join(appOutDir, executableName || productFilename)
  return { res: join(appOutDir, 'resources'), fuseFile: exe, extra: [exe] }
}

function platformIntegrity(L, platform) {
  if (platform === 'win32') {
    const ResEdit = req('resedit')
    const pe = ResEdit.NtExecutable.from(readFileSync(L.exe))
    const entry = ResEdit.NtExecutableResource.from(pe).entries.find((e) => String(e.type).toUpperCase() === 'INTEGRITY')
    if (!entry) return null
    const list = JSON.parse(Buffer.from(entry.bin).toString('utf8'))
    return list.find((x) => /app\.asar$/i.test(x.file))?.value || null
  }
  if (platform === 'darwin' || platform === 'mas') {
    const pl = readFileSync(L.plist, 'utf8')
    const m = /<key>Resources\/app\.asar<\/key>\s*<dict>[\s\S]*?<key>hash<\/key>\s*<string>([0-9a-f]{64})<\/string>/.exec(pl)
    return m ? m[1] : null
  }
  return 'n/a' // Linux：Electron 不支持内建 asar 校验，完全依靠本清单 + 加载器
}

export async function seal(context, policy) {
  const { appOutDir, electronPlatformName: platform, packager } = context
  const arch = typeof context.arch === 'number' ? ['ia32', 'x64', 'armv7l', 'arm64', 'universal'][context.arch] : String(context.arch)
  const build = loadBuild()
  const L = layout({ appOutDir, platform, productFilename: packager.appInfo.productFilename, executableName: packager.executableName })
  const tag = `${platform}-${arch}`
  log.info(`[加固封装] ${tag}  build=${build.buildId}`)

  // 1. Fuse
  const fuse = findFuse(L.fuseFile)
  if (!fuse) throw new Error(`[加固封装] ${tag}：在 ${L.fuseFile} 里找不到 Fuse 线`)
  if (!fuse.wire.startsWith(policy.shell.fusePrefix)) throw new Error(`[加固封装] ${tag}：Fuse 开关为 ${fuse.wire}，期望以 ${policy.shell.fusePrefix} 开头（Fuses 必须在封装前应用）`)

  // 2. asar 头 & 平台内建校验记录
  const asar = join(L.res, 'app.asar')
  const headerHash = asarHeaderHash(asar)
  const recorded = platformIntegrity(L, platform)
  if (recorded !== 'n/a' && recorded !== headerHash)
    throw new Error(`[加固封装] ${tag}：平台内建 asar 完整性记录（${recorded ?? '缺失'}）与 asar 实际头部（${headerHash}）不一致——Electron 的 asar 校验将失效`)

  // 3. asar 里的加载器 = 本次加固产物
  if (build.shell?.loader) {
    const { extractFile, uncache } = req('@electron/asar')
    uncache(asar) // 同一进程里这个路径可能被重打过（安装包模式），不用缓存的旧文件头
    const inAsar = sha256(extractFile(asar, build.shell.loader))
    if (inAsar !== build.shell.loaderHash) throw new Error(`[加固封装] ${tag}：asar 里的加载器与本次加固记录不一致（是否打包了旧的 out/？）`)
  }

  // 4. 文件清单
  const files = {}
  const mac = platform === 'darwin' || platform === 'mas'
  for (const f of [...walk(L.res), ...L.extra]) {
    const r = posix(relative(L.res, f))
    if (matchAny(r, policy.seal.exclude) || matchAny(r.split('/').pop(), policy.seal.exclude)) continue
    if (mac && isMachO(f)) continue // mac 上的 Mach-O 之后还要 codesign，改由系统签名保护
    files[r] = sha256(readFileSync(f))
  }
  const body = {
    v: 1,
    buildId: build.buildId,
    platform,
    arch,
    appVersion: packager.appInfo.version,
    createdAt: new Date().toISOString(),
    fuse: { file: posix(relative(L.res, L.fuseFile)), offset: fuse.offset, wire: fuse.wire },
    asarHeaderHash: headerHash,
    files
  }
  const text = JSON.stringify({ body, sig: edSign(signingKey(policy), canonical(body)) })
  writeFileSync(join(L.res, 'shield.manifest'), text)
  build.platforms = build.platforms || {}
  build.platforms[tag] = { manifestDigest: sha256(Buffer.from(text)), asarHeaderHash: headerHash, wire: fuse.wire, files: Object.keys(files).length, sealedAt: body.createdAt }
  saveBuild(build)
  log.ok(`[加固封装] ${tag}：Fuse=${fuse.wire}@${fuse.offset}  asar头=${headerHash.slice(0, 12)}…（平台记录${recorded === 'n/a' ? '不适用' : '一致'}）  清单 ${Object.keys(files).length} 个文件已签名`)
  return body
}

export const _test = { existsSync }
