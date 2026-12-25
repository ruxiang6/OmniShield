import { spawnSync } from 'child_process'
// 公共：运行环境检查——各加固方向在本机 / 服务器上需要的外部工具是否齐全（客户端界面据此标出不可用的方向）
import { existsSync, readdirSync } from 'fs'
import { join } from 'path'
import { homedir } from 'os'
import { which } from './cli.mjs'

const mac = process.platform === 'darwin'

function androidSdk() {
  const c = [process.env.ANDROID_HOME, process.env.ANDROID_SDK_ROOT, '/opt/homebrew/share/android-commandlinetools', join(homedir(), 'Library', 'Android', 'sdk'), join(homedir(), 'Android', 'Sdk'), process.env.LOCALAPPDATA && join(process.env.LOCALAPPDATA, 'Android', 'Sdk')].filter(Boolean)
  return c.find((d) => existsSync(join(d, 'build-tools')) && existsSync(join(d, 'platforms')))
}
function lld() {
  const sdk = androidSdk()
  if (!sdk) return which('ld.lld') || which('lld')
  const bts = readdirSync(join(sdk, 'build-tools')).sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))
  const p = join(sdk, 'build-tools', bts[bts.length - 1], process.platform === 'win32' ? 'lld.exe' : 'lld')
  return existsSync(p) ? p : which('ld.lld')
}
function deveco() {
  return [process.env.DEVECO_SDK_HOME, '/Applications/DevEco-Studio.app/Contents/sdk', join(homedir(), 'Library', 'Huawei', 'Sdk'), process.env.LOCALAPPDATA && join(process.env.LOCALAPPDATA, 'Huawei', 'Sdk')].filter(Boolean).find((d) => existsSync(d))
}

/** .NET SDK 8+（Unity Mono 代码虚拟化的改写工具在本机编译）：SHIELD_DOTNET、~/.dotnet、系统路径、PATH */
function dotnetSdk() {
  for (const c of [process.env.SHIELD_DOTNET, join(homedir(), '.dotnet', 'dotnet'), '/usr/local/share/dotnet/dotnet', '/usr/share/dotnet/dotnet', 'dotnet'].filter(Boolean)) {
    const r = spawnSync(c, ['--list-sdks'], { encoding: 'utf8' })
    if (r.status === 0 && [...(r.stdout || '').matchAll(/^(\d+)\./gm)].some((m) => +m[1] >= 8)) return true
  }
  return false
}

/** 返回 { platform, directions: { id: { ok, missing: [], partial: [] } } } */
export function checkEnv() {
  const has = { java: which('java'), javac: which('javac'), keytool: which('keytool'), apktool: which('apktool'), clang: which('clang'), xcrun: mac && which('xcrun'), codesign: mac && which('codesign') }
  const sdk = androidSdk()
  const ld = lld()
  const d = {}
  const need = (list) => list.filter(([, ok]) => !ok).map(([n]) => n)
  d.android = { missing: need([['JDK（java / javac / keytool）', has.java && has.javac && has.keytool], ['Android SDK（build-tools + platforms，或设置 ANDROID_HOME）', sdk], ['apktool', has.apktool]]), partial: need([['clang + lld（原生核心：VMP / Java2C / SO 加壳与虚拟化）', has.clang && ld], ['.NET SDK 8+（Unity Mono 代码虚拟化，android.unity.monoVmp）', dotnetSdk()]]) }
  d.ios = { missing: need([['macOS + Xcode（xcrun / codesign）', has.xcrun && has.codesign]]), partial: [] }
  d.harmony = { missing: need([['DevEco Studio / HarmonyOS SDK（或设置 DEVECO_SDK_HOME）', deveco()]]), partial: [] }
  d.web = { missing: [], partial: [] }
  d.desktop = { missing: [], partial: need([['clang + lld（Linux ELF / Windows PE 原生程序加壳）', has.clang && ld], ['macOS + Xcode（macOS 原生程序）', has.xcrun && has.codesign]]) }
  for (const k of Object.keys(d)) d[k].ok = !d[k].missing.length
  return { platform: `${process.platform}-${process.arch}`, directions: d }
}
