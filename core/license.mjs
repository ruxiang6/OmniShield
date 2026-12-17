// 商业授权（商业版）：授权文件 = SLBL1.<内容 base64url>.<Ed25519 签名 base64url>，签名私钥只在厂商手里（scripts/license-issue.mjs），
// 引擎只内置公钥——授权内容无法伪造或篡改。
//   内容：{ v, id, customer, issued, expires, machines: [机器码…]（空 = 不绑机器）, platforms: ['android', 'ios', 'harmony', 'web', 'desktop'] 或 ['*'],
//          server: 是否允许服务器部署, maxApps: 可加固的不同应用数（0 = 不限）, apps: [应用标识…]（可空；包名 / Bundle ID，支持 * 通配，
//          有值时只允许加固这些应用——CI 授权用：流水线机器每次是新的，本地计数无法累计，改为签进授权的应用白名单） }
//   校验时机：每次加固（platforms/index.mjs hardenInput，所有入口——命令行、客户端、服务器任务、IDE / 构建插件——都经过这里）、
//             编译器级混淆（bin/omni-clang、omni-swiftc，Xcode 插件 / NDK / CMake 直接调用，checkLicense 只读不记账）与服务器启动。
//   本地状态（~/.slb-shield/license-state.json，带 HMAC）：最近一次使用时间（系统时间被回拨超过 1 天即拒绝）、已加固的应用（应用数上限）。
//   说明：本地状态文件被删除后应用计数会重置（离线授权的固有限制；服务器部署按服务器统计）。代码本身的防篡改见交付保护（编译 + 混淆 + 完整性）。
import { createHash, createHmac, createPublicKey, verify } from 'crypto'
import { execFileSync } from 'child_process'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs'
import { homedir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'
import { nativeGuard } from './sealed.mjs'

export const PUBKEY_DER = 'MCowBQYDK2VwAyEALTOPli52ngCrrqxT1SGCp7/DwSKtunaV2ikv2S97MJ8='
const HERE = dirname(fileURLToPath(import.meta.url))
const HOME = process.env.SHIELD_HOME || join(homedir(), '.slb-shield')
export const PLATFORMS = ['android', 'ios', 'harmony', 'web', 'desktop']
const PLAT_ZH = { android: '安卓', ios: 'iOS', harmony: '鸿蒙', web: 'H5 / 小程序', desktop: '桌面' }

/** 机器码：系统级稳定标识的哈希（不含个人信息）。容器里请把宿主机的 /etc/machine-id 只读挂进去 */
export function machineId() {
  // 发布引擎：机器码由原生守护模块自己取（IOKit / /etc/machine-id / 注册表），不调外部命令（避免被 PATH 里的假 ioreg / reg 冒充）
  const ng = nativeGuard()
  if (ng) return ng.machineId()
  let raw = ''
  try {
    if (process.platform === 'darwin') raw = (/"IOPlatformUUID" = "([^"]+)"/.exec(execFileSync('ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice'], { encoding: 'utf8' })) || [])[1] || ''
    else if (process.platform === 'win32') raw = (/MachineGuid\s+REG_SZ\s+(\S+)/.exec(execFileSync('reg', ['query', 'HKLM\\SOFTWARE\\Microsoft\\Cryptography', '/v', 'MachineGuid'], { encoding: 'utf8' })) || [])[1] || ''
    else for (const f of ['/etc/machine-id', '/var/lib/dbus/machine-id']) if (!raw && existsSync(f)) raw = readFileSync(f, 'utf8').trim()
  } catch {}
  if (!raw) return ''
  const h = createHash('sha256').update(`slb-shield-machine|${raw}`).digest('hex').slice(0, 24).toUpperCase()
  return h.match(/.{4}/g).join('-')
}

/** 解析并验签（不查机器 / 期限） */
export function parseLicense(token) {
  const t = String(token || '').replace(/\s+/g, '')
  const [prefix, body, sig] = t.split('.')
  if (prefix !== 'SLBL1' || !body || !sig) return { ok: false, reason: '授权文件格式不对（应以 SLBL1. 开头）' }
  let good = false
  try {
    good = verify(null, Buffer.from(`${prefix}.${body}`), createPublicKey({ key: Buffer.from(PUBKEY_DER, 'base64'), format: 'der', type: 'spki' }), Buffer.from(sig, 'base64url'))
  } catch {}
  if (!good) return { ok: false, reason: '授权签名无效（授权文件被改动，或不是本产品签发的授权）' }
  try {
    return { ok: true, lic: JSON.parse(Buffer.from(body, 'base64url').toString('utf8')), token: t }
  } catch {
    return { ok: false, reason: '授权内容无法解析' }
  }
}

/** 授权文件位置：环境变量 SHIELD_LICENSE（内容或路径）→ ~/.slb-shield/license.slb → 引擎目录 license.slb */
export function findLicense() {
  const env = process.env.SHIELD_LICENSE
  if (env) return env.trim().startsWith('SLBL1.') ? { token: env, from: '环境变量 SHIELD_LICENSE' } : existsSync(env) ? { token: readFileSync(env, 'utf8'), from: env } : null
  for (const f of [join(HOME, 'license.slb'), join(HERE, '..', 'license.slb')]) if (existsSync(f)) return { token: readFileSync(f, 'utf8'), from: f }
  return null
}

export function installLicense(token) {
  const p = parseLicense(token)
  if (!p.ok) return p
  mkdirSync(HOME, { recursive: true })
  writeFileSync(join(HOME, 'license.slb'), p.token + '\n', { mode: 0o600 })
  return { ...p, path: join(HOME, 'license.slb') }
}

// ── 本地状态（防回拨、应用计数），HMAC 绑定机器与授权，被手改即判无效 ──
// 发布引擎：状态文件的 HMAC 密钥在原生守护模块里（JS 里推不出，手改 / 伪造状态文件会被识别），并与开发版的状态文件分开
const statePath = () => join(HOME, nativeGuard() ? 'license-state.n.json' : 'license-state.json')
const stateMac = (lic, mid, data) => {
  const ng = nativeGuard()
  return ng ? ng.mac(`${lic.id}|${mid}|${JSON.stringify(data)}`) : createHmac('sha256', stateKey(lic, mid)).update(JSON.stringify(data)).digest('hex')
}
const stateKey = (lic, mid) => createHash('sha256').update(`slb-shield-state|${lic.id}|${mid}`).digest()
function readState(lic, mid) {
  try {
    const s = JSON.parse(readFileSync(statePath(), 'utf8'))
    const mac = stateMac(lic, mid, s.d)
    if (s.d?.id !== lic.id) return { last: 0, apps: {} }
    if (mac !== s.mac) return { tampered: true, last: 0, apps: {} }
    return s.d
  } catch {
    return { last: 0, apps: {} }
  }
}
function writeState(lic, mid, d) {
  try {
    mkdirSync(HOME, { recursive: true })
    const data = { ...d, id: lic.id }
    writeFileSync(statePath(), JSON.stringify({ d: data, mac: stateMac(lic, mid, data) }), { mode: 0o600 })
  } catch {}
}

/**
 * 当前授权状态（不记账）：{ ok, reason, lic, machine, daysLeft, from }
 */
export function licenseStatus(now = Date.now()) {
  const machine = machineId()
  const f = findLicense()
  if (!f) return { ok: false, machine, reason: `没有授权文件：请把本机机器码 ${machine || '（读取失败）'} 发给供应商申请授权，然后执行 shield license install <授权文件>（或在客户端「授权」里粘贴）` }
  const p = parseLicense(f.token)
  if (!p.ok) return { ok: false, machine, from: f.from, reason: p.reason }
  const lic = p.lic
  const daysLeft = Math.floor((lic.expires - now) / 86400_000)
  if (now >= lic.expires) return { ok: false, machine, from: f.from, lic, daysLeft, reason: `授权已于 ${new Date(lic.expires).toISOString().slice(0, 10)} 到期，请联系供应商续期` }
  if (now < (lic.issued || 0) - 86400_000) return { ok: false, machine, from: f.from, lic, reason: '系统时间早于授权签发时间：请校正系统时间' }
  if ((lic.machines || []).length && !lic.machines.includes(machine)) return { ok: false, machine, from: f.from, lic, reason: `本机（机器码 ${machine}）不在授权绑定的机器里` }
  const st = readState(lic, machine)
  if (st.tampered) return { ok: false, machine, from: f.from, lic, reason: '授权状态文件被改动：请删除 ~/.slb-shield/license-state.json 后重试，或联系供应商' }
  if (st.last && now < st.last - 86400_000) return { ok: false, machine, from: f.from, lic, reason: `系统时间被回拨（上次使用时间 ${new Date(st.last).toISOString().slice(0, 16).replace('T', ' ')}）：请校正系统时间` }
  return { ok: true, machine, from: f.from, lic, daysLeft, apps: Object.keys(st.apps || {}).length }
}

/** 应用标识是否在授权的应用白名单里（白名单为空 = 不限）；* 通配，不区分大小写 */
export function appAllowed(lic, appId) {
  const pats = (lic && lic.apps) || []
  if (!pats.length) return true
  const id = String(appId || '').toLowerCase()
  return pats.some((p) => new RegExp(`^${String(p).toLowerCase().replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`).test(id))
}

/**
 * 只读检查（不记账、不写状态文件，可并发调用）：编译器级混淆每个编译单元调用一次。返回 { ok, reason }
 */
export function checkLicense({ platform, server } = {}, now = Date.now()) {
  const s = licenseStatus(now)
  if (!s.ok) return { ok: false, reason: `商业授权：${s.reason}` }
  const plats = s.lic.platforms || []
  if (platform && !plats.includes('*') && !plats.includes(platform)) return { ok: false, reason: `商业授权：本授权不含「${PLAT_ZH[platform] || platform}」加固（已授权：${plats.map((x) => PLAT_ZH[x] || x).join('、') || '无'}）` }
  if (server && s.lic.server !== true) return { ok: false, reason: '商业授权：本授权不含服务器部署' }
  return { ok: true, lic: s.lic, daysLeft: s.daysLeft }
}

/**
 * 加固前检查并记账：platform = 本次加固方向；appId = 应用标识（包名 / Bundle ID，可空）；server = 服务器启动检查
 * 不通过抛错（带原因）；临近到期返回提醒文字
 */
export function requireLicense({ platform, appId, server } = {}, now = Date.now()) {
  const s = licenseStatus(now)
  if (!s.ok) throw new Error(`商业授权：${s.reason}`)
  const lic = s.lic
  const plats = lic.platforms || []
  if (platform && !plats.includes('*') && !plats.includes(platform)) throw new Error(`商业授权：本授权不含「${PLAT_ZH[platform] || platform}」加固（已授权：${plats.map((x) => PLAT_ZH[x] || x).join('、') || '无'}）`)
  if (server && lic.server !== true) throw new Error('商业授权：本授权不含服务器部署')
  const st = readState(lic, s.machine)
  const apps = st.apps || {}
  if (appId && !appAllowed(lic, appId)) throw new Error(`商业授权：本授权只允许加固 ${lic.apps.join('、')}，${appId} 不在其中`)
  if (appId) {
    const k = createHash('sha256').update(String(appId)).digest('hex').slice(0, 16)
    if (!apps[k] && lic.maxApps > 0 && Object.keys(apps).length >= lic.maxApps) throw new Error(`商业授权：已达到授权的应用数上限（${lic.maxApps} 个），新应用 ${appId} 不能加固`)
    if (!apps[k]) apps[k] = now
  }
  writeState(lic, s.machine, { last: Math.max(now, st.last || 0), apps })
  return { lic, notice: s.daysLeft <= 30 ? `商业授权将于 ${new Date(lic.expires).toISOString().slice(0, 10)} 到期（剩 ${s.daysLeft} 天），请及时续期` : '' }
}
