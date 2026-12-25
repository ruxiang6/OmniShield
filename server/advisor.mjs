// 线上样本复盘 → 策略建议（可一键应用）：按时间窗统计各检测项的命中设备 / 事件 / 平台 / 版本，结合当前生效的处置给出结构化建议。
//   规则：
//   · escalate：攻击类检测（注入 / Frida / Hook / 调试 / 修改器 / 变速 / 抓帧 / 改包…）在 ≥ minDevices 台设备上命中，而当前处置弱于「阻断」→ 建议「退出」
//   · downgrade：疑似误报——某检测项命中了 ≥ fpShare 比例的活跃设备（活跃设备 ≥ fpMinActive），且当前处置是「阻断 / 退出」→ 建议先降为「上报」并核查
//   · enable：关键检测项当前「忽略」（忽略时客户端不上报，看不到攻击）→ 建议至少「上报」
//   · bulk：批量操作类（脚本 / 多开 / 云手机 / 模拟器）命中 ≥ minDevices 台：不建议直接封禁（误伤正常用户），给出接口侧建议（只读，不能一键应用）
//   建议编号由（规则、范围、检测项、建议处置、时间窗）算出，同样的数据得到同样的编号；应用时按编号重算后写入处置覆盖（policy-overrides.json），
//   客户端下次拉取策略时生效。
import { createHash } from 'crypto'
import { canonName } from './riskctl.mjs'

export const ORDER = ['ignore', 'log', 'report', 'warn', 'block', 'exit']
const rank = (a) => ORDER.indexOf(a)
const ATTACK = new Set(['injection', 'fridaPort', 'hook', 'swizzle', 'debugger', 'memoryTool', 'speedHack', 'frameCapture', 'integrity', 'resign'])
const BULK = new Set(['autoClicker', 'multiOpen', 'cloudPhone', 'emulator'])
const CRITICAL_VISIBLE = ['injection', 'fridaPort', 'hook', 'debugger', 'integrity', 'resign', 'memoryTool', 'speedHack']
export const LABEL = {
  injection: '注入', fridaPort: 'Frida 端口', hook: 'Hook 框架', swizzle: '方法交换', debugger: '调试器', memoryTool: '内存修改器', speedHack: '变速器',
  frameCapture: 'GPU 抓帧', integrity: '完整性 / 重打包', resign: '重签名', autoClicker: '脚本 / 连点器', multiOpen: '多开 / 分身', cloudPhone: '云手机',
  emulator: '模拟器', proxy: '网络代理', root: 'Root / 越狱', screenCapture: '截屏录屏', screenShare: '投屏', accessibility: '第三方无障碍', remoteControl: '远程控制'
}
const ACT_ZH = { ignore: '忽略', log: '仅记录', report: '上报', warn: '提示用户', block: '阻断', exit: '退出应用' }
const label = (n) => LABEL[n] || n

/** 当前生效的处置：服务端全局覆盖优先；否则取各构建（加固时的处置 + 按构建覆盖）里最弱的那个；都没有按「上报」 */
export function effectiveAction(name, builds, overrides) {
  const g = overrides?.global?.detections || {}
  for (const [k, v] of Object.entries(g)) if (canonName(k) === name && v?.action) return { action: v.action, source: '服务端全局覆盖' }
  let weakest = null
  for (const b of builds || []) {
    const ob = overrides?.builds?.[b.buildId]?.detections || {}
    let a = null
    for (const [k, v] of Object.entries(ob)) if (canonName(k) === name && v?.action) a = v.action
    if (!a) for (const [k, v] of Object.entries(b.detections || {})) if (canonName(k) === name) a = typeof v === 'string' ? v : v?.action
    if (a && (weakest === null || rank(a) < rank(weakest))) weakest = a
  }
  return weakest ? { action: weakest, source: '加固时的处置（各构建中最弱的）' } : { action: 'report', source: '默认' }
}

const sid = (...p) => createHash('sha256').update(p.join('|')).digest('hex').slice(0, 12)

/**
 * deps：{ store（eventsRange）, builds（构建记录数组）, overrides（policy-overrides.json 内容）}
 * 返回 { from, to, activeDevices, stats: [{name, devices, events, platforms, versions, action}], suggestions: [...] }
 */
export function advise(deps, { from, to, minDevices = 3, fpShare = 0.3, fpMinActive = 10 } = {}) {
  const f = new Date(`${from}T00:00:00.000Z`).toISOString()
  const t = new Date(Date.parse(`${to}T00:00:00.000Z`) + 86400_000).toISOString()
  const evs = deps.store.eventsRange(f, t)
  const active = new Set()
  const per = new Map()
  for (const e of evs) {
    if (e.device) active.add(e.device)
    if (e.type !== 'risk' || !e.name || !e.device) continue
    const n = canonName(e.name)
    const s = per.get(n) || { name: n, devices: new Set(), events: 0, platforms: new Set(), versions: new Set(), details: new Map() }
    s.devices.add(e.device)
    s.events++
    if (e.platform) s.platforms.add(e.platform)
    if (e.appVersion) s.versions.add(e.appVersion)
    const d = String(e.detail || '').slice(0, 60)
    if (d) s.details.set(d, (s.details.get(d) || 0) + 1)
    per.set(n, s)
  }
  const stats = [...per.values()]
    .map((s) => ({ name: s.name, label: label(s.name), devices: s.devices.size, events: s.events, platforms: [...s.platforms], versions: [...s.versions], topDetails: [...s.details.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3).map(([d]) => d), action: effectiveAction(s.name, deps.builds, deps.overrides).action }))
    .sort((a, b) => b.devices - a.devices || b.events - a.events)
  const out = []
  const push = (kind, name, to2, reason, extra = {}) => {
    const cur = effectiveAction(name, deps.builds, deps.overrides)
    out.push({ id: sid(kind, 'global', name, to2 || '-', from, to), kind, scope: 'global', name, label: label(name), from: cur.action, fromSource: cur.source, to: to2, applicable: !!to2, reason, ...extra })
  }
  for (const s of stats) {
    const share = active.size ? s.devices / active.size : 0
    const ev = { devices: s.devices, events: s.events, platforms: s.platforms, versions: s.versions, topDetails: s.topDetails }
    if (ATTACK.has(s.name) && s.devices >= minDevices && rank(s.action) < rank('block'))
      push('escalate', s.name, 'exit', `${s.devices} 台设备命中「${label(s.name)}」（${s.events} 次，${s.platforms.join(' / ') || '未知平台'}），当前处置「${ACT_ZH[s.action] || s.action}」只记录不拦截，攻击仍可继续：建议改为「退出应用」`, { severity: 'high', evidence: ev })
    else if (!BULK.has(s.name) && active.size >= fpMinActive && share >= fpShare && rank(s.action) >= rank('block'))
      push('downgrade', s.name, 'report', `「${label(s.name)}」命中了 ${(share * 100).toFixed(0)}% 的活跃设备（${s.devices} / ${active.size}），当前处置「${ACT_ZH[s.action] || s.action}」可能在误伤正常用户：建议先降为「上报」，核查命中详情（${s.topDetails.join('；') || '无'}）后再决定`, { severity: 'high', evidence: ev })
    else if (BULK.has(s.name) && s.devices >= minDevices)
      push('bulk', s.name, null, `${s.devices} 台设备命中「${label(s.name)}」：不建议直接封禁（正常用户也可能用模拟器 / 多开）。建议在注册、领券、活动、交易接口要求完整性令牌并按风险等级限流，结合攻击取证里的疑似工作室整批核实`, { severity: 'medium', evidence: ev })
  }
  for (const n of CRITICAL_VISIBLE) {
    const cur = effectiveAction(n, deps.builds, deps.overrides)
    if (cur.action === 'ignore') push('enable', n, 'report', `「${label(n)}」当前处置为「忽略」：命中时客户端不上报，服务端看不到这类攻击。建议至少改为「上报」，观察一段时间再决定是否拦截`, { severity: 'medium' })
  }
  const sev = { high: 0, medium: 1, low: 2 }
  out.sort((a, b) => sev[a.severity] - sev[b.severity] || (b.evidence?.devices || 0) - (a.evidence?.devices || 0))
  return { from, to, activeDevices: active.size, stats, suggestions: out }
}

/** 按编号应用建议：返回 { overrides（新的覆盖内容）, applied: [建议], skipped: [{id, reason}] } */
export function applyAdvice(overrides, suggestions, ids) {
  const o = JSON.parse(JSON.stringify(overrides || {}))
  o.global = o.global || {}
  o.global.detections = o.global.detections || {}
  o.builds = o.builds || {}
  const byId = new Map(suggestions.map((s) => [s.id, s]))
  const applied = []
  const skipped = []
  for (const id of ids || []) {
    const s = byId.get(id)
    if (!s) { skipped.push({ id, reason: '建议不存在或已过期（数据有变化，请刷新后重试）' }); continue }
    if (!s.applicable) { skipped.push({ id, reason: '这条建议需要在业务接口侧处理，不能一键应用' }); continue }
    // 同一检测项的其他别名（各端名字）一并去掉，避免规范名与端名同时存在时以端名为准
    for (const k of Object.keys(o.global.detections)) if (canonName(k) === s.name) delete o.global.detections[k]
    o.global.detections[s.name] = { ...(o.global.detections[s.name] || {}), action: s.to }
    applied.push(s)
  }
  return { overrides: o, applied, skipped }
}
