// 风控引擎（BK-079 / BK-080）：外挂特征库云端下发、熔断阈值、设备指纹 × 行为交叉分析、风险情报接口、多级预警推送
//   特征库 signatures.json：各端外挂 / 注入 / 多开 / 云手机 / Root 文件等特征，随签名策略下发，客户端与内置特征合并（本地缓存，下次启动即生效）
//   熔断：同一构建的某项检测在窗口内命中设备数与占比超过阈值（且客户端处置会打断业务）→ 该构建该项自动降级为 report，到期自动恢复，
//         防止系统升级等引起的大面积误报把正常用户挡在门外
//   升级：单台设备在短窗口内风险事件过多 → 自动吊销（默认关闭）
//   交叉分析：设备指纹变化、同一指纹多个设备号、账号换设备、IP 波动、启动频率与间隔规律（脚本）、高危检测项、篡改 → 0–100 风险分
//   预警：Webhook（通用 JSON / 企业微信 / 钉钉 / 飞书机器人），按级别过滤、同一事项 10 分钟内不重复；短信 / 邮件经对接网关的 Webhook 实现
import { createHmac } from 'crypto'

const H = 3600_000
const DEFAULT = {
  fuse: { enabled: true, windowMin: 60, minDevices: 20, ratio: 0.3, downgradeTo: 'report', holdMin: 360 },
  escalate: { enabled: false, windowMin: 10, hits: 20 },
  alerts: [],
  intelKey: '',
  highScore: 70,
  mediumScore: 40
}
const DISRUPT = new Set(['warn', 'block', 'exit'])
const CRITICAL = new Set(['root', 'jailbreak', 'injection', 'hook', 'fridaPort', 'emulator', 'memoryTool', 'cloudPhone', 'multiOpen', 'integrity', 'resign', 'debugger', 'speed', 'speedHack', 'remoteControl', 'autoClicker'])
const LEVEL = { low: 0, medium: 1, high: 2 }

export function createRiskCtl({ readJson, writeJson, event, revokeDevice, isRevoked, deviceInfo = () => null, now = () => Date.now(), fetchImpl = globalThis.fetch }) {
  const cfg = () => ({ ...DEFAULT, ...(readJson('riskctl.json', {}) || {}), fuse: { ...DEFAULT.fuse, ...(readJson('riskctl.json', {})?.fuse || {}) }, escalate: { ...DEFAULT.escalate, ...(readJson('riskctl.json', {})?.escalate || {}) } })
  const state = readJson('riskctl-state.json', null) || { dev: {}, fp: {}, acct: {}, fuses: [], hits: {}, seen: {}, levels: {} }
  let dirty = null
  const save = () => {
    if (dirty) return
    dirty = setTimeout(() => {
      dirty = null
      writeJson('riskctl-state.json', state)
    }, 1000)
  }
  const prune = (arr, ms) => {
    const t = now() - ms
    while (arr.length && arr[0][0] < t) arr.shift()
    return arr
  }
  const dev = (id) => (state.dev[id] ||= { ips: [], starts: [], risks: [], fps: [], accts: [] })

  // ── 特征库 ──
  const signatures = () => readJson('signatures.json', { version: 0 })
  function sigsFor(platform) {
    const s = signatures()
    const p = platform === 'android' || platform === 'harmony' || platform === 'ios' ? platform : platform === 'macos' ? 'ios' : 'desktop'
    return { v: s.version || 0, ...(s[p] || {}) }
  }
  function setSignatures(v) {
    const cur = signatures()
    const next = { ...v, version: (cur.version || 0) + 1 }
    writeJson('signatures.json', next)
    event({ type: 'admin', action: 'signatures-update', version: next.version })
    return next
  }

  // ── 设备活动（每次上报 / 拉策略 / 证明） ──
  function onSeen(body, ip, kind) {
    const id = String(body.device || '').slice(0, 64)
    if (!id) return
    const d = dev(id)
    const t = now()
    prune(d.ips, 24 * H).push([t, String(ip || '')])
    if (kind === 'policy' || kind === 'attest') prune(d.starts, 24 * H).push([t])
    const fp = String(body.fp || '').slice(0, 128)
    if (fp) {
      if (!d.fps.some((x) => x[1] === fp)) d.fps.push([t, fp])
      prune(d.fps, 30 * 24 * H)
      const set = (state.fp[fp] ||= [])
      if (!set.some((x) => x[1] === id)) set.push([t, id])
      prune(set, 30 * 24 * H)
    }
    const acct = String(body.account || '').slice(0, 128)
    if (acct) {
      if (!d.accts.some((x) => x[1] === acct)) d.accts.push([t, acct])
      const set = (state.acct[acct] ||= [])
      if (!set.some((x) => x[1] === id)) set.push([t, id])
      prune(set, 7 * 24 * H)
    }
    // 熔断用：每个构建窗口内的活跃设备
    if (body.buildId) {
      const seen = (state.seen[body.buildId] ||= {})
      seen[id] = t
    }
    save()
  }

  // ── 风险上报 ──
  function onRisk(body, evs, ip, extra = {}) {
    const id = String(body.device || '').slice(0, 64)
    onSeen(body, ip, 'risk')
    if (!id) return
    const c = cfg()
    const d = dev(id)
    const t = now()
    for (const e of evs) {
      prune(d.risks, 7 * 24 * H).push([t, String(e.name || ''), String(e.action || '')])
      // 熔断统计：构建 × 检测项 → 设备最近命中时间（只统计会打断业务的处置）
      if (body.buildId && e.name && DISRUPT.has(String(e.action))) {
        const k = `${body.buildId}|${e.name}`
        ;(state.hits[k] ||= {})[id] = t
        checkFuse(body.buildId, String(e.name), c)
      }
    }
    if (extra.tampered) d.tampered = t
    // 升级：短时间内事件过多 → 吊销
    if (c.escalate.enabled && evs.length) {
      const recent = d.risks.filter((x) => x[0] >= t - c.escalate.windowMin * 60_000).length
      if (recent >= c.escalate.hits && !isRevoked(id)) {
        revokeDevice(id)
        event({ type: 'auto-revoke', device: id, events: recent, windowMin: c.escalate.windowMin })
        alert('high', `auto-revoke:${id}`, `设备 ${id} 在 ${c.escalate.windowMin} 分钟内上报 ${recent} 次风险，已自动吊销`, { device: id, events: recent })
      }
    }
    // 风险分跨级预警（同一设备最多每 5 秒算一次，高并发上报时控制开销）
    if (d.scored && t - d.scored < 5000) return save()
    d.scored = t
    const s = score(id)
    const prev = state.levels[id] || 'low'
    if (LEVEL[s.level] > LEVEL[prev]) {
      state.levels[id] = s.level
      if (s.level !== 'low') alert(s.level, `level:${id}:${s.level}`, `设备 ${id} 风险等级升至 ${s.level === 'high' ? '高' : '中'}（${s.score} 分）：${s.reasons.join('；')}`, { device: id, score: s.score, reasons: s.reasons })
    }
    save()
  }

  function checkFuse(build, name, c) {
    if (!c.fuse.enabled) return
    const t = now()
    const win = c.fuse.windowMin * 60_000
    if (state.fuses.some((f) => f.build === build && f.name === name && f.until > t)) return
    const hits = Object.values(state.hits[`${build}|${name}`] || {}).filter((x) => x >= t - win).length
    const active = Object.values(state.seen[build] || {}).filter((x) => x >= t - win).length
    if (hits >= c.fuse.minDevices && active > 0 && hits / active >= c.fuse.ratio) {
      const f = { build, name, at: t, until: t + c.fuse.holdMin * 60_000, hits, active, to: c.fuse.downgradeTo }
      state.fuses.push(f)
      event({ type: 'fuse', ...f })
      alert('high', `fuse:${build}:${name}`, `熔断：构建 ${build} 的「${name}」在 ${c.fuse.windowMin} 分钟内命中 ${hits} / ${active} 台设备（${Math.round((hits / active) * 100)}%），已自动降级为 ${c.fuse.downgradeTo}，${c.fuse.holdMin} 分钟后恢复`, f)
      save()
    }
  }
  /** 当前生效的熔断覆盖（合并进下发策略） */
  function fuseOverrides(build) {
    const t = now()
    state.fuses = state.fuses.filter((f) => f.until > t - 7 * 24 * H)
    const o = {}
    for (const f of state.fuses) if (f.build === build && f.until > t) o[f.name] = { action: f.to, fused: true }
    return o
  }
  function resetFuse(build, name) {
    state.fuses = state.fuses.filter((f) => !(f.build === build && (!name || f.name === name)))
    for (const k of Object.keys(state.hits)) if (k.startsWith(build + '|') && (!name || k === `${build}|${name}`)) delete state.hits[k]
    event({ type: 'admin', action: 'fuse-reset', build, name })
    save()
  }

  // ── 交叉分析评分 ──
  function score(id) {
    const c = cfg()
    const d = state.dev[id]
    if (!d) return { device: id, score: 0, level: 'low', reasons: [], known: false }
    const t = now()
    let s = 0
    const reasons = []
    const add = (n, r) => {
      s += n
      reasons.push(r)
    }
    if (isRevoked(id)) add(100, '设备已吊销')
    if (d.tampered && t - d.tampered < 30 * 24 * H) add(40, '安装包被篡改 / 重打包')
    const ips = new Set(d.ips.filter((x) => x[0] >= t - 24 * H).map((x) => x[1]))
    const nets = new Set([...ips].map((x) => x.replace(/^::ffff:/, '').split('.').slice(0, 2).join('.')))
    if (ips.size >= 5) add(25, `24 小时内 ${ips.size} 个 IP`)
    if (nets.size >= 3) add(10, `24 小时内 ${nets.size} 个网段`)
    const starts = d.starts.filter((x) => x[0] >= t - H).map((x) => x[0])
    if (starts.length >= 30) add(20, `1 小时内启动 ${starts.length} 次`)
    if (starts.length >= 10) {
      const iv = starts.slice(1).map((x, i) => x - starts[i])
      const mean = iv.reduce((a, b) => a + b, 0) / iv.length
      const sd = Math.sqrt(iv.reduce((a, b) => a + (b - mean) ** 2, 0) / iv.length)
      if (mean > 0 && sd / mean < 0.1) add(15, '启动间隔高度规律（疑似脚本 / 群控）')
    }
    if (d.fps.length >= 3) add(20, `设备指纹变化 ${d.fps.length - 1} 次`)
    const shared = d.fps.map((x) => (state.fp[x[1]] || []).length).reduce((a, b) => Math.max(a, b), 0)
    if (shared >= 3) add(20, `同一硬件指纹对应 ${shared} 个设备号（多开 / 改机）`)
    const acctDevs = d.accts.map((x) => (state.acct[x[1]] || []).length).reduce((a, b) => Math.max(a, b), 0)
    if (acctDevs >= 3) add(20, `账号近 7 天在 ${acctDevs} 台设备登录`)
    const crit = new Set(d.risks.filter((x) => x[0] >= t - 7 * 24 * H && CRITICAL.has(x[1])).map((x) => x[1]))
    if (crit.size) add(Math.min(45, crit.size * 15), `高危环境：${[...crit].join('、')}`)
    s = Math.min(100, s)
    return { device: id, score: s, level: s >= c.highScore ? 'high' : s >= c.mediumScore ? 'medium' : 'low', reasons, known: true, lastSeen: d.ips.length ? new Date(d.ips[d.ips.length - 1][0]).toISOString() : null, info: (() => { const x = deviceInfo(id); return x ? { platform: x.platform, buildId: x.buildId, appVersion: x.appVersion } : null })() }
  }
  function topRisk(limit = 50) {
    return Object.keys(state.dev)
      .map(score)
      .filter((x) => x.score > 0)
      .sort((a, b) => b.score - a.score)
      .slice(0, limit)
  }

  // ── 预警推送 ──
  const sent = new Map()
  function alert(level, key, text, data) {
    const c = cfg()
    const t = now()
    if (sent.has(key) && t - sent.get(key) < 10 * 60_000) return
    sent.set(key, t)
    for (const a of c.alerts || []) {
      if (!a.url || LEVEL[level] < LEVEL[a.minLevel || 'medium']) continue
      let body
      const title = `[OmniShield ${level === 'high' ? '高' : level === 'medium' ? '中' : '低'}危] `
      if (a.format === 'wecom') body = { msgtype: 'text', text: { content: title + text } }
      else if (a.format === 'dingtalk') body = { msgtype: 'text', text: { content: title + text } }
      else if (a.format === 'feishu') body = { msg_type: 'text', content: { text: title + text } }
      else body = { level, key, text, data, at: new Date(t).toISOString() }
      const raw = JSON.stringify(body)
      const headers = { 'content-type': 'application/json' }
      // 通用格式带 HMAC 签名，接收方可验证来源
      if (a.secret && (!a.format || a.format === 'json')) headers['x-omnishield-signature'] = createHmac('sha256', a.secret).update(raw).digest('hex')
      Promise.resolve()
        .then(() => fetchImpl(a.url, { method: 'POST', headers, body: raw, signal: AbortSignal.timeout(8000) }))
        .then((r) => event({ type: 'alert', level, key, url: a.url.replace(/(key|token|access_token)=[^&]+/gi, '$1=***'), status: r.status }))
        .catch((e) => event({ type: 'alert', level, key, url: a.url.replace(/(key|token|access_token)=[^&]+/gi, '$1=***'), error: String(e.message || e) }))
    }
  }

  /** 设备出现过的 IP（取证画像用） */
  const ipsOf = (id) => [...new Set((state.dev[id]?.ips || []).map((x) => x[1]))]
  return { sigsFor, signatures, setSignatures, onSeen, onRisk, fuseOverrides, resetFuse, score, topRisk, alert, config: cfg, setConfig: (v) => writeJson('riskctl.json', v), state, ipsOf }
}

// ── 三端策略一致（BK-081）：统一检测项名称；同一策略下发到各端时换成各端的名字 ──
//   规范名 → 各端名（未列出的同名）
export const CANON = {
  root: { android: 'root', harmony: 'root', ios: 'jailbreak', macos: 'jailbreak' },
  screenShare: { android: 'screenShare', harmony: 'screenShare', ios: 'mirror', macos: 'mirror' }
}
const plat = (p) => (p === 'android' || p === 'harmony' || p === 'ios' || p === 'macos' ? p : p === 'android-sdk' ? 'android' : /^ios/.test(p || '') ? 'ios' : /^harmony/.test(p || '') ? 'harmony' : 'desktop')
/** 各端名 → 规范名 */
export function canonName(name) {
  for (const [c, m] of Object.entries(CANON)) if (Object.values(m).includes(name)) return c
  return name
}
/** 策略里的检测项（规范名或任一端的名字）换成目标端的名字；同一项既有规范名又有该端原名时，该端原名优先 */
export function translateDetections(dets, platform) {
  const p = plat(platform)
  const out = {}
  for (const [k, v] of Object.entries(dets || {})) {
    const c = canonName(k)
    const name = (CANON[c] && CANON[c][p]) || k
    if (out[name] && k !== name) continue
    out[name] = v
  }
  return out
}
/**
 * 一致性报告：按应用（同名构建）汇总各端加固时的处置 + 服务端当前覆盖，按规范名对齐，标出同一检测项各端处置不一致的行
 */
export function consistency(builds, overrides) {
  const apps = {}
  for (const b of builds) {
    if (!b.detections) continue
    const p = plat(b.platform)
    const app = (b.app && b.app.name) || '(未命名)'
    const a = (apps[app] ||= {})
    // 每个平台取最新的构建
    if (a[p] && a[p].createdAt > b.createdAt) continue
    const o = overrides(b.buildId)
    const eff = {}
    for (const [k, v] of Object.entries(b.detections)) eff[canonName(k)] = v
    for (const [k, v] of Object.entries(o || {})) if (v && v.action) eff[canonName(k)] = v.action
    a[p] = { buildId: b.buildId, createdAt: b.createdAt, actions: eff }
  }
  return Object.entries(apps).map(([app, ps]) => {
    const names = [...new Set(Object.values(ps).flatMap((x) => Object.keys(x.actions)))].sort()
    const rows = names.map((n) => {
      const per = Object.fromEntries(Object.entries(ps).map(([p, x]) => [p, x.actions[n] ?? null]))
      const vals = Object.values(per).filter((x) => x !== null)
      return { name: n, per, consistent: new Set(vals).size <= 1 }
    })
    return { app, platforms: Object.fromEntries(Object.entries(ps).map(([p, x]) => [p, x.buildId])), rows, inconsistent: rows.filter((r) => !r.consistent).map((r) => r.name) }
  })
}
