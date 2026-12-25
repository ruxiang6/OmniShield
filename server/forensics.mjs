// 攻击取证（控制台「攻击取证」页 + 月报）：从风险事件里还原「谁、用什么工具、在哪、攻击哪个版本、什么时候」
//   · 攻击工具识别：按检测项与详情里的特征归到具体工具（Frida、Xposed / LSPosed、Magisk、GameGuardian、抓包代理、模拟器、多开、云手机、脚本连点…）
//   · 设备画像：首次 / 最近出现、平台、版本、渠道、用过的工具、命中的检测、IP 数与网段 / 地域、风险分、是否吊销
//   · 地域：配了 IP 库（SHIELD_GEO_CSV：每行「起始 IP,结束 IP,地域」，可由 ip2region / GeoLite2 等导出）按地域统计，否则按 /16 网段
//   · 趋势：按天的事件 / 攻击设备数；版本、渠道分布；月报与上月对比，附处置建议
import { advise } from './advisor.mjs'
import { existsSync, readFileSync } from 'fs'

// 攻击工具：先按详情特征识别具体工具，没有特征时按检测项归类
const TOOL_RULES = [
  [/renderdoc|gapii|gapid|libgles_mgd|gpu-debug-layers|gles\.layers|vulkan\.layers|framecap/i, 'GPU 抓帧（RenderDoc / AGI 等）'],
  [/frida|gum-js|gmain|gdbus|linjector|27042|re\.frida/i, 'Frida'],
  [/lsposed|lspd|edxposed|xposed|riru/i, 'Xposed / LSPosed'],
  [/magisk|zygisk|kernelsu|apatch|supersu|\/su\b|busybox/i, 'Magisk / Root 工具'],
  [/substrate|cydia|ellekit|libhooker|substitute|tweakinject|dobby|shadowhook|inline.?hook|libc-/i, 'Hook 框架'],
  [/gameguardian|catch_\.me_\.if|cheat.?engine|八门神器|葫芦侠|烧饼|memory.?tool|guardian/i, '内存修改器（GameGuardian 等）'],
  [/charles|fiddler|mitm|burp|proxyman|httpcanary|packet.?capture|reqable|小黄鸟/i, '抓包代理（Charles / Fiddler 等）'],
  [/autojs|auto\.js|按键精灵|触动精灵|节点精灵|hamibot|injected-touch|auto.?click|连点/i, '自动化脚本 / 连点器'],
  [/virtualapp|parallel|dualspace|multiopen|多开|分身|xspace|island|shelter|太极|vmos/i, '多开 / 虚拟空间'],
  [/redfinger|红手指|云手机|ld.?cloud|多多云|cloud.?phone/i, '云手机'],
  [/nox|bluestacks|mumu|ldplayer|雷电|夜神|逍遥|genymotion|goldfish|ranchu|vbox|emulator/i, '模拟器'],
  [/scrcpy|anydesk|teamviewer|todesk|向日葵|sunlogin|airdroid|remote/i, '远程控制'],
  [/speed|变速|timescale/i, '变速器'],
  [/tracerpid|jdwp|ptrace|debugger|lldb|gdb|ida/i, '调试器']
]
const NAME_TOOL = {
  debugger: '调试器', injection: '注入框架', fridaPort: 'Frida', hook: 'Hook 框架', integrity: '重打包 / 篡改', resign: '重签名',
  emulator: '模拟器', proxy: '抓包代理（Charles / Fiddler 等）', speedHack: '变速器', speed: '变速器', root: 'Magisk / Root 工具', jailbreak: '越狱',
  multiOpen: '多开 / 虚拟空间', accessibility: '无障碍滥用', screenShare: '投屏 / 录屏', mirror: '投屏 / 录屏', usbDebug: 'USB 调试',
  remoteControl: '远程控制', cloudPhone: '云手机', memoryTool: '内存修改器（GameGuardian 等）', autoClicker: '自动化脚本 / 连点器', attest: '设备证明失败', frameCapture: 'GPU 抓帧（RenderDoc / AGI 等）'
}
/** 一条事件对应的攻击工具（没有就返回 null） */
export function toolOf(e) {
  if (e.type === 'tampered') return '重打包 / 篡改'
  if (e.type === 'token-deny' && /tampered|cert/.test(e.reason || '')) return '重打包 / 篡改'
  if (e.type !== 'risk') return null
  const text = `${e.detail || ''}`
  // 检测项本身已经很具体的（Frida 端口、重打包、越狱）直接用；否则先看详情特征
  if (['fridaPort', 'integrity', 'resign', 'jailbreak'].includes(e.name)) return NAME_TOOL[e.name]
  for (const [re, t] of TOOL_RULES) if (re.test(text)) return t
  return NAME_TOOL[e.name] || e.name || null
}

// ── 地域 ──
const ip2n = (ip) => {
  const m = /(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(String(ip || ''))
  return m ? ((+m[1] << 24) >>> 0) + (+m[2] << 16) + (+m[3] << 8) + +m[4] : null
}
let geo = null
function loadGeo() {
  const f = process.env.SHIELD_GEO_CSV
  if (geo && geo.f === f) return geo
  geo = { f, rows: [] }
  if (f && existsSync(f)) {
    for (const l of readFileSync(f, 'utf8').split('\n')) {
      const [a, b, ...r] = l.split(',')
      const x = ip2n(a)
      const y = ip2n(b)
      if (x != null && y != null && r.length) geo.rows.push([x, y, r.join(',').trim()])
    }
    geo.rows.sort((p, q) => p[0] - q[0])
  }
  return geo
}
/** IP → 地域（有 IP 库）或 /16 网段；内网 / 本机单独标出 */
export function regionOf(ip) {
  const s = String(ip || '').replace(/^::ffff:/, '')
  const n = ip2n(s)
  if (n == null) return s ? '其他（IPv6）' : '未知'
  if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(s)) return '内网 / 本机'
  const g = loadGeo()
  if (g.rows.length) {
    let lo = 0
    let hi = g.rows.length - 1
    while (lo <= hi) {
      const mid = (lo + hi) >> 1
      const [a, b, r] = g.rows[mid]
      if (n < a) hi = mid - 1
      else if (n > b) lo = mid + 1
      else return r
    }
    return '未知地域'
  }
  return `${s.split('.').slice(0, 2).join('.')}.*.*`
}

const inc = (m, k, by = 1) => m.set(k, (m.get(k) || 0) + by)
const addSet = (m, k, v) => (m.get(k) || m.set(k, new Set()).get(k)).add(v)
const top = (m, n = 20) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, n)

/**
 * 时间范围统计。deps: { store, score(id), revoked() }；from / to：YYYY-MM-DD（to 含当天）
 */
/** 网段（工作室聚类用）：IPv4 /24、IPv6 /64；内网 / 本机地址也照常归组（工作室常走同一出口或同一内网） */
export function netOf(ip) {
  const v = String(ip || '').replace(/^::ffff:/, '')
  if (/^\d+\.\d+\.\d+\.\d+$/.test(v)) return v.split('.').slice(0, 3).join('.') + '.0/24'
  if (v.includes(':')) {
    const full = v.split('::')
    const head = full[0].split(':').filter(Boolean)
    return head.slice(0, 4).join(':') + '::/64'
  }
  return ''
}
// 批量作弊（工作室）常用的工具：权重高
const STUDIO_TOOLS = /多开|云手机|模拟器|连点器|自动化脚本|内存修改器|变速器/
/**
 * 工作室识别（GM-116 威胁挖掘）：同一网段（/24 或 /64）出现多台攻击设备即为候选；评分 = 设备数 × (1 + 批量作弊类工具种数 × 0.5)，
 * 渠道 / 版本高度一致再加权。minDevices 默认 3
 */
export function studiosOf(devs, minDevices = 3) {
  const nets = new Map()
  for (const d of devs) {
    for (const n of new Set([...d.ips].map(netOf).filter(Boolean))) {
      const g = nets.get(n) || []
      g.push(d)
      nets.set(n, g)
    }
  }
  const out = []
  for (const [network, ds] of nets) {
    if (ds.length < minDevices) continue
    const tools = new Map()
    const chans = new Map()
    const vers = new Map()
    for (const d of ds) {
      for (const t of d.tools.keys()) tools.set(t, (tools.get(t) || 0) + 1)
      for (const c of d.channels) chans.set(c, (chans.get(c) || 0) + 1)
      for (const v of d.versions) vers.set(v, (vers.get(v) || 0) + 1)
    }
    const batch = [...tools.keys()].filter((t) => STUDIO_TOOLS.test(t))
    const topChan = [...chans.entries()].sort((a, b) => b[1] - a[1])[0]
    const sameChan = topChan && topChan[1] / ds.length >= 0.8
    const reasons = [`同一网段 ${ds.length} 台攻击设备`]
    if (batch.length) reasons.push(`批量作弊工具：${batch.join('、')}`)
    if (sameChan) reasons.push(`${Math.round((topChan[1] / ds.length) * 100)}% 来自同一渠道 ${topChan[0]}`)
    const score = +(ds.length * (1 + batch.length * 0.5) * (sameChan ? 1.2 : 1)).toFixed(1)
    out.push({
      network,
      devices: ds.length,
      score,
      level: score >= 12 ? 'high' : score >= 6 ? 'medium' : 'low',
      reasons,
      tools: [...tools.entries()].sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k} ${v}`),
      channels: [...chans.entries()].sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k} ${v}`),
      versions: [...vers.keys()],
      sample: ds.slice(0, 10).map((d) => d.device),
      first: ds.map((d) => d.first).sort()[0],
      last: ds.map((d) => d.last).sort().slice(-1)[0]
    })
  }
  return out.sort((a, b) => b.score - a.score)
}
export function aggregate(deps, from, to) {
  const f = new Date(`${from}T00:00:00.000Z`).toISOString()
  const t = new Date(Date.parse(`${to}T00:00:00.000Z`) + 86400_000).toISOString()
  const evs = deps.store.eventsRange(f, t)
  const rv = new Set(deps.revoked().devices || [])
  const toolEv = new Map()
  const toolDev = new Map()
  const codeEv = new Map()
  const verEv = new Map()
  const verDev = new Map()
  const chanDev = new Map()
  const platDev = new Map()
  const regionDev = new Map()
  const day = new Map()
  const dayDev = new Map()
  const dev = new Map()
  const types = new Map()
  for (const e of evs) {
    inc(types, e.type)
    const tool = toolOf(e)
    if (!tool || !e.device) continue
    const d = dev.get(e.device) || { device: e.device, first: e.at, last: e.at, events: 0, tools: new Map(), codes: new Set(), versions: new Set(), channels: new Set(), ips: new Set(), regions: new Set(), platform: e.platform || '' }
    dev.set(e.device, d)
    d.last = e.at
    d.events++
    inc(d.tools, tool)
    if (e.code) d.codes.add(`${e.code} ${e.name || ''}`.trim())
    if (e.appVersion) d.versions.add(e.appVersion)
    if (e.channel) d.channels.add(e.channel)
    if (e.platform) d.platform = e.platform
    inc(toolEv, tool)
    addSet(toolDev, tool, e.device)
    if (e.code) inc(codeEv, `${e.code} ${e.name || ''}`.trim())
    if (e.appVersion) {
      inc(verEv, e.appVersion)
      addSet(verDev, e.appVersion, e.device)
    }
    addSet(chanDev, e.channel || '（无渠道号）', e.device)
    addSet(platDev, e.platform || '未知', e.device)
    const dk = e.at.slice(0, 10)
    inc(day, dk)
    addSet(dayDev, dk, e.device)
  }
  // 设备的 IP / 地域取设备记录（最近 IP）与风控里的 IP 历史
  for (const d of dev.values()) {
    const info = deps.store.device(d.device) || {}
    if (info.ip) d.ips.add(info.ip)
    for (const ip of deps.ipsOf ? deps.ipsOf(d.device) : []) d.ips.add(ip)
    for (const ip of d.ips) d.regions.add(regionOf(ip))
    for (const r of d.regions) addSet(regionDev, r, d.device)
    if (!d.versions.size && info.appVersion) d.versions.add(info.appVersion)
  }
  const days = []
  for (let x = Date.parse(`${from}T00:00:00.000Z`); x < Date.parse(t); x += 86400_000) {
    const k = new Date(x).toISOString().slice(0, 10)
    days.push({ day: k, events: day.get(k) || 0, devices: dayDev.get(k)?.size || 0 })
  }
  const devices = [...dev.values()]
    .sort((a, b) => b.events - a.events)
    .slice(0, 50)
    .map((d) => {
      const s = deps.score(d.device)
      return { device: d.device, platform: d.platform, first: d.first, last: d.last, events: d.events, tools: top(d.tools, 8).map(([k]) => k), codes: [...d.codes].slice(0, 10), versions: [...d.versions], channels: [...d.channels], ips: d.ips.size, regions: [...d.regions], score: s.score, level: s.level, revoked: rv.has(d.device) }
    })
  return {
    from,
    to,
    geo: loadGeo().rows.length ? 'ip-db' : 'subnet',
    summary: {
      events: evs.length,
      riskEvents: types.get('risk') || 0,
      attackDevices: dev.size,
      tampered: (types.get('tampered') || 0),
      revokedAttackers: devices.filter((d) => d.revoked).length,
      highRisk: devices.filter((d) => d.level === 'high').length,
      tokenIssued: types.get('token-issue') || 0,
      tokenDenied: types.get('token-deny') || 0,
      verifyFail: types.get('token-verify-fail') || 0
    },
    tools: [...toolDev.entries()].map(([k, s]) => ({ tool: k, devices: s.size, events: toolEv.get(k) || 0 })).sort((a, b) => b.devices - a.devices || b.events - a.events),
    codes: top(codeEv, 30).map(([k, v]) => ({ code: k, events: v })),
    versions: [...verDev.entries()].map(([k, s]) => ({ version: k, devices: s.size, events: verEv.get(k) || 0 })).sort((a, b) => b.devices - a.devices),
    channels: [...chanDev.entries()].map(([k, s]) => ({ channel: k, devices: s.size })).sort((a, b) => b.devices - a.devices),
    platforms: [...platDev.entries()].map(([k, s]) => ({ platform: k, devices: s.size })).sort((a, b) => b.devices - a.devices),
    regions: [...regionDev.entries()].map(([k, s]) => ({ region: k, devices: s.size })).sort((a, b) => b.devices - a.devices).slice(0, 30),
    days,
    devices,
    studios: studiosOf([...dev.values()], deps.studioMin || 3).slice(0, 30)
  }
}

/** 单台设备画像 + 时间线 */
export function deviceProfile(deps, id) {
  const evs = deps.store.deviceEvents(id)
  const info = deps.store.device(id) || null
  const tools = new Map()
  for (const e of evs) {
    const t = toolOf(e)
    if (t) inc(tools, t)
  }
  const ips = new Set([info?.ip, ...(deps.ipsOf ? deps.ipsOf(id) : [])].filter(Boolean))
  return {
    device: id,
    info,
    score: deps.score(id),
    revoked: (deps.revoked().devices || []).includes(id),
    tools: top(tools).map(([tool, events]) => ({ tool, events })),
    regions: [...new Set([...ips].map(regionOf))],
    timeline: evs.map((e) => ({ at: e.at, type: e.type, code: e.code || '', name: e.name || '', detail: String(e.detail || e.reason || e.problems || '').slice(0, 200), tool: toolOf(e), version: e.appVersion || '', build: e.buildId || '' }))
  }
}

/** 处置建议（按本期主要攻击手段） */
function advice(a) {
  const out = []
  const has = (t) => a.tools.find((x) => x.tool === t)
  if (has('Frida') || has('Hook 框架') || has('注入框架') || has('Xposed / LSPosed')) out.push('注入 / Hook 攻击活跃：把 injection、fridaPort、hook 的处置设为 exit；核心算法开代码虚拟化（策略 assets.mode = "apply" 按资产分级自动处理）')
  if (has('重打包 / 篡改') || has('重签名')) out.push('出现重打包 / 改包：确认完整性处置为 exit；业务接口接入完整性令牌（只放行真 App），并核查对应渠道 / 下载来源')
  if (has('抓包代理（Charles / Fiddler 等）')) out.push('有人抓包分析接口：开启证书固定（server.pins）与完整性令牌的请求签名，防改包重放')
  if (has('自动化脚本 / 连点器') || has('多开 / 虚拟空间') || has('云手机') || has('模拟器')) out.push('批量 / 自动化操作（脚本、多开、云手机、模拟器）：在活动、注册、领券等接口要求完整性令牌 lvl ≤ medium，并按设备风险分限流')
  if (has('内存修改器（GameGuardian 等）') || has('变速器')) out.push('出现内存修改 / 变速：关键数值做服务端校验，memoryTool、speedHack 处置设为 exit')
  const old = a.versions.slice(1).filter((v) => v.devices >= Math.max(3, (a.versions[0]?.devices || 0) / 2))
  if (old.length) out.push(`攻击集中在多个版本（${a.versions.slice(0, 3).map((v) => v.version).join('、')}）：旧版本防护较弱时考虑强制升级`)
  const hi = a.devices.filter((d) => d.level === 'high' && !d.revoked)
  if (hi.length) out.push(`${hi.length} 台高风险设备尚未吊销：在「设备」页核实后吊销`)
  const st = (a.studios || []).filter((x) => x.level !== 'low')
  if (st.length) out.push(`发现 ${st.length} 个疑似工作室（${st.slice(0, 3).map((x) => `${x.network} ${x.devices} 台`).join('、')}）：整批核实后吊销设备；活动 / 注册 / 领奖接口对这些网段限流或加人机验证，并结合账号侧（同设备 / 同网段多账号）一起处置`)
  if (has('GPU 抓帧（RenderDoc / AGI 等）')) out.push('有人用 GPU 抓帧工具分析画面与美术资源：frameCapture 处置设为 exit，美术资源开启资源加密')
  if (!out.length) out.push('本期没有明显的集中攻击，保持当前策略')
  return out
}

/** 月报（month = YYYY-MM）：本月统计 + 与上月对比 + 处置建议；返回 { html, md, data } */
export function monthlyReport(deps, month) {
  if (!/^\d{4}-\d{2}$/.test(month)) throw new Error('month 格式：YYYY-MM')
  const [y, m] = month.split('-').map(Number)
  const last = new Date(Date.UTC(y, m, 0)).getUTCDate()
  const a = aggregate(deps, `${month}-01`, `${month}-${String(last).padStart(2, '0')}`)
  const py = m === 1 ? y - 1 : y
  const pm = m === 1 ? 12 : m - 1
  const pmon = `${py}-${String(pm).padStart(2, '0')}`
  const plast = new Date(Date.UTC(py, pm, 0)).getUTCDate()
  const p = aggregate(deps, `${pmon}-01`, `${pmon}-${String(plast).padStart(2, '0')}`)
  const delta = (x, y0) => (y0 ? `${x >= y0 ? '+' : ''}${(((x - y0) / y0) * 100).toFixed(0)}%` : x ? '新增' : '—')
  const tips = advice(a)
  // 结构化、可一键应用的建议（有构建记录 / 覆盖信息时）
  const sug = deps.builds ? advise(deps, { from: `${month}-01`, to: `${month}-${String(last).padStart(2, '0')}` }).suggestions : []
  const prevTool = new Map(p.tools.map((x) => [x.tool, x.devices]))
  const md = [
    `# 攻击取证月报 · ${month}`,
    '',
    `统计范围 ${a.from} ~ ${a.to}；对比上月 ${pmon}。地域按${a.geo === 'ip-db' ? ' IP 库' : ' /16 网段（未配置 IP 库）'}统计。`,
    '',
    '## 概况',
    '',
    '| 指标 | 本月 | 上月 | 变化 |',
    '|---|---|---|---|',
    `| 攻击设备 | ${a.summary.attackDevices} | ${p.summary.attackDevices} | ${delta(a.summary.attackDevices, p.summary.attackDevices)} |`,
    `| 风险事件 | ${a.summary.riskEvents} | ${p.summary.riskEvents} | ${delta(a.summary.riskEvents, p.summary.riskEvents)} |`,
    `| 被改客户端（篡改上报） | ${a.summary.tampered} | ${p.summary.tampered} | ${delta(a.summary.tampered, p.summary.tampered)} |`,
    `| 高风险设备 | ${a.summary.highRisk} | ${p.summary.highRisk} | ${delta(a.summary.highRisk, p.summary.highRisk)} |`,
    `| 完整性令牌 签发 / 拒签 / 验证失败 | ${a.summary.tokenIssued} / ${a.summary.tokenDenied} / ${a.summary.verifyFail} | ${p.summary.tokenIssued} / ${p.summary.tokenDenied} / ${p.summary.verifyFail} | |`,
    '',
    '## 攻击工具',
    '',
    '| 工具 | 设备 | 事件 | 较上月（设备） |',
    '|---|---|---|---|',
    ...a.tools.map((x) => `| ${x.tool} | ${x.devices} | ${x.events} | ${delta(x.devices, prevTool.get(x.tool) || 0)} |`),
    '',
    '## 版本分布（攻击设备）',
    '',
    '| 版本 | 设备 | 事件 |',
    '|---|---|---|',
    ...a.versions.slice(0, 15).map((x) => `| ${x.version} | ${x.devices} | ${x.events} |`),
    '',
    '## 渠道 / 平台 / 地域',
    '',
    `- 渠道：${a.channels.slice(0, 10).map((x) => `${x.channel} ${x.devices}`).join('；') || '—'}`,
    `- 平台：${a.platforms.map((x) => `${x.platform} ${x.devices}`).join('；') || '—'}`,
    `- 地域：${a.regions.slice(0, 10).map((x) => `${x.region} ${x.devices}`).join('；') || '—'}`,
    '',
    '## 每日趋势',
    '',
    '| 日期 | 事件 | 攻击设备 |',
    '|---|---|---|',
    ...a.days.filter((d) => d.events).map((d) => `| ${d.day} | ${d.events} | ${d.devices} |`),
    '',
    '## 疑似工作室（同一网段成批的攻击设备）',
    '',
    ...(a.studios.length ? ['| 网段 | 设备 | 评分 | 依据 | 工具 | 渠道 |', '|---|---|---|---|---|---|', ...a.studios.slice(0, 15).map((x) => `| ${x.network} | ${x.devices} | ${x.score}（${x.level}） | ${x.reasons.join('；')} | ${x.tools.slice(0, 5).join('、')} | ${x.channels.slice(0, 3).join('、')} |`)] : ['本月未发现（同一网段 3 台以上攻击设备）。']),
    '',
    '## 重点设备（事件最多的 15 台）',
    '',
    '| 设备 | 平台 | 版本 | 工具 | 事件 | 风险 | 吊销 |',
    '|---|---|---|---|---|---|---|',
    ...a.devices.slice(0, 15).map((d) => `| ${d.device.slice(0, 16)} | ${d.platform} | ${d.versions.join(' ')} | ${d.tools.join('、')} | ${d.events} | ${d.level}（${d.score}） | ${d.revoked ? '是' : '否'} |`),
    '',
    '## 处置建议',
    '',
    ...tips.map((x) => `- ${x}`),
    '',
    ...(sug.length
      ? ['## 可一键应用的策略建议', '', `控制台「攻击取证 → 策略建议」或 POST /api/admin/advice/apply 按编号应用（编号对应本月时间窗：from = ${month}-01，to = ${month}-${String(last).padStart(2, '0')}），客户端下次拉取策略时生效。`, '', '| 编号 | 检测项 | 当前 → 建议 | 依据 |', '| --- | --- | --- | --- |',
         ...sug.map((x) => `| ${x.id} | ${x.label} | ${x.from} → ${x.to || '（接口侧处理）'} | ${x.reason.replace(/\|/g, '／')} |`), '']
      : [])
  ].join('\n')
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c])
  // Markdown 表格 → HTML（月报只用到标题、段落、列表、表格）
  const html = `<!doctype html><html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>攻击取证月报 ${month}</title>
<style>:root{--bg:#fff;--fg:#1d2433;--mut:#6b7280;--line:#e5e7eb}@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--fg:#e5e7eb;--mut:#9ca3af;--line:#262b35}}
body{margin:0 auto;max-width:960px;padding:16px;background:var(--bg);color:var(--fg);font:14px/1.6 -apple-system,"PingFang SC","Microsoft YaHei",sans-serif}
table{border-collapse:collapse;width:100%;font-size:13px;margin:8px 0}th,td{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left}h1{font-size:22px}h2{font-size:17px;margin-top:24px}p,li{color:var(--fg)}.wrap{overflow-x:auto}</style></head><body>
${(() => {
    const lines = md.split('\n')
    const out = []
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i]
      if (l.startsWith('# ')) out.push(`<h1>${esc(l.slice(2))}</h1>`)
      else if (l.startsWith('## ')) out.push(`<h2>${esc(l.slice(3))}</h2>`)
      else if (l.startsWith('- ')) out.push(`<li>${esc(l.slice(2))}</li>`)
      else if (l.startsWith('|')) {
        const rows = []
        while (i < lines.length && lines[i].startsWith('|')) rows.push(lines[i++])
        i--
        const cells = (r) => r.slice(1, -1).split('|').map((c) => c.trim())
        out.push(`<div class="wrap"><table><tr>${cells(rows[0]).map((c) => `<th>${esc(c)}</th>`).join('')}</tr>${rows.slice(2).map((r) => `<tr>${cells(r).map((c) => `<td>${esc(c)}</td>`).join('')}</tr>`).join('')}</table></div>`)
      } else if (l.trim()) out.push(`<p>${esc(l)}</p>`)
    }
    return out.join('\n')
  })()}
</body></html>`
  return { md, html, data: { month, current: a, previous: { month: pmon, summary: p.summary, tools: p.tools }, advice: tips, suggestions: sug } }
}
