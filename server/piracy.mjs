// 盗版仿冒监测（BK-102：银行招标「盗版仿冒监测与下架时效」、上海农商「7×24 渠道监测 + 钓鱼 App 预警 + 每月监测报告」；GM-004 监测外挂渠道）
//
// 正版登记：上传正版安装包（APK / IPA / HAP）自动提取 包名 / Bundle ID、签名证书（或 iOS 团队）、应用名、图标感知哈希；可补充关键词（品牌名）
// 样本来源（piracy.json → sources，按 intervalMin 定时巡检，也可手动触发）：
//   · dir     采集目录：爬虫 / 人工把下载到的安装包放进来（可带同名 .json 写明 market / url / page），新文件自动分析
//   · urls    下载地址清单：[{ url, market, page }]
//   · feed    外部数据源（第三方渠道监测服务、自建爬虫）：GET 返回 JSON 数组 [{ market, name, package, downloadUrl, page }]
//   · market  应用市场搜索模板：searchUrl 里的 {q} 换成各个关键词，JSON（listPath + fields 字段映射）或 HTML（itemRegex 命名分组）解析结果
//   · 运行时：本平台加固的应用被重签名后一启动，度量核对证书不符 → 自动记为「运行中的盗版」，带安装来源（哪个应用市场装的）、设备数、渠道号、IP
//   元数据先过滤（名称 / 包名与正版相关才下载），控制流量；单个安装包大小有上限
// 判定（与每个正版逐一比对，取最严重的）：
//   · 正版        包名相同且证书是正版证书（同证书不同包名的官方变体也算正版）
//   · 盗版        包名相同但证书不同（重打包 / 二次签名）；或带本平台加固痕迹但证书不同（改包名重打包）
//   · 钓鱼        仿冒且申请了短信 / 无障碍 / 悬浮窗 / 设备管理 / 安装应用等高危权限
//   · 仿冒        图标相同（文件哈希一致或感知哈希相似度 ≥ 阈值）和 / 或 应用名相似（≥ 阈值，含「XX银行极速版」这类包含关系）
//   · 可疑        应用名里出现正版关键词（品牌名），但图标 / 名称相似度不够
// 处置流程：新发现 → 已确认 → 已申请下架 → 已下架（或 误报 / 忽略）；每次变更留痕。复查：定时重新访问样本页面 / 下载地址，
//   404 / 410 或数据源里不再出现即自动记为已下架；按级别计算下架时效（slaHours：高危 24 小时、中危 48 小时，与招标「TOP20 渠道 24 小时、TOP100 渠道 48 小时」对应），
//   超时预警
// 产出：新发现即按级别推送预警（企业微信 / 钉钉 / 飞书 / 通用 JSON，复用风控的预警配置）；证据包（JSON / HTML，含哈希、证书、来源、首次发现时间、图标对比）；
//   下架申请函（发给应用市场的投诉函文本，事实部分自动填好）；月报（HTML / Markdown / JSON：新发现、处置、下架时效达标率、运行中盗版的安装来源分布）
import { createHash, randomBytes } from 'crypto'
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'fs'
import { basename, extname, join } from 'path'
import { appInfo, iconSimilarity, nameSimilarity, normName } from '../core/appinfo.mjs'

export const KIND = { genuine: '正版', pirated: '盗版（重打包）', phishing: '钓鱼仿冒', counterfeit: '仿冒', suspicious: '可疑' }
export const STATUS = { new: '新发现', confirmed: '已确认', 'takedown-requested': '已申请下架', removed: '已下架', 'false-positive': '误报', ignored: '忽略' }
const LEVEL_OF = { pirated: 'high', phishing: 'high', counterfeit: 'medium', suspicious: 'low', genuine: 'none' }
const RANK = { none: 0, low: 1, medium: 2, high: 3 }
const OPEN = new Set(['new', 'confirmed', 'takedown-requested'])
// 安装来源（PackageManager 的安装器包名）→ 渠道名
export const INSTALLERS = {
  'com.xiaomi.market': '小米应用商店',
  'com.huawei.appmarket': '华为应用市场',
  'com.hihonor.appmarket': '荣耀应用市场',
  'com.oppo.market': 'OPPO 软件商店',
  'com.heytap.market': 'OPPO 软件商店',
  'com.bbk.appstore': 'vivo 应用商店',
  'com.tencent.android.qqdownloader': '应用宝',
  'com.qihoo.appstore': '360 手机助手',
  'com.baidu.appsearch': '百度手机助手',
  'com.wandoujia.phoenix2': '豌豆荚',
  'com.meizu.mstore': '魅族应用商店',
  'com.sec.android.app.samsungapps': '三星应用商店',
  'com.lenovo.leos.appstore': '联想乐商店',
  'com.coolapk.market': '酷安',
  'com.android.vending': 'Google Play',
  'com.android.packageinstaller': '安装包直装（非应用市场）',
  'com.google.android.packageinstaller': '安装包直装（非应用市场）',
  'com.miui.packageinstaller': '安装包直装（非应用市场）',
  'com.oplus.appdetail': '安装包直装（非应用市场）'
}
export const installerName = (p) => (!p ? '未知（adb / 系统）' : INSTALLERS[p] || p)
// 仿冒应用常申请的高危权限（钓鱼：截获短信验证码、无障碍代点、悬浮窗覆盖、静默安装、设备管理防卸载）
const DANGER = [
  ['android.permission.READ_SMS', '读短信'],
  ['android.permission.RECEIVE_SMS', '收短信'],
  ['android.permission.SEND_SMS', '发短信'],
  ['android.permission.BIND_ACCESSIBILITY_SERVICE', '无障碍服务'],
  ['android.permission.SYSTEM_ALERT_WINDOW', '悬浮窗'],
  ['android.permission.REQUEST_INSTALL_PACKAGES', '安装应用'],
  ['android.permission.BIND_DEVICE_ADMIN', '设备管理'],
  ['android.permission.READ_CALL_LOG', '读通话记录'],
  ['android.permission.PROCESS_OUTGOING_CALLS', '拦截拨号'],
  ['android.permission.READ_CONTACTS', '读通讯录'],
  ['android.permission.BIND_NOTIFICATION_LISTENER_SERVICE', '读通知']
]
const DEFAULTS = { genuine: [], sources: [], intervalMin: 360, thresholds: { name: 0.8, icon: 0.8, prefilter: 0.5 }, slaHours: { high: 24, medium: 48, low: 168 }, maxDownloadMB: 300, keepSamples: true, owner: '', contact: '' }

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c])
const pick = (o, path) => String(path || '').split('.').filter(Boolean).reduce((a, k) => (a == null ? a : a[k]), o)

export function createPiracy({ dataDir, readJson, writeJson, event = () => {}, alert = () => {}, fetchImpl = (...a) => fetch(...a), now = () => Date.now(), log = () => {} }) {
  const DIR = join(dataDir, 'piracy')
  mkdirSync(join(DIR, 'icons'), { recursive: true })
  mkdirSync(join(DIR, 'samples'), { recursive: true })
  const cfg = () => {
    const c = readJson('piracy.json', {})
    return { ...DEFAULTS, ...c, thresholds: { ...DEFAULTS.thresholds, ...(c.thresholds || {}) }, slaHours: { ...DEFAULTS.slaHours, ...(c.slaHours || {}) } }
  }
  const setCfg = (c) => writeJson('piracy.json', c)
  const findings = () => readJson('piracy-findings.json', { items: {}, seen: {} })
  const saveFindings = (f) => writeJson('piracy-findings.json', f)
  const iso = (t = now()) => new Date(t).toISOString()

  // ── 正版登记 ──
  function addGenuine(buf, extra = {}) {
    const a = appInfo(buf, extra.file || '')
    const c = cfg()
    const id = extra.id || `g-${createHash('sha256').update(a.platform + a.id).digest('hex').slice(0, 10)}`
    const prev = c.genuine.find((g) => g.id === id)
    const g = {
      id,
      name: extra.name || prev?.name || a.name || a.id,
      platform: a.platform,
      ids: [...new Set([...(prev?.ids || []), a.id, ...(extra.ids || [])])].filter(Boolean),
      certs: [...new Set([...(prev?.certs || []), ...(a.certs[0] ? [a.certs[0].sha256] : []), ...(extra.certs || [])])],
      teams: [...new Set([...(prev?.teams || []), ...(a.team ? [a.team] : []), ...(extra.teams || [])])],
      names: [...new Set([...(prev?.names || []), a.name].filter(Boolean))],
      keywords: [...new Set([...(prev?.keywords || []), ...(extra.keywords || [])].filter(Boolean))],
      icons: [...(prev?.icons || []).filter((x) => x.hash?.d !== a.icon?.hash?.d), ...(a.icon ? [{ ...a.icon, version: a.version }] : [])].slice(-10),
      versions: [...new Set([...(prev?.versions || []), a.version].filter(Boolean))].slice(-20),
      addedAt: prev?.addedAt || iso(),
      updatedAt: iso()
    }
    if (a.iconPng) writeFileSync(join(DIR, 'icons', `${id}.png`), a.iconPng)
    c.genuine = [...c.genuine.filter((x) => x.id !== id), g]
    setCfg(c)
    event({ type: 'piracy', action: 'genuine', id, app: a.id })
    return { genuine: g, info: strip(a) }
  }
  const strip = (a) => ({ platform: a.platform, id: a.id, name: a.name, version: a.version, versionCode: a.versionCode, certs: a.certs, team: a.team || '', schemes: a.schemes, perms: a.perms, icon: a.icon, shielded: !!a.shielded, sha256: a.sha256, size: a.size })

  // ── 判定 ──
  const KR = { pirated: 5, phishing: 4, counterfeit: 3, suspicious: 2, genuine: 0 }
  function classify(a, c = cfg()) {
    const th = c.thresholds
    let best = { kind: null, level: 'none', score: -1, reasons: [], genuineId: null, sim: {} }
    const cert = a.certs?.[0]?.sha256 || ''
    const danger = DANGER.filter(([p]) => (a.perms || []).includes(p)).map(([, n]) => n)
    // 只有元数据、包名与某个正版相同：无法核对证书，先判可疑（不拿去和同品牌其他平台的正版比名称）
    const sameId = !cert && !a.team && a.id ? c.genuine.find((g) => g.ids.includes(a.id)) : null
    if (sameId) return { kind: 'suspicious', level: 'low', reasons: ['包名与正版相同，未拿到安装包、无法核对签名证书（需核实是否为官方上架）'], genuineId: sameId.id, sim: { idMatch: true, name: +nameSimilarity(a.name, sameId.name).toFixed(3), icon: null }, danger }
    for (const g of c.genuine) {
      const idMatch = !!a.id && g.ids.includes(a.id)
      const certKnown = !!cert && g.certs.includes(cert)
      const teamKnown = !!a.team && (g.teams || []).includes(a.team)
      const signedOk = certKnown || teamKnown
      const nameSim = Math.max(0, ...[g.name, ...(g.names || []), ...(g.keywords || [])].filter(Boolean).map((n) => nameSimilarity(a.name, n)))
      const kw = (g.keywords || []).find((k) => normName(k).length >= 2 && normName(a.name).includes(normName(k)))
      let iconSim = null
      let iconExact = false
      for (const gi of g.icons || []) {
        if (a.icon?.fileSha && gi.fileSha && a.icon.fileSha === gi.fileSha) iconExact = true
        const s = iconSimilarity(a.icon?.hash, gi.hash)
        if (s !== null && (iconSim === null || s > iconSim)) iconSim = s
      }
      const iconHit = iconExact || (iconSim !== null && iconSim >= th.icon)
      const nameHit = nameSim >= th.name
      const sim = { name: +nameSim.toFixed(3), icon: iconSim === null ? null : +iconSim.toFixed(3), iconExact, idMatch, certKnown: signedOk }
      let kind = null
      const reasons = []
      if (signedOk && (idMatch || !a.id || nameHit || iconHit)) {
        kind = 'genuine'
        reasons.push(idMatch ? '包名与签名证书均为正版' : '签名证书为正版（官方变体）')
      } else if (idMatch && (cert || a.team)) {
        kind = 'pirated'
        reasons.push(`包名与正版相同（${a.id}），签名证书不是正版证书（${a.team ? `团队 ${a.team}` : cert.slice(0, 16)}…）：被重打包 / 二次签名`)
      } else if (a.shielded && cert && (nameHit || iconHit)) {
        kind = 'pirated'
        reasons.push(`带本平台加固痕迹但证书不是正版证书、包名被改成 ${a.id}：改包名重打包`)
      } else if (iconHit || nameHit) {
        kind = 'counterfeit'
        if (iconHit) reasons.push(iconExact ? '图标与正版文件完全相同' : `图标与正版相似（${Math.round(iconSim * 100)}%）`)
        if (nameHit) reasons.push(`应用名「${a.name}」与正版「${g.name}」相似（${Math.round(nameSim * 100)}%）`)
        if (danger.length) {
          kind = 'phishing'
          reasons.push(`申请高危权限：${danger.join('、')}`)
        }
      } else if (kw) {
        kind = 'suspicious'
        reasons.push(`应用名含正版关键词「${kw}」`)
      }
      if (!kind) continue
      let level = LEVEL_OF[kind]
      if (kind === 'counterfeit' && iconHit && nameHit) level = 'high'
      // 对任一正版条目是正版（包名 + 证书）即为正版（同一品牌的安卓 / iOS / 鸿蒙正版彼此相似，不能互判仿冒）；否则取最严重的：级别 → 类型 → 相似度
      if (kind === 'genuine') return { kind, level: 'none', reasons, genuineId: g.id, sim, danger }
      const score = RANK[level] * 100 + KR[kind] * 10 + Math.max(nameSim, iconSim || 0)
      if (score > best.score) best = { kind, level, score, reasons, genuineId: g.id, sim }
    }
    return best.kind ? { kind: best.kind, level: best.level, reasons: best.reasons, genuineId: best.genuineId, sim: best.sim, danger } : null
  }

  // ── 记录 ──
  function record(a, src, extra = {}) {
    const c = cfg()
    const r = classify(a, c)
    if (!r) return null
    const f = findings()
    const key = a.sha256 || `meta:${a.platform}:${a.id}:${normName(a.name)}:${src.market || ''}`
    const id = f.items[key]?.id || `pf-${createHash('sha256').update(key).digest('hex').slice(0, 12)}`
    const t = iso()
    const prev = f.items[key]
    const sources = [...(prev?.sources || [])]
    const sk = `${src.type}|${src.market || ''}|${src.url || src.page || src.file || ''}`
    const ex = sources.find((s) => s.key === sk)
    if (ex) ex.lastSeen = t
    else sources.push({ key: sk, type: src.type, sourceId: src.sourceId || '', market: src.market || '', url: src.url || '', page: src.page || '', file: src.file || '', firstSeen: t, lastSeen: t })
    const item = {
      id,
      key,
      kind: r.kind,
      level: r.level,
      genuineId: r.genuineId,
      reasons: r.reasons,
      sim: r.sim,
      danger: r.danger,
      app: strip(a),
      metaOnly: !a.sha256,
      runtime: extra.runtime || prev?.runtime,
      sources,
      firstSeen: prev?.firstSeen || t,
      lastSeen: t,
      status: prev?.status || (r.kind === 'genuine' ? 'ignored' : 'new'),
      statusLog: prev?.statusLog || [{ status: r.kind === 'genuine' ? 'ignored' : 'new', at: t, by: 'system', note: r.reasons.join('；') }],
      removedAt: prev?.removedAt || null,
      takedownAt: prev?.takedownAt || null,
      overdueAlerted: prev?.overdueAlerted || null,
      slaHours: c.slaHours[r.level] || null
    }
    // 已下架的又出现了：重新打开
    if (prev?.status === 'removed' && r.kind !== 'genuine') {
      item.status = 'new'
      item.removedAt = null
      item.overdueAlerted = null
      item.firstSeen = t
      item.statusLog = [...item.statusLog, { status: 'new', at: t, by: 'system', note: '已下架后再次出现' }]
    }
    f.items[key] = item
    saveFindings(f)
    if (extra.iconPng && !existsSync(join(DIR, 'icons', `${id}.png`))) writeFileSync(join(DIR, 'icons', `${id}.png`), extra.iconPng)
    const isNew = !prev || (prev.status === 'removed' && item.status === 'new')
    if (isNew && r.kind !== 'genuine') {
      event({ type: 'piracy', action: 'found', id, kind: r.kind, level: r.level, app: a.id, market: src.market || '' })
      if (r.level !== 'low') {
        const g = c.genuine.find((x) => x.id === r.genuineId)
        alert(r.level === 'high' ? 'high' : 'medium', `piracy:${id}`, `发现${KIND[r.kind]}：「${a.name || a.id}」（${a.id}）${src.market ? `，渠道 ${src.market}` : ''}${src.page || src.url ? `，${src.page || src.url}` : ''}；对应正版「${g?.name || ''}」；${r.reasons.join('；')}`, { id, kind: r.kind, app: a.id })
      }
    }
    return item
  }

  /** 分析一个安装包（上传 / 采集目录 / 下载），返回判定（null = 与任何正版都无关） */
  function analyze(buf, src) {
    let a
    try {
      a = appInfo(buf, src.file || src.url || '')
    } catch (e) {
      return { error: e.message }
    }
    const c = cfg()
    const item = record(a, src, { iconPng: a.iconPng })
    if (item && item.kind !== 'genuine' && c.keepSamples) {
      const ext = a.platform === 'ios' ? '.ipa' : a.platform === 'harmony' ? '.hap' : '.apk'
      const p = join(DIR, 'samples', a.sha256 + ext)
      if (!existsSync(p)) writeFileSync(p, buf)
    }
    return item || { kind: null, app: strip(a) }
  }

  /** 只有元数据（数据源列表里的条目，没有安装包） */
  function analyzeMeta(m, src) {
    const a = { platform: m.platform || 'android', id: m.package || m.id || '', name: m.name || '', version: m.version || '', certs: m.cert ? [{ sha256: String(m.cert).toLowerCase() }] : [], perms: [], icon: null, sha256: '', size: 0 }
    return record(a, src)
  }
  // 名称 / 包名与正版有关才下载（节省流量）
  function relevant(m, c = cfg()) {
    for (const g of c.genuine) {
      if (m.package && g.ids.includes(m.package)) return true
      const ns = Math.max(0, ...[g.name, ...(g.names || []), ...(g.keywords || [])].filter(Boolean).map((n) => nameSimilarity(m.name || '', n)))
      if (ns >= c.thresholds.prefilter) return true
      if ((g.keywords || []).some((k) => normName(k).length >= 2 && normName(m.name || '').includes(normName(k)))) return true
    }
    return false
  }

  async function download(url, c = cfg()) {
    const r = await fetchImpl(url, { signal: AbortSignal.timeout(300_000), redirect: 'follow' })
    if (!r.ok) throw new Error(`下载失败 HTTP ${r.status}`)
    const max = c.maxDownloadMB * 1048576
    if (Number(r.headers.get('content-length') || 0) > max) throw new Error(`超过 ${c.maxDownloadMB} MB`)
    const buf = Buffer.from(await r.arrayBuffer())
    if (buf.length > max) throw new Error(`超过 ${c.maxDownloadMB} MB`)
    return buf
  }

  // ── 各类来源 ──
  async function scanSource(s, c, stats) {
    const src = (o) => ({ sourceId: s.id, type: s.type, market: o.market || s.market || '', url: o.url || o.downloadUrl || '', page: o.page || '', file: o.file || '' })
    const seenNow = () => findings().seen || {}
    const handleItem = async (it, force = false) => {
      const seen = seenNow()
      const m = { name: it.name, package: it.package || it.id, platform: it.platform, version: it.version, cert: it.cert }
      if (!force && !relevant(m, c)) return (stats.skipped = (stats.skipped || 0) + 1)
      const dl = it.downloadUrl || it.url
      const sig = `${s.id}|${dl || ''}|${it.version || ''}|${m.package || ''}|${m.name || ''}`
      if (dl) {
        if (seen[sig]) {
          // 分析过的安装包：不再下载，用已存的解析结果重新判定（刷新最近出现时间、合并新页面、已下架的再次出现则重新打开）
          const item = findings().items[seen[sig]]
          if (item?.app?.sha256) record(item.app, src({ ...it, url: dl }))
          return (stats.cached = (stats.cached || 0) + 1)
        }
        try {
          const buf = await download(dl, c)
          const r = analyze(buf, src({ ...it, url: dl }))
          stats.analyzed++
          if (r?.key) {
            const ff = findings()
            ff.seen = { ...(ff.seen || {}), [sig]: r.key }
            saveFindings(ff)
          }
          if (r?.kind && r.kind !== 'genuine') stats.found++
        } catch (e) {
          stats.errors.push(`${s.id}: ${dl} ${e.message}`)
          // 下载失败也按元数据记一笔
          const r = analyzeMeta(m, src({ ...it, url: dl }))
          if (r && r.kind !== 'genuine') stats.found++
        }
      } else {
        const r = analyzeMeta(m, src(it))
        stats.analyzed++
        if (r && r.kind !== 'genuine') stats.found++
      }
    }
    if (s.type === 'dir') {
      if (!s.path || !existsSync(s.path)) throw new Error(`采集目录不存在：${s.path}`)
      for (const n of readdirSync(s.path)) {
        if (!/\.(apk|ipa|hap|app|xapk)$/i.test(n)) continue
        const p = join(s.path, n)
        const st = statSync(p)
        const sig = `${s.id}|${n}|${st.size}|${st.mtimeMs}`
        if (seenNow()[sig]) {
          stats.cached = (stats.cached || 0) + 1
          continue
        }
        let meta = {}
        try {
          meta = JSON.parse(readFileSync(p.replace(/\.[^.]+$/, '.json'), 'utf8'))
        } catch {}
        const r = analyze(readFileSync(p), src({ ...meta, file: n }))
        stats.analyzed++
        if (r?.kind && r.kind !== 'genuine') stats.found++
        const ff = findings()
        ff.seen = { ...(ff.seen || {}), [sig]: r?.key || 'none' }
        saveFindings(ff)
      }
    } else if (s.type === 'urls') {
      // 清单里的地址本身就是要查的：不做相关性预过滤
      for (const it of s.items || []) await handleItem({ ...it, downloadUrl: it.url, name: it.name || '', package: it.package || '' }, true).catch((e) => stats.errors.push(e.message))
    } else if (s.type === 'feed') {
      const r = await fetchImpl(s.url, { headers: s.headers || {}, signal: AbortSignal.timeout(60_000) })
      if (!r.ok) throw new Error(`数据源 HTTP ${r.status}`)
      const j = await r.json()
      const list = Array.isArray(j) ? j : pick(j, s.listPath || 'items') || []
      for (const it of list) await handleItem(it)
      s._listed = list.map((x) => x.downloadUrl || x.page || x.url).filter(Boolean)
    } else if (s.type === 'market') {
      const kws = [...new Set(c.genuine.flatMap((g) => [g.name, ...(g.keywords || [])]).filter(Boolean))]
      s._listed = []
      for (const q of kws) {
        const url = s.searchUrl.replace('{q}', encodeURIComponent(q))
        const r = await fetchImpl(url, { headers: s.headers || {}, signal: AbortSignal.timeout(60_000) })
        if (!r.ok) {
          stats.errors.push(`${s.id}: 搜索「${q}」HTTP ${r.status}`)
          continue
        }
        let items = []
        if (s.itemRegex) {
          const html = await r.text()
          const re = new RegExp(s.itemRegex, 'g')
          for (const m of html.matchAll(re)) items.push({ ...m.groups })
        } else {
          const j = await r.json()
          const list = pick(j, s.listPath) || (Array.isArray(j) ? j : [])
          const F = s.fields || {}
          items = list.map((x) => ({ name: pick(x, F.name || 'name'), package: pick(x, F.package || 'package'), downloadUrl: pick(x, F.downloadUrl || 'downloadUrl'), page: pick(x, F.page || 'page'), version: pick(x, F.version || 'version') }))
        }
        for (const it of items) {
          const abs = (u) => (u && !/^https?:/i.test(u) ? new URL(u, url).toString() : u)
          const x = { ...it, downloadUrl: abs(it.downloadUrl), page: abs(it.page), market: s.market || s.id }
          s._listed.push(x.downloadUrl || x.page)
          await handleItem(x)
        }
      }
    } else throw new Error(`未知来源类型：${s.type}`)
  }

  let running = null
  /** 巡检全部（或指定）来源，并复查未下架的 */
  async function scan(only) {
    if (running) return running
    running = (async () => {
      const c = cfg()
      const stats = { at: iso(), sources: 0, analyzed: 0, found: 0, skipped: 0, cached: 0, errors: [] }
      const listed = new Map()
      for (const s of c.sources) {
        if (s.enabled === false || (only && s.id !== only)) continue
        stats.sources++
        try {
          await scanSource(s, c, stats)
          if (s._listed) listed.set(s.id, new Set(s._listed))
        } catch (e) {
          stats.errors.push(`${s.id}: ${e.message}`)
        }
      }
      stats.recheck = await recheck(listed)
      writeJson('piracy-last-scan.json', stats)
      event({ type: 'piracy', action: 'scan', analyzed: stats.analyzed, found: stats.found, errors: stats.errors.length })
      return stats
    })().finally(() => (running = null))
    return running
  }

  /** 复查：未关闭的发现逐个访问来源地址；全部来源都已失效（404 / 410，或数据源 / 市场搜索结果里不再出现）即记为已下架 */
  async function recheck(listed = new Map()) {
    const f = findings()
    const out = { checked: 0, removed: 0, overdue: 0 }
    const c = cfg()
    for (const item of Object.values(f.items)) {
      if (!OPEN.has(item.status) || item.kind === 'genuine') continue
      const urlSrc = item.sources.filter((s) => s.url || s.page)
      if (!urlSrc.length) continue
      out.checked++
      let alive = false
      for (const s of urlSrc) {
        // 数据源 / 市场本轮列出过：还在
        const l = listed.get(s.sourceId)
        if (l && (l.has(s.url) || l.has(s.page))) {
          alive = true
          break
        }
        if (l && (s.type === 'feed' || s.type === 'market')) continue // 本轮巡检了这个渠道但没再列出：这个来源算已下架
        const u = s.page || s.url
        try {
          // 先 HEAD（不把安装包再下载一遍）；服务器不支持 HEAD 时用只取 1 字节的 GET
          let r = await fetchImpl(u, { method: 'HEAD', redirect: 'follow', signal: AbortSignal.timeout(30_000) })
          if (r.status === 405 || r.status === 501) r = await fetchImpl(u, { method: 'GET', headers: { range: 'bytes=0-0' }, redirect: 'follow', signal: AbortSignal.timeout(30_000) })
          try {
            await r.body?.cancel()
          } catch {}
          if (r.status !== 404 && r.status !== 410) {
            alive = true
            break
          }
        } catch {
          alive = true // 网络错误不算下架
          break
        }
      }
      if (!alive) {
        item.status = 'removed'
        item.removedAt = iso()
        item.statusLog.push({ status: 'removed', at: item.removedAt, by: 'system', note: '复查：来源页面 / 下载地址已失效（404 / 410 或渠道列表里不再出现）' })
        out.removed++
        event({ type: 'piracy', action: 'removed', id: item.id })
      } else if (item.slaHours && now() - Date.parse(item.firstSeen) > item.slaHours * 3600_000 && !item.overdueAlerted) {
        item.overdueAlerted = iso()
        out.overdue++
        alert('high', `piracy-sla:${item.id}`, `${KIND[item.kind]}「${item.app.name || item.app.id}」发现已超过 ${item.slaHours} 小时仍未下架（${item.sources.map((s) => s.market || s.page || s.url).filter(Boolean).join('、')}）`, { id: item.id })
      }
    }
    saveFindings(f)
    void c
    return out
  }

  /** 运行时上报：被重签名的应用启动（度量核对证书不符） */
  function onRuntime(body, ip, problems = []) {
    if (!problems.includes('cert')) return null
    const m = body.measure || {}
    const cert = String(m.cert || '').toLowerCase()
    if (!cert) return null
    const c = cfg()
    const g = c.genuine.find((x) => (m.pkg && x.ids.includes(m.pkg)) || x.ids.includes(body.app || '')) || c.genuine.find((x) => x.platform === body.platform)
    const a = { platform: body.platform || 'android', id: m.pkg || g?.ids?.[0] || '', name: g?.name || '', version: body.appVersion || '', certs: [{ sha256: cert }], perms: [], icon: null, sha256: '', size: 0, shielded: true }
    const f = findings()
    const key = `rt:${a.platform}:${a.id}:${cert}`
    const prevRt = f.items[key]?.runtime || { devices: {}, installers: {}, channels: {}, ips: {}, builds: {}, count: 0 }
    const rt = { ...prevRt, devices: { ...prevRt.devices }, installers: { ...prevRt.installers }, channels: { ...prevRt.channels }, ips: { ...prevRt.ips }, builds: { ...prevRt.builds } }
    rt.count++
    if (body.device) rt.devices[body.device] = iso()
    const inst = installerName(m.installer)
    rt.installers[inst] = (rt.installers[inst] || 0) + 1
    if (body.channel) rt.channels[body.channel] = (rt.channels[body.channel] || 0) + 1
    if (ip) rt.ips[ip] = (rt.ips[ip] || 0) + 1
    if (body.buildId) rt.builds[body.buildId] = (rt.builds[body.buildId] || 0) + 1
    // 设备 / IP 列表限长
    for (const k of ['devices', 'ips']) {
      const e = Object.entries(rt[k])
      if (e.length > 500) rt[k] = Object.fromEntries(e.slice(-500))
    }
    // 运行时记录：不经过 classify 的相似度判断（是本平台加固的应用本体，证书不符即盗版）
    const t = iso()
    const prev = f.items[key]
    const id = prev?.id || `pf-${createHash('sha256').update(key).digest('hex').slice(0, 12)}`
    f.items[key] = {
      id,
      key,
      kind: 'pirated',
      level: 'high',
      genuineId: g?.id || null,
      reasons: [`本平台加固的应用被重新签名后在用户设备上运行（证书 ${cert.slice(0, 16)}… 不是正版证书）`, `安装来源：${Object.keys(rt.installers).join('、')}`],
      sim: {},
      danger: [],
      app: a,
      metaOnly: true,
      runtime: rt,
      sources: prev?.sources || [{ key: 'runtime', type: 'runtime', market: inst, firstSeen: t, lastSeen: t }],
      firstSeen: prev?.firstSeen || t,
      lastSeen: t,
      status: prev?.status === 'removed' ? 'new' : prev?.status || 'new',
      statusLog: prev?.statusLog || [{ status: 'new', at: t, by: 'system', note: '运行时上报：签名证书不符' }],
      removedAt: null,
      slaHours: c.slaHours.high
    }
    for (const s of f.items[key].sources) if (s.type === 'runtime') (s.lastSeen = t), (s.market = Object.keys(rt.installers).join('、'))
    saveFindings(f)
    if (!prev) {
      event({ type: 'piracy', action: 'found', id, kind: 'pirated', level: 'high', app: a.id, market: inst, runtime: true })
      alert('high', `piracy:${id}`, `发现运行中的盗版：「${a.name || a.id}」被重新签名（证书 ${cert.slice(0, 16)}…），安装来源 ${inst}，设备 ${body.device || '未知'}`, { id })
    }
    return f.items[key]
  }

  function setStatus(id, status, note = '', by = 'admin') {
    if (!STATUS[status]) throw new Error(`状态只能是：${Object.keys(STATUS).join(' / ')}`)
    const f = findings()
    const item = Object.values(f.items).find((x) => x.id === id)
    if (!item) throw new Error('没有这条记录')
    item.status = status
    if (status === 'removed') item.removedAt = iso()
    if (status === 'takedown-requested') item.takedownAt = iso()
    item.statusLog.push({ status, at: iso(), by, note: String(note).slice(0, 500) })
    f.items[item.key] = item
    saveFindings(f)
    event({ type: 'piracy', action: 'status', id, status })
    return item
  }

  function list(q = {}) {
    const f = findings()
    let items = Object.values(f.items)
    if (q.kind) items = items.filter((x) => x.kind === q.kind)
    if (q.status) items = items.filter((x) => x.status === q.status)
    if (q.open) items = items.filter((x) => OPEN.has(x.status) && x.kind !== 'genuine')
    if (!q.all && !q.kind) items = items.filter((x) => x.kind !== 'genuine')
    return items.sort((a, b) => RANK[b.level] - RANK[a.level] || Date.parse(b.lastSeen) - Date.parse(a.lastSeen))
  }
  const get = (id) => Object.values(findings().items).find((x) => x.id === id) || null
  const iconOf = (id) => {
    const p = join(DIR, 'icons', `${basename(id)}.png`)
    return existsSync(p) ? readFileSync(p) : null
  }
  const takedownHours = (x) => (x.removedAt ? (Date.parse(x.removedAt) - Date.parse(x.firstSeen)) / 3600_000 : null)

  // ── 证据包 / 下架申请函 ──
  function evidence(id, format = 'json') {
    const x = get(id)
    if (!x) throw new Error('没有这条记录')
    const c = cfg()
    const g = c.genuine.find((y) => y.id === x.genuineId)
    const data = {
      编号: x.id,
      类型: KIND[x.kind],
      级别: x.level,
      状态: STATUS[x.status],
      判定依据: x.reasons,
      涉事应用: { 名称: x.app.name, 包名: x.app.id, 版本: x.app.version, 平台: x.app.platform, 文件SHA256: x.app.sha256 || '（只有渠道元数据）', 大小: x.app.size, 签名证书: x.app.certs?.map((c2) => ({ SHA256: c2.sha256, 主体: c2.subject, 颁发者: c2.issuer })), iOS团队: x.app.team || undefined, 高危权限: x.danger },
      对应正版: g ? { 名称: g.name, 包名: g.ids, 正版证书SHA256: g.certs, iOS团队: g.teams } : null,
      相似度: x.sim,
      来源: x.sources.map((s) => ({ 渠道: s.market, 页面: s.page, 下载地址: s.url, 文件: s.file, 首次发现: s.firstSeen, 最近出现: s.lastSeen })),
      运行时: x.runtime ? { 上报次数: x.runtime.count, 设备数: Object.keys(x.runtime.devices).length, 安装来源: x.runtime.installers, 渠道号: x.runtime.channels } : undefined,
      首次发现: x.firstSeen,
      处置记录: x.statusLog,
      下架用时小时: takedownHours(x),
      生成时间: iso()
    }
    if (format === 'json') return { type: 'application/json', body: JSON.stringify(data, null, 2) }
    if (format === 'letter') {
      const src = x.sources.filter((s) => s.market || s.page || s.url)
      const txt = `关于下架侵权 / 仿冒应用的申请

${src.map((s) => s.market).filter(Boolean)[0] || '应用市场'}：

${c.owner || '（权利人名称）'}是应用「${g?.name || ''}」（${(g?.ids || []).join(' / ')}）的开发者与权利人。经监测，贵平台上架的下列应用${x.kind === 'pirated' ? '系对我方应用的非法重打包（二次签名）版本' : x.kind === 'phishing' ? '冒用我方应用名称 / 图标，且申请短信、无障碍等高危权限，存在钓鱼诈骗风险' : '冒用我方应用名称 / 图标，易使用户混淆'}，侵犯我方合法权益，恳请依法尽快下架：

  应用名称：${x.app.name || '（未知）'}
  包名：${x.app.id || '（未知）'}
  版本：${x.app.version || '（未知）'}
  页面 / 下载地址：${src.map((s) => s.page || s.url).filter(Boolean).join('；') || '（见附件）'}
  安装包 SHA-256：${x.app.sha256 || '（未下载到安装包）'}
  签名证书 SHA-256：${x.app.certs?.[0]?.sha256 || x.app.team || '（未知）'}（我方正版证书：${(g?.certs || []).join('、') || '（附件）'}）
  首次发现时间：${x.firstSeen}

判定依据：
${x.reasons.map((r) => `  · ${r}`).join('\n')}

附件：监测证据（含安装包哈希、证书、图标对比、发现时间与来源）。
联系人：${c.contact || '（联系人 / 电话 / 邮箱）'}

${c.owner || '（权利人名称）'}
${iso().slice(0, 10)}
`
      return { type: 'text/plain; charset=utf-8', body: txt }
    }
    const row = (k, v) => `<tr><th>${esc(k)}</th><td>${v}</td></tr>`
    const html = `<!doctype html><meta charset="utf-8"><title>证据 ${esc(x.id)}</title>
<style>body{font:14px/1.6 -apple-system,"PingFang SC",sans-serif;max-width:900px;margin:24px auto;padding:0 16px;color:#222}th{text-align:left;white-space:nowrap;padding:4px 12px 4px 0;vertical-align:top;color:#555}td{padding:4px 0;word-break:break-all}h1{font-size:20px}.ic{display:flex;gap:24px;align-items:center}.ic img{width:96px;height:96px;border:1px solid #ddd;border-radius:16px}.tag{display:inline-block;padding:0 8px;border-radius:4px;background:${x.level === 'high' ? '#fde2e1;color:#b42318' : x.level === 'medium' ? '#fef0c7;color:#93370d' : '#eaecf0;color:#344054'}}</style>
<h1>盗版仿冒监测证据 · ${esc(x.id)} <span class="tag">${esc(KIND[x.kind])}</span></h1>
<div class="ic"><div><img src="data:image/png;base64,${(iconOf(x.id) || Buffer.alloc(0)).toString('base64')}"><br>涉事应用</div>${g ? `<div><img src="data:image/png;base64,${(iconOf(g.id) || Buffer.alloc(0)).toString('base64')}"><br>正版「${esc(g.name)}」</div>` : ''}</div>
<table>${row('判定依据', x.reasons.map(esc).join('<br>'))}${row('应用名称', esc(x.app.name))}${row('包名', esc(x.app.id))}${row('版本', esc(x.app.version))}${row('安装包 SHA-256', esc(x.app.sha256 || '（只有渠道元数据）'))}${row('签名证书', (x.app.certs || []).map((c2) => `${esc(c2.sha256)}<br><small>${esc(c2.subject || '')}</small>`).join('<br>') || esc(x.app.team))}${row('正版证书', esc((g?.certs || []).join('、')))}${row('相似度', esc(JSON.stringify(x.sim)))}${row('高危权限', esc((x.danger || []).join('、') || '无'))}${row('来源', x.sources.map((s) => `${esc(s.market)} ${esc(s.page || s.url || s.file || '')}（首次 ${esc(s.firstSeen)}，最近 ${esc(s.lastSeen)}）`).join('<br>'))}${x.runtime ? row('运行时', `上报 ${x.runtime.count} 次、设备 ${Object.keys(x.runtime.devices).length} 台；安装来源 ${esc(JSON.stringify(x.runtime.installers))}`) : ''}${row('首次发现', esc(x.firstSeen))}${row('处置记录', x.statusLog.map((l) => `${esc(l.at)} ${esc(STATUS[l.status])} ${esc(l.by)} ${esc(l.note)}`).join('<br>'))}${row('生成时间', esc(iso()))}</table>`
    return { type: 'text/html; charset=utf-8', body: html }
  }

  // ── 月报 ──
  function monthlyReport(month) {
    if (!/^\d{4}-\d{2}$/.test(month)) throw new Error('month 格式 YYYY-MM')
    const from = Date.parse(`${month}-01T00:00:00Z`)
    const to = new Date(from)
    to.setUTCMonth(to.getUTCMonth() + 1)
    const inM = (t) => t && Date.parse(t) >= from && Date.parse(t) < to.getTime()
    const all = Object.values(findings().items).filter((x) => x.kind !== 'genuine')
    const found = all.filter((x) => inM(x.firstSeen))
    const removed = all.filter((x) => inM(x.removedAt))
    const open = all.filter((x) => OPEN.has(x.status) && Date.parse(x.firstSeen) < to.getTime())
    const by = (arr, f) => arr.reduce((o, x) => ((o[f(x)] = (o[f(x)] || 0) + 1), o), {})
    const hours = removed.map(takedownHours).filter((h) => h !== null)
    const slaMet = removed.filter((x) => x.slaHours && takedownHours(x) <= x.slaHours).length
    const installers = {}
    for (const x of all) for (const [k, v] of Object.entries(x.runtime?.installers || {})) installers[k] = (installers[k] || 0) + v
    const data = {
      month,
      found: found.length,
      byKind: Object.fromEntries(Object.entries(by(found, (x) => KIND[x.kind]))),
      byLevel: by(found, (x) => x.level),
      byMarket: by(found.flatMap((x) => x.sources.map((s) => ({ m: s.market || s.type }))), (y) => y.m),
      removed: removed.length,
      avgTakedownHours: hours.length ? +(hours.reduce((a, b) => a + b, 0) / hours.length).toFixed(1) : null,
      slaRate: removed.length ? +(slaMet / removed.length).toFixed(3) : null,
      open: open.length,
      overdue: open.filter((x) => x.slaHours && Date.now() - Date.parse(x.firstSeen) > x.slaHours * 3600_000).length,
      runtimeInstallers: installers,
      items: found.map((x) => ({ id: x.id, kind: KIND[x.kind], level: x.level, name: x.app.name, package: x.app.id, market: x.sources.map((s) => s.market).filter(Boolean).join('、'), status: STATUS[x.status], firstSeen: x.firstSeen, takedownHours: takedownHours(x) }))
    }
    const md = `# 盗版仿冒监测月报 ${month}

- 新发现 ${data.found} 个：${Object.entries(data.byKind).map(([k, v]) => `${k} ${v}`).join('、') || '无'}
- 本月下架 ${data.removed} 个，平均用时 ${data.avgTakedownHours ?? '—'} 小时，时效达标率 ${data.slaRate === null ? '—' : Math.round(data.slaRate * 100) + '%'}
- 未关闭 ${data.open} 个（其中超时 ${data.overdue} 个）
- 渠道分布：${Object.entries(data.byMarket).map(([k, v]) => `${k} ${v}`).join('、') || '无'}
- 运行中盗版的安装来源：${Object.entries(installers).map(([k, v]) => `${k} ${v} 次`).join('、') || '无'}

| 编号 | 类型 | 级别 | 名称 | 包名 | 渠道 | 状态 | 首次发现 | 下架用时（小时） |
|---|---|---|---|---|---|---|---|---|
${data.items.map((i) => `| ${i.id} | ${i.kind} | ${i.level} | ${i.name} | ${i.package} | ${i.market} | ${i.status} | ${i.firstSeen} | ${i.takedownHours === null ? '' : i.takedownHours.toFixed(1)} |`).join('\n')}
`
    const html = `<!doctype html><meta charset="utf-8"><title>盗版仿冒监测月报 ${month}</title><style>body{font:14px/1.6 -apple-system,"PingFang SC",sans-serif;max-width:1100px;margin:24px auto;padding:0 16px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ddd;padding:4px 8px;font-size:13px}th{background:#f6f6f6}</style>
<h1>盗版仿冒监测月报 ${month}</h1>
<ul><li>新发现 ${data.found} 个：${esc(Object.entries(data.byKind).map(([k, v]) => `${k} ${v}`).join('、') || '无')}</li><li>本月下架 ${data.removed} 个，平均用时 ${data.avgTakedownHours ?? '—'} 小时，时效达标率 ${data.slaRate === null ? '—' : Math.round(data.slaRate * 100) + '%'}</li><li>未关闭 ${data.open} 个（超时 ${data.overdue} 个）</li><li>渠道分布：${esc(Object.entries(data.byMarket).map(([k, v]) => `${k} ${v}`).join('、') || '无')}</li><li>运行中盗版的安装来源：${esc(Object.entries(installers).map(([k, v]) => `${k} ${v} 次`).join('、') || '无')}</li></ul>
<table><tr><th>编号</th><th>类型</th><th>级别</th><th>名称</th><th>包名</th><th>渠道</th><th>状态</th><th>首次发现</th><th>下架用时（小时）</th></tr>${data.items.map((i) => `<tr><td>${esc(i.id)}</td><td>${esc(i.kind)}</td><td>${esc(i.level)}</td><td>${esc(i.name)}</td><td>${esc(i.package)}</td><td>${esc(i.market)}</td><td>${esc(i.status)}</td><td>${esc(i.firstSeen)}</td><td>${i.takedownHours === null ? '' : i.takedownHours.toFixed(1)}</td></tr>`).join('')}</table>`
    return { data, md, html }
  }

  // 定时巡检
  let timer = null
  function startTimer() {
    stopTimer()
    const c = cfg()
    if (!c.sources.length || !c.intervalMin) return
    timer = setInterval(() => scan().catch((e) => log(`盗版监测巡检失败：${e.message}`)), Math.max(5, c.intervalMin) * 60_000)
    timer.unref?.()
  }
  function stopTimer() {
    if (timer) clearInterval(timer)
    timer = null
  }

  return { config: cfg, setConfig: (c) => (setCfg({ ...cfg(), ...c }), startTimer(), cfg()), addGenuine, removeGenuine: (id) => (setCfg({ ...cfg(), genuine: cfg().genuine.filter((g) => g.id !== id) }), true), classify, analyze, analyzeMeta, scan, recheck, onRuntime, setStatus, list, get, iconOf, evidence, monthlyReport, startTimer, stopTimer, lastScan: () => readJson('piracy-last-scan.json', null), newId: () => randomBytes(4).toString('hex'), ext: extname }
}
