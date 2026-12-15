// 鸿蒙隐私合规检测（安装包，只读）：依据《App 违法违规收集使用个人信息行为认定方法》与 AppGallery 审核要求，从 module.json、
// 反汇编后的 .abc、资源与原生库中找出：
//   ① 敏感权限未写申请理由 / 使用场景（user_grant 权限必须写，否则审核驳回、弹窗无说明）
//   ② 超范围申请：申请了敏感权限，代码里却找不到对应的接口调用；③ 用了接口却没申请权限（运行时失败）
//   ④ 收集个人信息的接口调用清单（位置、通讯录、相册、摄像头、麦克风、剪贴板、设备标识 / 广告标识、应用列表、WiFi、蓝牙、日历），
//      以及启动即调用（入口 Ability 的 onCreate / onWindowStageCreate、页面 aboutToAppear 里直接调用）——须确认在用户同意隐私政策之后
//   ⑤ 第三方 SDK 识别（统计 / 推送 / 广告 / 地图 / 支付 / 分享 / 风控），须在隐私政策的第三方 SDK 清单中列明
//   ⑥ 明文流量开关（network_config.json 的 cleartextTrafficPermitted）
//   ⑦ 隐私政策文案（字符串被加密的包无法判断，如实说明）
// 识别方法：模块导入（module_request: @ohos:xxx，@kit 导入由编译器展开为 @ohos）+ 该模块的成员访问（ldobjbyname "成员"）在同一文件（record）里同时出现。
// SLB-Shield 自身防护代码（slbshield/）单独列出，不混入业务结论。

/** 个人信息接口：模块、成员、类别、对应权限（任一即可） */
const PI_APIS = [
  { mod: 'geoLocationManager', members: ['getCurrentLocation', 'getLastLocation', 'getCurrentLocationSync'], cat: '位置', perms: ['ohos.permission.LOCATION', 'ohos.permission.APPROXIMATELY_LOCATION'] },
  { mod: 'geoLocationManager', members: ['on'], cat: '位置（持续定位）', perms: ['ohos.permission.LOCATION', 'ohos.permission.APPROXIMATELY_LOCATION'], also: ['locationChange'] },
  { mod: 'contact', members: ['queryContacts', 'queryContact', 'queryMyCard', 'queryKey'], cat: '通讯录', perms: ['ohos.permission.READ_CONTACTS'] },
  { mod: 'contact', members: ['addContact', 'deleteContact', 'updateContact'], cat: '通讯录（写入）', perms: ['ohos.permission.WRITE_CONTACTS'] },
  { mod: 'file.photoAccessHelper', members: ['getAssets', 'getAlbums'], cat: '相册', perms: ['ohos.permission.READ_IMAGEVIDEO'] },
  { mod: 'multimedia.camera', members: ['getCameraManager', 'createCameraInput'], cat: '摄像头', perms: ['ohos.permission.CAMERA'], need: ['createCameraInput'] },
  { mod: 'multimedia.audio', members: ['createAudioCapturer'], cat: '麦克风', perms: ['ohos.permission.MICROPHONE'] },
  { mod: 'multimedia.media', members: ['createAVRecorder', 'createAudioRecorder'], cat: '麦克风 / 录像', perms: ['ohos.permission.MICROPHONE'] },
  { mod: 'pasteboard', members: ['getData', 'getDataSync', 'getUnifiedData', 'getUnifiedDataSync'], cat: '剪贴板读取', perms: [] },
  { mod: 'identifier.oaid', members: ['getOAID'], cat: '广告标识（OAID）', perms: ['ohos.permission.APP_TRACKING_CONSENT'] },
  { mod: 'deviceInfo', members: ['ODID', 'udid', 'serial'], cat: '设备标识', perms: [] },
  { mod: 'bundle.bundleManager', members: ['getAllBundleInfo', 'getAllApplicationInfo'], cat: '已安装应用列表', perms: ['ohos.permission.GET_INSTALLED_BUNDLE_LIST'] },
  { mod: 'wifiManager', members: ['getLinkedInfo', 'getScanInfoList', 'getScanResults', 'getIpInfo'], cat: 'WiFi 信息', perms: ['ohos.permission.GET_WIFI_INFO'] },
  { mod: 'bluetooth.access', members: ['getPairedDevices'], cat: '蓝牙设备', perms: ['ohos.permission.ACCESS_BLUETOOTH'] },
  { mod: 'bluetooth.connection', members: ['getPairedDevices', 'startBluetoothDiscovery'], cat: '蓝牙设备', perms: ['ohos.permission.ACCESS_BLUETOOTH'] },
  { mod: 'calendarManager', members: ['getCalendarManager'], cat: '日历', perms: ['ohos.permission.READ_CALENDAR', 'ohos.permission.WRITE_CALENDAR'] },
  { mod: 'telephony.sim', members: ['getSimTelephoneNumber', 'getSimIccId', 'getIMSI'], cat: '手机号 / SIM 卡', perms: ['ohos.permission.GET_TELEPHONY_STATE'] },
  { mod: 'telephony.radio', members: ['getIMEI', 'getMEID', 'getUniqueDeviceId'], cat: '设备 IMEI', perms: ['ohos.permission.GET_TELEPHONY_STATE'] },
  { mod: 'sensor', members: ['on', 'once'], cat: '传感器', perms: [] },
  { mod: 'health', members: ['readData'], cat: '健康数据', perms: ['ohos.permission.READ_HEALTH_DATA'] }
]

/** 需要用户授权（user_grant）的敏感权限 → 能证明在用的接口类别 */
const USER_GRANT = {
  'ohos.permission.LOCATION': ['位置', '位置（持续定位）'],
  'ohos.permission.APPROXIMATELY_LOCATION': ['位置', '位置（持续定位）'],
  'ohos.permission.LOCATION_IN_BACKGROUND': ['位置（持续定位）'],
  'ohos.permission.READ_CONTACTS': ['通讯录'],
  'ohos.permission.WRITE_CONTACTS': ['通讯录（写入）'],
  'ohos.permission.READ_IMAGEVIDEO': ['相册'],
  'ohos.permission.WRITE_IMAGEVIDEO': ['相册'],
  'ohos.permission.CAMERA': ['摄像头'],
  'ohos.permission.MICROPHONE': ['麦克风', '麦克风 / 录像'],
  'ohos.permission.APP_TRACKING_CONSENT': ['广告标识（OAID）'],
  'ohos.permission.ACCESS_BLUETOOTH': ['蓝牙设备'],
  'ohos.permission.READ_CALENDAR': ['日历'],
  'ohos.permission.WRITE_CALENDAR': ['日历'],
  'ohos.permission.READ_HEALTH_DATA': ['健康数据'],
  'ohos.permission.READ_MEDIA': ['相册'],
  'ohos.permission.WRITE_MEDIA': ['相册'],
  'ohos.permission.MEDIA_LOCATION': ['相册']
}

/** 第三方 SDK（包名前缀 / 原生库名）→ 名称、类型 */
const SDKS = [
  { re: /@umeng\/|umeng/i, name: '友盟', kind: '统计分析' },
  { re: /@jg\/|jpush|jcore|jiguang/i, name: '极光', kind: '推送' },
  { re: /@getui\/|getui|gtsdk/i, name: '个推', kind: '推送' },
  { re: /@sensorsdata\/|sensorsdata/i, name: '神策', kind: '统计分析' },
  { re: /@growingio\/|growingio/i, name: 'GrowingIO', kind: '统计分析' },
  { re: /talkingdata/i, name: 'TalkingData', kind: '统计分析' },
  { re: /@bdmap\/|baidumap|bdmap/i, name: '百度地图', kind: '地图定位' },
  { re: /@amap\/|amap/i, name: '高德地图', kind: '地图定位' },
  { re: /@tencent\/(map|lbs)|tencentmap/i, name: '腾讯地图', kind: '地图定位' },
  { re: /@tencent\/wechat|wechat_open_sdk|wechat-open-sdk/i, name: '微信开放平台', kind: '分享 / 登录 / 支付' },
  { re: /@cashier_alipay|alipay/i, name: '支付宝', kind: '支付' },
  { re: /unionpay|@unionpay/i, name: '银联', kind: '支付' },
  { re: /@tencent\/qq|qqopensdk/i, name: 'QQ 互联', kind: '分享 / 登录' },
  { re: /@sina\/|weibosdk/i, name: '新浪微博', kind: '分享' },
  { re: /pangle|@ohos\/csj|bytedance.*ad/i, name: '穿山甲', kind: '广告' },
  { re: /@tencent\/gdt|gdtmob/i, name: '优量汇（广点通）', kind: '广告' },
  { re: /bugly/i, name: '腾讯 Bugly', kind: '崩溃统计' },
  { re: /@hw-agconnect\/|agconnect/i, name: '华为 AGConnect', kind: '统计 / 崩溃 / 推送' },
  { re: /ishumei|@shumei/i, name: '数美', kind: '风控（设备指纹）' },
  { re: /tongdun|fraudmetrix/i, name: '同盾', kind: '风控（设备指纹）' },
  { re: /dingxiang|dx-risk/i, name: '顶象', kind: '风控（设备指纹）' },
  { re: /@aliyun\/|emas/i, name: '阿里云 EMAS', kind: '推送 / 统计' },
  { re: /@mob\/|mobsdk|sharesdk/i, name: 'MobTech', kind: '分享 / 统计' }
]

/**
 * 解析反汇编文本：
 *   .record 名 { u8 pkgName@包名 … u32 moduleRecordIdx = 0x偏移 } —— 每个源文件一个 record，包名区分业务 / 第三方包
 *   字面量块「序号 0x偏移 { … module_request: @ohos:xxx … ]}」—— 该源文件的导入表
 *   .function any 记录名.函数名(…) { … ldobjbyname …, "成员" / lda.str "字符串" … }
 * 返回 [{ record, pkg, imports:Set, members:Set, funcs:[{ name, members:Set }] }]
 */
function parseAbc(t) {
  const lines = t.split('\n')
  const lits = new Map()
  const recs = new Map()
  let lit = null
  let rec = null
  let fn = null
  for (const line of lines) {
    let m
    if ((m = /^\d+ 0x([0-9a-f]+) \{/.exec(line))) {
      lit = new Set()
      lits.set(m[1], lit)
      continue
    }
    if (lit) {
      if ((m = /module_request: @(?:ohos|kit):([\w.]+)/.exec(line))) lit.add(m[1])
      if (/^\]\}/.test(line)) lit = null
      continue
    }
    if ((m = /^\.record (\S+) \{/.exec(line))) {
      rec = { record: m[1], pkg: '', idx: '', imports: new Set(), members: new Set(), funcs: [] }
      recs.set(m[1], rec)
      continue
    }
    if (rec && !fn) {
      if ((m = /^\s+u8 pkgName@(\S+) =/.exec(line))) rec.pkg = m[1]
      else if ((m = /moduleRecordIdx = 0x([0-9a-f]+)/.exec(line))) rec.idx = m[1]
      else if (/^\}/.test(line)) rec = null
      continue
    }
    if ((m = /^\.function \S+ (\S+?)\(/.exec(line))) {
      const full = m[1]
      // 所属 record：最长的「record 名.」前缀
      let owner = null
      for (let i = full.lastIndexOf('.'); i > 0; i = full.lastIndexOf('.', i - 1)) {
        if (recs.has(full.slice(0, i))) {
          owner = recs.get(full.slice(0, i))
          break
        }
      }
      fn = owner ? { name: full.slice(owner.record.length + 1), members: new Set(), owner } : null
      if (fn) owner.funcs.push(fn)
      continue
    }
    if (fn) {
      if (/^\}/.test(line)) {
        fn = null
        continue
      }
      if ((m = /^\s+(?:ldobjbyname|stobjbyname|ldthisbyname|tryldglobalbyname|ldsuperbyname)\s+[^"]*"([^"]+)"/.exec(line)) || (m = /^\s+lda\.str "([^"]*)"/.exec(line))) {
        fn.members.add(m[1])
        fn.owner.members.add(m[1])
      }
    }
  }
  for (const r of recs.values()) if (r.idx && lits.has(r.idx)) r.imports = lits.get(r.idx)
  return [...recs.values()].filter((r) => r.funcs.length)
}

/**
 * 输入：{ name: HAP 名, module: module.json 内容, abcTexts: [反汇编文本], resources: [{ path, text }], soNames: [原生库文件名], mainRecordHint }
 * 输出：[{ level, id, msg }]
 */
export function privacyScan({ name, module: m, abcTexts, resources = [], soNames = [] }) {
  const out = []
  const add = (level, id, msg) => out.push({ level, id, msg: `${name}：${msg}` })
  const mod = m.module || {}
  const perms = mod.requestPermissions || []
  const declared = new Set(perms.map((p) => p.name))

  // ① 理由 / 使用场景
  const noReason = perms.filter((p) => USER_GRANT[p.name] && (!p.reason || !p.usedScene || !(p.usedScene.abilities || []).length || !p.usedScene.when))
  if (noReason.length) add('error', 'privacy-reason', `需用户授权的权限缺申请理由或使用场景 ${noReason.length} 项（${noReason.map((p) => `${p.name.replace('ohos.permission.', '')}${!p.reason ? '：无 reason' : !p.usedScene ? '：无 usedScene' : !(p.usedScene.abilities || []).length ? '：usedScene 未指定 Ability' : !p.usedScene.when ? '：usedScene 未指定 when' : ''}`).join('、')}）：AppGallery 审核会驳回，授权弹窗也不会向用户说明用途`)
  else if (perms.some((p) => USER_GRANT[p.name])) add('ok', 'privacy-reason', '需用户授权的权限均写了申请理由与使用场景')

  // 反汇编：按源文件汇总导入与成员访问
  const recs = abcTexts.flatMap(parseAbc)
  const importsOf = (r) => r.imports
  const isShield = (r) => /[./]slbshield[./]/.test(r.record)
  const uses = [] // { api, record, shield, startup }
  for (const r of recs) {
    const im = importsOf(r)
    for (const api of PI_APIS) {
      if (!im.has(api.mod)) continue
      const need = api.need || api.members
      if (!need.some((x) => r.members.has(x))) continue
      if (api.also && !api.also.some((x) => r.members.has(x))) continue
      const startupFn = r.funcs.find((f) => /(^|[#>])(onCreate|onWindowStageCreate|aboutToAppear)$/.test(f.name) && need.some((x) => f.members.has(x)))
      uses.push({ api, record: r.record, shield: isShield(r), startup: startupFn ? startupFn.name.replace(/^.*[#>]/, '') : null })
    }
  }
  const short = (rec) => rec.replace(/^.*?\.ets\./, '').replace(/^&|&.*$/g, '')
  const biz = uses.filter((u) => !u.shield)
  const cats = new Map()
  for (const u of biz) {
    if (!cats.has(u.api.cat)) cats.set(u.api.cat, new Set())
    cats.get(u.api.cat).add(short(u.record))
  }
  // ④ 个人信息接口清单 + 启动即调用
  if (cats.size) add('warn', 'privacy-api', `收集个人信息的接口 ${cats.size} 类：${[...cats].map(([c, f]) => `${c}（${[...f].slice(0, 3).join('、')}${f.size > 3 ? ' 等' : ''}）`).join('；')}——须在隐私政策中逐项说明目的、方式、范围`)
  else add('ok', 'privacy-api', '未发现业务代码调用收集个人信息的系统接口')
  const early = biz.filter((u) => u.startup)
  if (early.length) add('warn', 'privacy-startup', `启动即调用 ${early.length} 处：${early.map((u) => `${u.api.cat}（${short(u.record)} 的 ${u.startup}）`).join('、')}——须确认发生在用户同意隐私政策之后（认定方法：未经同意即收集）`)
  const shieldCats = [...new Set(uses.filter((u) => u.shield).map((u) => u.api.cat))]
  if (shieldCats.length) add('ok', 'privacy-shield', `SLB-Shield 运行时防护自身读取：${shieldCats.join('、')}（用于环境 / 设备风险检测，不上传原始值；如开启风险上报，请在隐私政策中说明「安全风控」用途）`)

  // ②③ 权限与接口对应
  const usedCats = new Set(biz.map((u) => u.api.cat))
  const unused = [...declared].filter((p) => USER_GRANT[p] && !USER_GRANT[p].some((c) => usedCats.has(c)))
  if (unused.length) add('warn', 'privacy-overreach', `疑似超范围申请：申请了 ${unused.map((p) => p.replace('ohos.permission.', '')).join('、')}，代码里未找到对应接口调用（可能经第三方 SDK / 原生代码使用，或已不需要）——不需要的请删除`)
  const missing = []
  for (const u of biz) if (u.api.perms.length && !u.api.perms.some((p) => declared.has(p))) missing.push(`${u.api.cat} 需 ${u.api.perms[0].replace('ohos.permission.', '')}`)
  if (missing.length) add('warn', 'privacy-missing', `调用了接口但未申请权限：${[...new Set(missing)].join('、')}（运行时会失败；如由系统选择器 / 安全控件完成则无需权限）`)

  // ⑤ 第三方 SDK
  const names = new Set(recs.map((r) => r.pkg).filter(Boolean))
  for (const s of soNames) names.add(s)
  const sdk = new Map()
  for (const n of names) for (const s of SDKS) if (s.re.test(n)) sdk.set(s.name, `${s.name}（${s.kind}，${n}）`)
  if (sdk.size) add('warn', 'privacy-sdk', `第三方 SDK ${sdk.size} 个：${[...sdk.values()].join('、')}——须在隐私政策「第三方 SDK 清单」列明名称、目的、收集的信息，并在同意后再初始化`)
  else add('ok', 'privacy-sdk', '未识别到常见的第三方统计 / 推送 / 广告 / 地图 / 支付 SDK')

  // ⑥ 明文流量
  for (const f of resources) {
    if (!/network_config\.json$/.test(f.path)) continue
    if (/"cleartextTrafficPermitted"\s*:\s*true/.test(f.text)) add('error', 'privacy-cleartext', `${f.path} 允许明文 HTTP 流量（cleartextTrafficPermitted: true）：个人信息可能被明文传输`)
  }

  // ⑦ 隐私政策文案
  const shielded = recs.some(isShield)
  const allStr = abcTexts.join('\n')
  const hasPolicy = /隐私政策|隐私协议|隐私声明|个人信息保护|privacy\s*policy/i.test(allStr) || resources.some((f) => /隐私政策|隐私协议|privacy\s*policy/i.test(f.text))
  if (!hasPolicy && cats.size) add(shielded ? 'ok' : 'warn', 'privacy-policy', shielded ? '字符串已加密，无法从安装包判断隐私政策文案（请以加固前的检测为准）' : '收集个人信息但安装包中未发现隐私政策 / 隐私协议文案：首次启动须弹出隐私政策并取得同意')
  else if (hasPolicy) add('ok', 'privacy-policy', '发现隐私政策 / 隐私协议文案')
  return out
}
