// 安卓隐私合规检测（只读，在加固前对原 DEX 做）：依据《App 违法违规收集使用个人信息行为认定方法》、工信部 164 号文、GB/T 41391-2022，
// 从清单、原 DEX（逐方法的调用 / 静态字段 / 字符串常量）、资源与原生库中找出：
//   ① 收集个人信息的系统接口清单（位置、通讯录、通话记录、短信、相册、摄像头、麦克风、剪贴板、设备标识 IMEI / IMSI / 序列号 / ANDROID_ID / MAC、
//      已安装应用列表、运行中进程、WiFi、蓝牙、日历、账户、传感器、广告标识）
//   ② 启动即调用：Application.onCreate / attachBaseContext、启动页 onCreate、ContentProvider.onCreate（SDK 常借它自动初始化）里直接调用
//      —— 须确认发生在用户同意隐私政策之后
//   ③ 超范围申请：申请了危险权限，代码里找不到对应接口；④ 用了接口却没申请权限（运行时失败或抛异常）
//   ⑤ 第三方 SDK 识别（统计 / 推送 / 广告 / 地图 / 支付 / 分享 / 风控 / 崩溃），须列入隐私政策的第三方 SDK 清单并在同意后初始化
//   ⑥ 明文流量（usesCleartextTraffic / network_security_config / targetSdk < 28 默认允许）；⑦ 隐私政策文案
// 判定以「哪个类的哪个方法调用了哪个系统接口」为准，第三方 SDK 内部的调用单独归到 SDK 名下，不混入业务结论。
import { readDexCode } from './dexcode.mjs'

const P = (x) => `android.permission.${x}`
/** 个人信息接口：调用（类->方法）/ 静态字段（类->字段）/ 字符串常量，任一命中即算 */
const PI_APIS = [
  { cat: '位置', inv: ['Landroid/location/LocationManager;->getLastKnownLocation', 'Landroid/location/LocationManager;->requestLocationUpdates', 'Landroid/location/LocationManager;->getCurrentLocation', 'Landroid/location/LocationManager;->requestSingleUpdate', 'Lcom/google/android/gms/location/FusedLocationProviderClient;->getLastLocation', 'Lcom/google/android/gms/location/FusedLocationProviderClient;->requestLocationUpdates'], perms: [P('ACCESS_FINE_LOCATION'), P('ACCESS_COARSE_LOCATION')] },
  { cat: '通讯录', sget: ['Landroid/provider/ContactsContract$Contacts;->CONTENT_URI', 'Landroid/provider/ContactsContract$CommonDataKinds$Phone;->CONTENT_URI', 'Landroid/provider/ContactsContract$Data;->CONTENT_URI', 'Landroid/provider/ContactsContract$RawContacts;->CONTENT_URI'], str: ['content://com.android.contacts'], perms: [P('READ_CONTACTS')] },
  { cat: '通话记录', sget: ['Landroid/provider/CallLog$Calls;->CONTENT_URI'], str: ['content://call_log'], perms: [P('READ_CALL_LOG')] },
  { cat: '短信', sget: ['Landroid/provider/Telephony$Sms;->CONTENT_URI', 'Landroid/provider/Telephony$Sms$Inbox;->CONTENT_URI'], str: ['content://sms'], perms: [P('READ_SMS')] },
  { cat: '相册 / 媒体文件', sget: ['Landroid/provider/MediaStore$Images$Media;->EXTERNAL_CONTENT_URI', 'Landroid/provider/MediaStore$Video$Media;->EXTERNAL_CONTENT_URI', 'Landroid/provider/MediaStore$Files;->getContentUri'], perms: [P('READ_EXTERNAL_STORAGE'), P('READ_MEDIA_IMAGES'), P('READ_MEDIA_VIDEO')] },
  { cat: '摄像头', inv: ['Landroid/hardware/Camera;->open', 'Landroid/hardware/camera2/CameraManager;->openCamera'], perms: [P('CAMERA')] },
  { cat: '麦克风', inv: ['Landroid/media/AudioRecord;-><init>', 'Landroid/media/MediaRecorder;->setAudioSource'], perms: [P('RECORD_AUDIO')] },
  { cat: '剪贴板读取', inv: ['Landroid/content/ClipboardManager;->getPrimaryClip', 'Landroid/content/ClipboardManager;->getText', 'Landroid/text/ClipboardManager;->getText'], perms: [] },
  { cat: '设备标识（IMEI / MEID / 设备号）', inv: ['Landroid/telephony/TelephonyManager;->getDeviceId', 'Landroid/telephony/TelephonyManager;->getImei', 'Landroid/telephony/TelephonyManager;->getMeid'], perms: [P('READ_PHONE_STATE')] },
  { cat: 'SIM 卡（IMSI / ICCID）', inv: ['Landroid/telephony/TelephonyManager;->getSubscriberId', 'Landroid/telephony/TelephonyManager;->getSimSerialNumber'], perms: [P('READ_PHONE_STATE')] },
  { cat: '手机号', inv: ['Landroid/telephony/TelephonyManager;->getLine1Number', 'Landroid/telephony/SubscriptionInfo;->getNumber', 'Landroid/telephony/SubscriptionManager;->getPhoneNumber'], perms: [P('READ_PHONE_NUMBERS'), P('READ_PHONE_STATE'), P('READ_SMS')] },
  { cat: '设备序列号', inv: ['Landroid/os/Build;->getSerial'], sget: ['Landroid/os/Build;->SERIAL'], perms: [P('READ_PHONE_STATE')] },
  // ANDROID_ID：Settings.Secure.getString 与常量 "android_id"（或静态字段 ANDROID_ID）同时出现在一个方法里
  { cat: 'ANDROID_ID', all: [['Landroid/provider/Settings$Secure;->getString'], { any: [{ sget: 'Landroid/provider/Settings$Secure;->ANDROID_ID' }, { str: 'android_id' }] }], perms: [] },
  { cat: 'MAC 地址', inv: ['Landroid/net/wifi/WifiInfo;->getMacAddress', 'Ljava/net/NetworkInterface;->getHardwareAddress', 'Landroid/bluetooth/BluetoothAdapter;->getAddress'], perms: [] },
  { cat: '已安装应用列表', inv: ['Landroid/content/pm/PackageManager;->getInstalledPackages', 'Landroid/content/pm/PackageManager;->getInstalledApplications'], perms: [P('QUERY_ALL_PACKAGES')] },
  { cat: '运行中进程 / 任务', inv: ['Landroid/app/ActivityManager;->getRunningAppProcesses', 'Landroid/app/ActivityManager;->getRunningTasks'], perms: [] },
  { cat: 'WiFi 信息（SSID / BSSID / 扫描）', inv: ['Landroid/net/wifi/WifiInfo;->getSSID', 'Landroid/net/wifi/WifiInfo;->getBSSID', 'Landroid/net/wifi/WifiManager;->getScanResults'], perms: [P('ACCESS_WIFI_STATE')] },
  { cat: '蓝牙设备', inv: ['Landroid/bluetooth/BluetoothAdapter;->getBondedDevices', 'Landroid/bluetooth/BluetoothAdapter;->startDiscovery', 'Landroid/bluetooth/le/BluetoothLeScanner;->startScan'], perms: [P('BLUETOOTH_CONNECT'), P('BLUETOOTH_SCAN'), P('BLUETOOTH'), P('BLUETOOTH_ADMIN')] },
  { cat: '日历', sget: ['Landroid/provider/CalendarContract$Events;->CONTENT_URI', 'Landroid/provider/CalendarContract$Calendars;->CONTENT_URI'], perms: [P('READ_CALENDAR'), P('WRITE_CALENDAR')] },
  { cat: '账户', inv: ['Landroid/accounts/AccountManager;->getAccounts', 'Landroid/accounts/AccountManager;->getAccountsByType'], perms: [P('GET_ACCOUNTS')] },
  { cat: '传感器', inv: ['Landroid/hardware/SensorManager;->registerListener'], perms: [] },
  { cat: '广告标识（OAID / GAID）', inv: ['Lcom/bun/miitmdid/core/MdidSdkHelper;->InitSdk', 'Lcom/huawei/hms/ads/identifier/AdvertisingIdClient;->getAdvertisingIdInfo', 'Lcom/google/android/gms/ads/identifier/AdvertisingIdClient;->getAdvertisingIdInfo'], perms: [] }
]

/** 危险权限（需用户授权）→ 能证明在用的接口类别 */
const DANGEROUS = {
  [P('ACCESS_FINE_LOCATION')]: ['位置'], [P('ACCESS_COARSE_LOCATION')]: ['位置'], [P('ACCESS_BACKGROUND_LOCATION')]: ['位置'],
  [P('READ_CONTACTS')]: ['通讯录'], [P('WRITE_CONTACTS')]: ['通讯录'], [P('READ_CALL_LOG')]: ['通话记录'], [P('READ_SMS')]: ['短信', '手机号'],
  [P('READ_EXTERNAL_STORAGE')]: ['相册 / 媒体文件'], [P('READ_MEDIA_IMAGES')]: ['相册 / 媒体文件'], [P('READ_MEDIA_VIDEO')]: ['相册 / 媒体文件'],
  [P('CAMERA')]: ['摄像头'], [P('RECORD_AUDIO')]: ['麦克风'],
  [P('READ_PHONE_STATE')]: ['设备标识（IMEI / MEID / 设备号）', 'SIM 卡（IMSI / ICCID）', '手机号', '设备序列号'], [P('READ_PHONE_NUMBERS')]: ['手机号'],
  [P('BLUETOOTH_CONNECT')]: ['蓝牙设备'], [P('BLUETOOTH_SCAN')]: ['蓝牙设备'], [P('READ_CALENDAR')]: ['日历'], [P('WRITE_CALENDAR')]: ['日历'], [P('GET_ACCOUNTS')]: ['账户']
}

/** 第三方 SDK：类名前缀（DEX 内部名，斜杠分隔）或原生库名 */
const SDKS = [
  { re: /^Lcom\/umeng\//, so: /umeng/i, name: '友盟', kind: '统计分析 / 推送' },
  { re: /^L(cn\/jpush|cn\/jiguang)\//, so: /jcore|jpush/i, name: '极光', kind: '推送' },
  { re: /^Lcom\/igexin\/|^Lcom\/getui\//, so: /getui/i, name: '个推', kind: '推送' },
  { re: /^Lcom\/sensorsdata\//, name: '神策', kind: '统计分析' },
  { re: /^Lcom\/growingio\//, name: 'GrowingIO', kind: '统计分析' },
  { re: /^Lcom\/tendcloud\//, name: 'TalkingData', kind: '统计分析' },
  { re: /^Lcom\/baidu\/(location|mapapi|mapsdkplatform)\//, so: /BaiduMap|locSDK/i, name: '百度地图 / 定位', kind: '地图定位' },
  { re: /^Lcom\/amap\/|^Lcom\/autonavi\//, so: /AMapSDK/i, name: '高德地图 / 定位', kind: '地图定位' },
  { re: /^Lcom\/tencent\/(map|tencentmap)\//, so: /tencentloc/i, name: '腾讯地图 / 定位', kind: '地图定位' },
  { re: /^Lcom\/tencent\/mm\/opensdk\//, name: '微信开放平台', kind: '分享 / 登录 / 支付' },
  { re: /^Lcom\/alipay\//, name: '支付宝', kind: '支付' },
  { re: /^Lcom\/unionpay\//, so: /entryexpro|uptsmaddon/i, name: '银联', kind: '支付' },
  { re: /^Lcom\/tencent\/(tauth|connect)\//, name: 'QQ 互联', kind: '分享 / 登录' },
  { re: /^Lcom\/sina\/weibo\//, name: '新浪微博', kind: '分享' },
  { re: /^Lcom\/bytedance\/(sdk\/openadsdk|pangle)\//, name: '穿山甲', kind: '广告' },
  { re: /^Lcom\/qq\/e\//, name: '优量汇（广点通）', kind: '广告' },
  { re: /^Lcom\/kwad\//, name: '快手联盟', kind: '广告' },
  { re: /^Lcom\/tencent\/bugly\//, so: /bugly/i, name: '腾讯 Bugly', kind: '崩溃统计' },
  { re: /^Lcom\/huawei\/hms\/(push|aaid)\//, name: '华为推送', kind: '推送' },
  { re: /^Lcom\/xiaomi\/(mipush|push)\//, name: '小米推送', kind: '推送' },
  { re: /^Lcom\/(heytap\/msp|coloros\/mcssdk)\//, name: 'OPPO 推送', kind: '推送' },
  { re: /^Lcom\/vivo\/push\//, name: 'vivo 推送', kind: '推送' },
  { re: /^Lcom\/meizu\/cloud\/pushsdk\//, name: '魅族推送', kind: '推送' },
  { re: /^Lcom\/bun\/miitmdid\//, so: /msaoaidsec|nllvm/i, name: '移动安全联盟 OAID', kind: '设备标识' },
  { re: /^Lcom\/ishumei\//, so: /smsdk/i, name: '数美', kind: '风控（设备指纹）' },
  { re: /^Lcn\/tongdun\//, so: /tongdun/i, name: '同盾', kind: '风控（设备指纹）' },
  { re: /^Lcom\/dx\/mobile\/|^Lcom\/dingxiang\//, name: '顶象', kind: '风控（设备指纹）' },
  { re: /^Lcom\/alibaba\/sdk\/android\/(push|man|crash)/, name: '阿里云 EMAS', kind: '推送 / 统计' },
  { re: /^Lcom\/mob\/|^Lcn\/sharesdk\//, name: 'MobTech', kind: '分享 / 统计' },
  { re: /^Lcom\/google\/firebase\//, name: 'Firebase', kind: '统计 / 推送 / 崩溃' },
  { re: /^Lcom\/google\/android\/gms\/ads\//, name: 'Google Mobile Ads', kind: '广告' },
  { re: /^Lcom\/facebook\/(appevents|ads|login)\//, name: 'Facebook SDK', kind: '统计 / 广告 / 登录' },
  { re: /^Lorg\/acra\//, name: 'ACRA', kind: '崩溃报告' },
  { re: /^Lio\/sentry\//, name: 'Sentry', kind: '崩溃报告' },
  { re: /^Lcom\/google\/android\/exoplayer2\/|^Landroidx\/media3\//, name: 'ExoPlayer / Media3', kind: '播放器' }
]
const sdkOf = (cls) => SDKS.find((s) => s.re.test(cls))
const SYSTEM = /^L(android|androidx|java|javax|kotlin|kotlinx|dalvik|sun|org\/(json|xml|w3c|apache))\//

const attr = (tag, n) => (new RegExp(`\\s${n.replace(':', '\\:')}="([^"]*)"`).exec(tag) || [])[1]
const fq = (pkg, n) => (!n ? '' : n.startsWith('.') ? pkg + n : n.includes('.') ? n : `${pkg}.${n}`)
const L = (n) => `L${n.replace(/\./g, '/')};`
const short = (cls) => cls.replace(/^L|;$/g, '').replace(/\//g, '.')

function matches(m, api) {
  if (api.all) {
    const [inv, cond] = api.all
    if (!inv.some((x) => m.invokes.has(x))) return false
    return cond.any.some((c) => (c.sget ? m.sgets.has(c.sget) : m.strings.has(c.str)))
  }
  return (api.inv || []).some((x) => m.invokes.has(x)) || (api.sget || []).some((x) => m.sgets.has(x)) || (api.str || []).some((s) => [...m.strings].some((t) => t.startsWith(s)))
}

/**
 * 输入：{ name, manifest: 解码后的 AndroidManifest.xml 文本, dexes: [Buffer], resFiles: [{ path, text }], soNames, targetSdk, shieldPrefix }
 * 输出：[{ level, id, msg }]
 */
export function androidPrivacyScan({ name, manifest, dexes, resFiles = [], soNames = [], targetSdk = 0, shieldPrefix = null }) {
  const out = []
  const add = (level, id, msg) => out.push({ level, id, msg: `${name}：${msg}` })
  const pkg = (/<manifest[^>]*\spackage="([^"]+)"/.exec(manifest) || [])[1] || ''
  const declared = new Set([...manifest.matchAll(/<uses-permission(?:-sdk-23)?\b[^>]*android:name="([^"]+)"/g)].map((m) => m[1]))
  const appTag = (/<application\b[^>]*>/.exec(manifest) || [''])[0]
  // 启动即执行的入口：Application、启动页（MAIN + LAUNCHER）、ContentProvider
  const entries = new Map()
  const appCls = fq(pkg, attr(appTag, 'android:name'))
  if (appCls) entries.set(L(appCls), ['onCreate', 'attachBaseContext'])
  for (const m of manifest.matchAll(/<(activity|activity-alias)\b([^>]*)>([\s\S]*?)<\/\1>/g)) {
    if (/android\.intent\.action\.MAIN/.test(m[3]) && /android\.intent\.category\.LAUNCHER/.test(m[3])) {
      const n = fq(pkg, attr(m[2], 'android:targetActivity') || attr(m[2], 'android:name'))
      if (n) entries.set(L(n), ['onCreate', 'onStart', 'onResume'])
    }
  }
  for (const m of manifest.matchAll(/<provider\b([^>]*)\/?>/g)) {
    const n = fq(pkg, attr(m[1], 'android:name'))
    if (n) entries.set(L(n), ['onCreate'])
  }

  const methods = []
  for (const d of dexes) {
    try {
      methods.push(...readDexCode(d).methods)
    } catch (e) {
      add('warn', 'privacy', `DEX 解析失败（${e.message}），隐私合规检测结果可能不全`)
    }
  }
  const isShield = (cls) => (shieldPrefix && cls.startsWith(shieldPrefix)) || /^Lcom\/slbshield\//.test(cls)
  // 业务代码 = 应用包名与清单里声明的组件所在的包；其余非系统类按已知 SDK 归名，未知的按包名前缀列为「第三方库」
  const bizPrefixes = new Set([pkg, ...[...manifest.matchAll(/<(?:application|activity|activity-alias|service|receiver|provider)\b[^>]*\sandroid:name="([^"]+)"/g)].map((m) => fq(pkg, m[1]))].filter(Boolean).map((n) => n.split('.').slice(0, Math.min(3, n.split('.').length - (n === pkg ? 0 : 1))).join('.')).filter((x) => x.split('.').length >= 2).map((x) => L(x).slice(0, -1) + '/'))
  const ownerOf = (cls) => {
    if (isShield(cls)) return 'shield'
    const s = sdkOf(cls)
    if (s) return s.name
    if ([...bizPrefixes].some((p) => cls.startsWith(p))) return 'biz'
    return `第三方库 ${cls.replace(/^L/, '').split('/').slice(0, 3).join('.')}`
  }
  // 命中：接口类别 × 调用方
  const hits = [] // { api, cls, method, owner: 'biz' | SDK名 | 'shield', startup }
  for (const m of methods) {
    if (SYSTEM.test(m.cls)) continue
    for (const api of PI_APIS) {
      if (!matches(m, api)) continue
      const startup = (entries.get(m.cls) || []).includes(m.name)
      hits.push({ api, cls: m.cls, method: m.name, owner: ownerOf(m.cls), startup })
    }
  }
  const biz = hits.filter((h) => h.owner === 'biz')
  const bySdk = hits.filter((h) => h.owner !== 'biz' && h.owner !== 'shield')
  const group = (list) => {
    const g = new Map()
    for (const h of list) {
      if (!g.has(h.api.cat)) g.set(h.api.cat, new Set())
      g.get(h.api.cat).add(short(h.cls).replace(/^.*\./, ''))
    }
    return g
  }
  // ① 业务代码收集个人信息的接口
  const cats = group(biz)
  if (cats.size) add('warn', 'privacy-api', `业务代码调用收集个人信息的接口 ${cats.size} 类：${[...cats].map(([c, f]) => `${c}（${[...f].slice(0, 3).join('、')}${f.size > 3 ? ' 等' : ''}）`).join('；')}——须在隐私政策中逐项说明目的、方式、范围`)
  else add('ok', 'privacy-api', '业务代码未调用收集个人信息的系统接口')
  // 第三方 SDK 内部收集
  const sdkCats = new Map()
  for (const h of bySdk) {
    if (!sdkCats.has(h.owner)) sdkCats.set(h.owner, new Set())
    sdkCats.get(h.owner).add(h.api.cat)
  }
  if (sdkCats.size) add('warn', 'privacy-sdk-api', `第三方 SDK / 库内部收集个人信息：${[...sdkCats].map(([s, c]) => `${s}（${[...c].join('、')}）`).join('；')}——须在隐私政策第三方 SDK 清单中写明，并在用户同意后才初始化这些 SDK`)
  // ② 启动即调用
  const early = hits.filter((h) => h.startup && h.owner !== 'shield')
  if (early.length) add('warn', 'privacy-startup', `启动即调用 ${early.length} 处：${early.slice(0, 8).map((h) => `${h.api.cat}（${short(h.cls).replace(/^.*\./, '')}.${h.method}）`).join('、')}——Application / 启动页 / ContentProvider 初始化阶段直接收集，须确认发生在用户同意隐私政策之后（认定方法：未经同意即收集）`)
  // ③④ 权限与接口对应（第三方 SDK 的使用也算「在用」）
  const usedCats = new Set(hits.filter((h) => h.owner !== 'shield').map((h) => h.api.cat))
  const unused = [...declared].filter((p) => DANGEROUS[p] && !DANGEROUS[p].some((c) => usedCats.has(c)))
  if (unused.length) add('warn', 'privacy-overreach', `疑似超范围申请：申请了 ${unused.map((p) => p.replace('android.permission.', '')).join('、')}，DEX 中未找到对应接口调用（可能经原生代码 / WebView 使用，或已不需要）——不需要的请删除（认定方法：申请与业务无关的权限）`)
  else if ([...declared].some((p) => DANGEROUS[p])) add('ok', 'privacy-overreach', '申请的危险权限均找到对应的接口调用')
  const missing = new Set()
  const partial = new Set()
  for (const h of hits.filter((x) => x.owner !== 'shield')) {
    if (!h.api.perms.length || h.api.perms.some((p) => declared.has(p))) continue
    // 应用列表：Android 11+ 没有 QUERY_ALL_PACKAGES 不会报错，只返回可见的部分应用（该权限上架审核敏感，按需用 <queries> 声明）
    if (h.api.perms[0] === P('QUERY_ALL_PACKAGES')) partial.add(`${h.api.cat}（${h.owner === 'biz' ? '业务代码' : h.owner}）`)
    else missing.add(`${h.api.cat}${h.owner === 'biz' ? '' : `（${h.owner}）`} 需 ${h.api.perms[0].replace('android.permission.', '')}`)
  }
  if (missing.size) add('warn', 'privacy-missing', `调用了接口但未申请权限：${[...missing].join('、')}（运行时会失败或抛 SecurityException；如由系统选择器完成则无需权限）`)
  if (partial.size) add('warn', 'privacy-pkglist', `读取已安装应用列表但未声明 QUERY_ALL_PACKAGES：${[...partial].join('、')}——Android 11+ 只能拿到部分应用；获取应用列表本身属于个人信息收集，须在隐私政策中说明并取得同意`)
  // ⑤ 第三方 SDK 清单
  const sdks = new Map()
  for (const m of methods) {
    const s = sdkOf(m.cls)
    if (s && !sdks.has(s.name)) sdks.set(s.name, `${s.name}（${s.kind}）`)
  }
  for (const so of soNames) for (const s of SDKS) if (s.so && s.so.test(so) && !sdks.has(s.name)) sdks.set(s.name, `${s.name}（${s.kind}，${so}）`)
  if (sdks.size) add('warn', 'privacy-sdk', `第三方 SDK ${sdks.size} 个：${[...sdks.values()].join('、')}——须在隐私政策「第三方 SDK 清单」列明名称、目的、收集的信息`)
  else add('ok', 'privacy-sdk', '未识别到常见的第三方统计 / 推送 / 广告 / 地图 / 支付 / 风控 SDK')
  // ⑥ 明文流量
  const nscName = (attr(appTag, 'android:networkSecurityConfig') || '').replace(/^@xml\//, '')
  const nsc = nscName ? resFiles.find((f) => f.path.endsWith(`xml/${nscName}.xml`)) : null
  if (attr(appTag, 'android:usesCleartextTraffic') === 'true') add('error', 'privacy-cleartext', '清单允许明文 HTTP 流量（android:usesCleartextTraffic="true"）：个人信息可能被明文传输')
  else if (nsc && /cleartextTrafficPermitted="true"/.test(nsc.text)) add('error', 'privacy-cleartext', `${nsc.path} 允许明文 HTTP 流量（cleartextTrafficPermitted="true"）：个人信息可能被明文传输`)
  else if (!nsc && targetSdk && targetSdk < 28 && attr(appTag, 'android:usesCleartextTraffic') !== 'false') add('warn', 'privacy-cleartext', `targetSdkVersion ${targetSdk} < 28，系统默认允许明文 HTTP：建议设置 android:usesCleartextTraffic="false"`)
  // ⑦ 隐私政策文案（字符串常量 + 资源）
  const policyRe = /隐私政策|隐私协议|隐私声明|个人信息保护|privacy\s*policy/i
  const hasPolicy = methods.some((m) => [...m.strings].some((s) => policyRe.test(s))) || resFiles.some((f) => policyRe.test(f.text))
  if (hasPolicy) add('ok', 'privacy-policy', '发现隐私政策 / 隐私协议文案')
  else if (cats.size || sdkCats.size) add('warn', 'privacy-policy', '收集个人信息但安装包中未发现隐私政策 / 隐私协议文案：首次启动须弹出隐私政策并取得同意')
  return out
}
