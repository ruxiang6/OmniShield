// iOS 隐私合规检测（只读，在加固前对原包做）：依据《App 违法违规收集使用个人信息行为认定方法》与 App Store 审核指南 5.1：
//   ① 收集个人信息的系统接口（类名 + 方法名同时出现在可执行文件里）：位置、通讯录、相册、摄像头、麦克风、剪贴板、广告标识 IDFA、
//      日历、提醒事项、蓝牙、健康、运动、Face ID、本地网络、语音识别
//   ② 用了接口却没有对应的 Info.plist 用途说明（NS*UsageDescription）——审核驳回，运行到授权处直接崩溃；
//      读 IDFA 却没用 App Tracking Transparency（ATTrackingManager + NSUserTrackingUsageDescription）——审核驳回
//   ③ 写了用途说明却找不到对应接口（疑似超范围申请，或由第三方 SDK / 系统控件使用）
//   ④ 第三方 SDK 识别（Frameworks 目录 + 可执行文件里的类名），须列入隐私政策第三方 SDK 清单
//   ⑤ 隐私清单 PrivacyInfo.xcprivacy：用到「需声明原因的 API」（UserDefaults、文件时间戳、系统启动时间、磁盘空间、活动键盘）
//      却没有隐私清单或清单里没声明该类别——2024-05 起 App Store Connect 拒收
//   ⑥ ATS：NSAllowsArbitraryLoads = true（允许明文 HTTP）；⑦ 隐私政策文案
// 判定按二进制归属：主程序（含静态链接的 SDK）与各个动态库 / Framework 分开统计。
import { existsSync, readFileSync, readdirSync, statSync } from 'fs'
import { join } from 'path'

/** 个人信息接口：cls 任一 + sel 任一同时出现即算；key = 需要的 Info.plist 用途说明（任一） */
const PI_APIS = [
  { cat: '位置', cls: ['CLLocationManager'], sel: ['startUpdatingLocation', 'requestLocation', 'requestWhenInUseAuthorization', 'requestAlwaysAuthorization', 'startMonitoringSignificantLocationChanges'], keys: ['NSLocationWhenInUseUsageDescription', 'NSLocationAlwaysAndWhenInUseUsageDescription', 'NSLocationAlwaysUsageDescription'] },
  { cat: '通讯录', cls: ['CNContactStore', 'ABAddressBook'], sel: ['enumerateContactsWithFetchRequest:error:usingBlock:', 'unifiedContactsMatchingPredicate:keysToFetch:error:', 'requestAccessForEntityType:completionHandler:', 'ABAddressBookCopyArrayOfAllPeople'], keys: ['NSContactsUsageDescription'] },
  { cat: '相册', cls: ['PHPhotoLibrary', 'PHAsset', 'ALAssetsLibrary'], sel: ['fetchAssetsWithMediaType:options:', 'fetchAssetsWithOptions:', 'requestAuthorization:', 'requestAuthorizationForAccessLevel:handler:', 'performChanges:completionHandler:'], keys: ['NSPhotoLibraryUsageDescription', 'NSPhotoLibraryAddUsageDescription'] },
  { cat: '摄像头', cls: ['AVCaptureDevice', 'AVCaptureSession'], sel: ['deviceInputWithDevice:error:', 'defaultDeviceWithMediaType:', 'requestAccessForMediaType:completionHandler:'], keys: ['NSCameraUsageDescription'] },
  { cat: '麦克风', cls: ['AVAudioRecorder', 'AVAudioSession', 'AVAudioEngine'], sel: ['record', 'requestRecordPermission:', 'inputNode', 'recordPermission'], keys: ['NSMicrophoneUsageDescription'], need: ['AVAudioRecorder', 'requestRecordPermission:', 'inputNode'] },
  { cat: '剪贴板读取', cls: ['UIPasteboard'], sel: ['generalPasteboard'], also: ['hasStrings', 'detectPatternsForPatterns:completionHandler:'], keys: [] },
  { cat: '广告标识 IDFA', cls: ['ASIdentifierManager'], sel: ['advertisingIdentifier'], keys: ['NSUserTrackingUsageDescription'] },
  { cat: '日历', cls: ['EKEventStore'], sel: ['requestAccessToEntityType:completion:', 'requestFullAccessToEventsWithCompletion:', 'eventsMatchingPredicate:', 'requestWriteOnlyAccessToEventsWithCompletion:'], keys: ['NSCalendarsUsageDescription', 'NSCalendarsFullAccessUsageDescription', 'NSCalendarsWriteOnlyAccessUsageDescription'] },
  { cat: '提醒事项', cls: ['EKEventStore'], sel: ['requestFullAccessToRemindersWithCompletion:', 'fetchRemindersMatchingPredicate:completion:'], keys: ['NSRemindersUsageDescription', 'NSRemindersFullAccessUsageDescription'] },
  { cat: '蓝牙', cls: ['CBCentralManager', 'CBPeripheralManager'], sel: ['scanForPeripheralsWithServices:options:', 'initWithDelegate:queue:', 'initWithDelegate:queue:options:'], keys: ['NSBluetoothAlwaysUsageDescription', 'NSBluetoothPeripheralUsageDescription'] },
  { cat: '健康数据', cls: ['HKHealthStore'], sel: ['requestAuthorizationToShareTypes:readTypes:completion:', 'executeQuery:'], keys: ['NSHealthShareUsageDescription', 'NSHealthUpdateUsageDescription'] },
  { cat: '运动与健身', cls: ['CMMotionActivityManager', 'CMPedometer'], sel: ['startActivityUpdatesToQueue:withHandler:', 'queryPedometerDataFromDate:toDate:withHandler:', 'startPedometerUpdatesFromDate:withHandler:'], keys: ['NSMotionUsageDescription'] },
  { cat: 'Face ID', cls: ['LAContext'], sel: ['evaluatePolicy:localizedReason:reply:'], keys: ['NSFaceIDUsageDescription'] },
  { cat: '语音识别', cls: ['SFSpeechRecognizer'], sel: ['requestAuthorization:', 'recognitionTaskWithRequest:resultHandler:'], keys: ['NSSpeechRecognitionUsageDescription'] },
  { cat: '本地网络', cls: ['NWBrowser', 'NSNetServiceBrowser'], sel: ['searchForServicesOfType:inDomain:', 'startWithQueue:'], keys: ['NSLocalNetworkUsageDescription'] }
]
const ALL_KEYS = [...new Set(PI_APIS.flatMap((a) => a.keys))]

/** 需声明原因的 API（Apple「Describing use of required reason API」五类），按二进制里出现的符号 / 名字判断 */
const REASON_APIS = [
  { cat: 'NSPrivacyAccessedAPICategoryUserDefaults', zh: 'UserDefaults', any: ['NSUserDefaults'] },
  { cat: 'NSPrivacyAccessedAPICategoryFileTimestamp', zh: '文件时间戳', any: ['_stat', '_fstat', '_lstat', '_fstatat', '_getattrlist', '_getattrlistbulk', '_fgetattrlist', '_getattrlistat', 'NSFileCreationDate', 'NSFileModificationDate', 'NSURLCreationDateKey', 'NSURLContentModificationDateKey', 'NSURLAttributeModificationDateKey'] },
  { cat: 'NSPrivacyAccessedAPICategorySystemBootTime', zh: '系统启动时间', any: ['systemUptime', '_mach_absolute_time'] },
  { cat: 'NSPrivacyAccessedAPICategoryDiskSpace', zh: '磁盘空间', any: ['NSFileSystemFreeSize', 'NSFileSystemSize', 'NSURLVolumeAvailableCapacityKey', 'NSURLVolumeAvailableCapacityForImportantUsageKey', 'NSURLVolumeAvailableCapacityForOpportunisticUsageKey', 'NSURLVolumeTotalCapacityKey', '_statfs', '_statvfs', '_fstatfs', '_fstatvfs', '_getattrlist'] },
  { cat: 'NSPrivacyAccessedAPICategoryActiveKeyboards', zh: '活动键盘', any: ['activeInputModes'] }
]

/** 第三方 SDK：Framework 名或类名 */
const SDKS = [
  { re: /^(UMCommon|UMAPM|UMPush|UMShare|UMAnalytics|UMConfigure)$|^UM[A-Z]\w*Configure$/, name: '友盟', kind: '统计分析 / 推送' },
  { re: /^(JPush|JCore|JPUSHService|JVERIFICATIONService)$/, name: '极光', kind: '推送 / 认证' },
  { re: /^(GTSDK|GeTuiSdk)$/, name: '个推', kind: '推送' },
  { re: /^(SensorsAnalyticsSDK)$/, name: '神策', kind: '统计分析' },
  { re: /^(Growing\w*|GrowingAnalytics)$/, name: 'GrowingIO', kind: '统计分析' },
  { re: /^(TalkingData\w*)$/, name: 'TalkingData', kind: '统计分析' },
  { re: /^(BMKLocationKit|BMKLocationManager|BaiduMapAPI_\w+)$/, name: '百度地图 / 定位', kind: '地图定位' },
  { re: /^(AMapLocationKit|AMapLocationManager|AMapFoundationKit|MAMapKit)$/, name: '高德地图 / 定位', kind: '地图定位' },
  { re: /^(TencentLBS|TencentLBSLocationManager|QMapKit)$/, name: '腾讯地图 / 定位', kind: '地图定位' },
  { re: /^(WechatOpenSDK|WXApi)$/, name: '微信开放平台', kind: '分享 / 登录 / 支付' },
  { re: /^(AlipaySDK)$/, name: '支付宝', kind: '支付' },
  { re: /^(UPPaymentControl)$/, name: '银联', kind: '支付' },
  { re: /^(TencentOpenAPI|TencentOAuth)$/, name: 'QQ 互联', kind: '分享 / 登录' },
  { re: /^(WeiboSDK)$/, name: '新浪微博', kind: '分享' },
  { re: /^(BUAdSDK|BUAdSDKManager|CSJMediation)$/, name: '穿山甲', kind: '广告' },
  { re: /^(GDTMobSDK|GDTSDKConfig)$/, name: '优量汇（广点通）', kind: '广告' },
  { re: /^(Bugly|BuglyConfig)$/, name: '腾讯 Bugly', kind: '崩溃统计' },
  { re: /^(FirebaseCore|FIRApp|FirebaseAnalytics|FirebaseCrashlytics|FirebaseMessaging)$/, name: 'Firebase', kind: '统计 / 崩溃 / 推送' },
  { re: /^(GoogleMobileAds|GADMobileAds)$/, name: 'Google Mobile Ads', kind: '广告' },
  { re: /^(FBSDKCoreKit|FBSDKLoginKit|FBSDKShareKit)$/, name: 'Facebook SDK', kind: '统计 / 登录 / 分享' },
  { re: /^(SMAntiFraud|SmAntiFraud)$/, name: '数美', kind: '风控（设备指纹）' },
  { re: /^(FMDeviceManager|TDMobRisk)$/, name: '同盾', kind: '风控（设备指纹）' },
  { re: /^(Sentry|SentrySDK)$/, name: 'Sentry', kind: '崩溃报告' }
]

/**
 * 输入：{ name, info: Info.plist（对象）, bins: [{ owner: '主程序' | 'Xxx.framework', strings: Set }], frameworks: [名称],
 *        manifests: [{ owner, cats: Set(已声明的 API 类别), tracking }], resourceText }
 * 输出：[{ level, id, msg }]
 */
export function iosPrivacyScan({ name, info, bins, frameworks = [], manifests = [], resourceText = '' }) {
  const out = []
  const add = (level, id, msg) => out.push({ level, id, msg: `${name}：${msg}` })
  const hasKey = (k) => typeof info[k] === 'string' && info[k].trim().length > 0
  const used = new Map() // cat → Set(owner)
  for (const b of bins) {
    const S = b.strings
    for (const a of PI_APIS) {
      if (!a.cls.some((c) => S.has(c))) continue
      if (!a.sel.some((x) => S.has(x))) continue
      if (a.need && !a.need.some((x) => S.has(x))) continue
      if (a.also && !a.also.some((x) => S.has(x)) && !['string', 'strings', 'URL', 'image', 'items'].some((x) => S.has(x))) continue
      if (!used.has(a.cat)) used.set(a.cat, new Set())
      used.get(a.cat).add(b.owner)
    }
  }
  const apiOf = (cat) => PI_APIS.find((a) => a.cat === cat)
  // ① 接口清单
  if (used.size) add('warn', 'privacy-api', `收集个人信息的接口 ${used.size} 类：${[...used].map(([c, o]) => `${c}（${[...o].join('、')}）`).join('；')}——须在隐私政策中逐项说明目的、方式、范围，并在 App Store Connect「App 隐私」中如实填报`)
  else add('ok', 'privacy-api', '未发现调用收集个人信息的系统接口')
  // ② 缺用途说明 / ATT
  const noKey = [...used.keys()].filter((c) => apiOf(c).keys.length && !apiOf(c).keys.some(hasKey))
  if (noKey.length) add('error', 'privacy-usage', `用了接口但 Info.plist 缺用途说明：${noKey.map((c) => `${c}（${apiOf(c).keys[0]}）`).join('、')}——App Store 审核驳回，运行到申请授权处直接崩溃`)
  if (used.has('广告标识 IDFA')) {
    const att = bins.some((b) => b.strings.has('ATTrackingManager') && b.strings.has('requestTrackingAuthorizationWithCompletionHandler:'))
    if (!att) add('error', 'privacy-att', '读取了广告标识 IDFA 但没有调用 App Tracking Transparency（ATTrackingManager requestTrackingAuthorization）：iOS 14.5+ 未经用户授权读到的是全零，且审核驳回')
  }
  // ③ 写了说明却没用到
  const usedKeys = new Set([...used.keys()].flatMap((c) => apiOf(c).keys))
  const extra = ALL_KEYS.filter((k) => hasKey(k) && !usedKeys.has(k))
  if (extra.length) add('warn', 'privacy-overreach', `Info.plist 写了用途说明但未找到对应接口：${extra.join('、')}（可能由系统控件 / Web 内容使用，或已不需要）——不需要的请删除，避免审核问询「申请与功能无关的权限」`)
  // ④ 第三方 SDK
  const sdks = new Map()
  const names = new Set([...frameworks.map((f) => f.replace(/\.framework$/, '')), ...bins.flatMap((b) => [...b.strings].filter((s) => /^[A-Z][A-Za-z_]{2,40}$/.test(s)))])
  for (const n of names) for (const s of SDKS) if (s.re.test(n) && !sdks.has(s.name)) sdks.set(s.name, `${s.name}（${s.kind}）`)
  if (sdks.size) add('warn', 'privacy-sdk', `第三方 SDK ${sdks.size} 个：${[...sdks.values()].join('、')}——须在隐私政策「第三方 SDK 清单」列明，并在用户同意后初始化；这些 SDK 自身需带隐私清单与签名（App Store 常用 SDK 名单要求）`)
  else add('ok', 'privacy-sdk', '未识别到常见的第三方统计 / 推送 / 广告 / 地图 / 支付 / 风控 SDK')
  // ⑤ 隐私清单：主程序用到的需声明原因 API，须在主 App 的 PrivacyInfo.xcprivacy 声明
  const main = bins.find((b) => b.owner === '主程序')
  const appManifest = manifests.find((m) => m.owner === '主程序')
  const need = main ? REASON_APIS.filter((r) => r.any.some((x) => main.strings.has(x))) : []
  if (need.length && !appManifest) add('error', 'privacy-manifest', `主程序用到需声明原因的 API（${need.map((r) => r.zh).join('、')}），但包里没有 PrivacyInfo.xcprivacy：2024-05 起 App Store Connect 拒收，请添加隐私清单并按实际用途填写原因代码`)
  else if (need.length) {
    const miss = need.filter((r) => !appManifest.cats.has(r.cat))
    if (miss.length) add('error', 'privacy-manifest', `PrivacyInfo.xcprivacy 未声明主程序用到的 API 类别：${miss.map((r) => `${r.zh}（${r.cat}）`).join('、')}——App Store Connect 会拒收`)
    else add('ok', 'privacy-manifest', `PrivacyInfo.xcprivacy 已声明主程序用到的需声明原因 API：${need.map((r) => r.zh).join('、')}`)
  } else if (appManifest) add('ok', 'privacy-manifest', '包含隐私清单 PrivacyInfo.xcprivacy')
  if (used.has('广告标识 IDFA') && appManifest && !appManifest.tracking) add('warn', 'privacy-manifest-tracking', '读取 IDFA 但隐私清单 NSPrivacyTracking 不是 true：跟踪行为须在隐私清单中声明并列出跟踪域名')
  // ⑥ ATS
  const ats = info.NSAppTransportSecurity || {}
  if (ats.NSAllowsArbitraryLoads === true) add('error', 'privacy-cleartext', 'Info.plist 设置 NSAllowsArbitraryLoads = true（关闭 ATS，允许明文 HTTP）：个人信息可能被明文传输，审核需说明理由')
  else if (ats.NSExceptionDomains && Object.values(ats.NSExceptionDomains).some((d) => d && d.NSExceptionAllowsInsecureHTTPLoads === true)) add('warn', 'privacy-cleartext', `ATS 例外域名允许明文 HTTP：${Object.entries(ats.NSExceptionDomains).filter(([, d]) => d && d.NSExceptionAllowsInsecureHTTPLoads === true).map(([k]) => k).join('、')}`)
  // ⑦ 隐私政策文案
  const policyRe = /隐私政策|隐私协议|隐私声明|个人信息保护|privacy\s*policy/i
  if (policyRe.test(resourceText) || bins.some((b) => [...b.strings].some((s) => policyRe.test(s)))) add('ok', 'privacy-policy', '发现隐私政策 / 隐私协议文案')
  else if (used.size || sdks.size) add('warn', 'privacy-policy', '收集个人信息但安装包中未发现隐私政策 / 隐私协议文案：首次启动须展示隐私政策并取得同意')
  return out
}

/** 从 .app 目录收集检测输入（plutil 读 plist，只在 macOS 上可用） */
export function collectIosApp(app, plistOf) {
  const info = plistOf(join(app, 'Info.plist'))
  const strSet = (buf) => {
    const set = new Set()
    for (const m of buf.toString('latin1').matchAll(/[\x20-\x7e]{3,}/g)) {
      const t = m[0]
      set.add(t)
      // Swift 调 ObjC 类走类引用符号：_OBJC_CLASS_$_CLLocationManager → CLLocationManager
      const c = /^_OBJC_(?:CLASS|METACLASS)_\$_(\w+)$/.exec(t)
      if (c) set.add(c[1])
    }
    return set
  }
  const bins = [{ owner: '主程序', strings: strSet(readFileSync(join(app, info.CFBundleExecutable))) }]
  const frameworks = []
  const manifests = []
  const readManifest = (owner, f) => {
    if (!existsSync(f)) return
    try {
      const m = plistOf(f)
      manifests.push({ owner, cats: new Set((m.NSPrivacyAccessedAPITypes || []).map((x) => x.NSPrivacyAccessedAPIType)), tracking: m.NSPrivacyTracking === true })
    } catch {}
  }
  readManifest('主程序', join(app, 'PrivacyInfo.xcprivacy'))
  const fw = join(app, 'Frameworks')
  if (existsSync(fw)) {
    for (const f of readdirSync(fw)) {
      const p = join(fw, f)
      if (f.endsWith('.framework')) {
        frameworks.push(f)
        let exe = f.replace(/\.framework$/, '')
        try {
          exe = plistOf(join(p, 'Info.plist')).CFBundleExecutable || exe
        } catch {}
        if (existsSync(join(p, exe))) bins.push({ owner: f, strings: strSet(readFileSync(join(p, exe))) })
        readManifest(f, join(p, 'PrivacyInfo.xcprivacy'))
      } else if (f.endsWith('.dylib') && statSync(p).isFile()) bins.push({ owner: f, strings: strSet(readFileSync(p)) })
    }
  }
  let resourceText = ''
  for (const f of readdirSync(app)) {
    const p = join(app, f)
    if (/\.lproj$/.test(f) && statSync(p).isDirectory()) for (const s of readdirSync(p).filter((x) => x.endsWith('.strings'))) resourceText += readFileSync(join(p, s)).toString('utf8') + '\n'
    else if (/\.(html?|txt|json)$/i.test(f) && statSync(p).size < 2 << 20) resourceText += readFileSync(p, 'utf8') + '\n'
  }
  return { info, bins, frameworks, manifests, resourceText }
}

export const _test = { PI_APIS, REASON_APIS }
