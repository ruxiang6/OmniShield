// 安卓隐私合规检测实测（加固流程里自动执行，对原 DEX 分析；需要 Gradle + Android SDK，不需要设备）：
//   对照：fixtures/android-gradle 原样 → 不应报个人信息接口 / 启动即收集 / 第三方 SDK / 明文流量 / 超范围
//   正样本：同一工程换成 fixtures/android-privacy ——Application.onCreate 定位 + 读 ANDROID_ID + 初始化「友盟」（SDK 内读应用列表）、
//          ContentProvider.onCreate 读 MAC、启动页读剪贴板、点击后读通讯录（未申请 READ_CONTACTS）与 IMEI、申请了 CAMERA 却不用、
//          usesCleartextTraffic=true、没有隐私政策文案
//   每一项结论都要出现在加固报告里，且归属正确（业务代码 / 第三方 SDK / 启动入口）
// 用法：[GRADLE=<gradle 路径>] node test/android-privacy.mjs
import { spawnSync } from 'child_process'
import { cpSync, existsSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'fs'
import { homedir, tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const GRADLE = process.env.GRADLE || [join(homedir(), '.slb-shield/tools/gradle-8.11.1/bin/gradle')].find(existsSync) || 'gradle'
const SDK = process.env.ANDROID_HOME || '/opt/homebrew/share/android-commandlinetools'
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const sh = (cmd, a, o = {}) => spawnSync(cmd, a, { encoding: 'utf8', maxBuffer: 256 << 20, ...o })

const build = (name, positive) => {
  const T = join(tmpdir(), `shield-privacy-android-${name}`)
  rmSync(T, { recursive: true, force: true })
  cpSync(join(HERE, 'fixtures', 'android-gradle'), T, { recursive: true })
  writeFileSync(join(T, 'local.properties'), `sdk.dir=${SDK}\n`)
  sh('keytool', ['-genkeypair', '-keystore', join(T, 'app', 'demo.jks'), '-storepass', 'demopass', '-keypass', 'demopass', '-alias', 'demo', '-keyalg', 'RSA', '-keysize', '2048', '-validity', '3650', '-dname', 'CN=Demo'])
  if (positive) {
    const P = join(HERE, 'fixtures', 'android-privacy')
    cpSync(join(P, 'AndroidManifest.xml'), join(T, 'app/src/main/AndroidManifest.xml'))
    rmSync(join(T, 'app/src/main/java'), { recursive: true, force: true })
    cpSync(join(P, 'java'), join(T, 'app/src/main/java'), { recursive: true })
  }
  const g = sh(GRADLE, ['-p', T, '--console=plain', 'assembleRelease'], { timeout: 1200000 })
  const apk = join(T, 'app/build/outputs/apk/release/app-release.apk')
  return { ok: g.status === 0 && existsSync(apk), apk, T, log: g.stdout + g.stderr }
}
const harden = (b) => {
  const out = b.T + '-shield.apk'
  const r = sh(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', b.apk, '--out', out, '--target', 'android'], { env: { ...process.env, SHIELD_REPORTS_DIR: join(b.T, 'r'), SHIELD_BUILDS_DIR: join(b.T, 'b') } })
  return { ok: r.status === 0 && existsSync(out), log: r.stdout + r.stderr }
}
const lines = (log) => log.split('\n').filter((l) => /合规：/.test(l)).map((l) => l.replace(/^.*合规：/, ''))
const has = (ls, re) => ls.find((l) => re.test(l))

// 对照
const c = build('clean', false)
check('对照工程编出 release APK', c.ok, c.ok ? '' : c.log.split('\n').filter((l) => /error|FAIL/i.test(l)).slice(0, 3).join(' | '))
const ch = c.ok ? harden(c) : { ok: false, log: '' }
const cl = lines(ch.log)
check('对照：加固成功，报告含隐私合规结论（接口、第三方 SDK 两项均为「未发现」）', ch.ok && cl.length >= 2, `${cl.length} 条`)
check('对照：业务代码未调用个人信息接口、无第三方 SDK、无启动即收集、无明文流量、无超范围', !!has(cl, /业务代码未调用收集个人信息的系统接口/) && !!has(cl, /未识别到常见的第三方/) && !has(cl, /启动即调用|明文 HTTP|超范围|未申请权限/), cl.filter((l) => /启动即|明文|超范围|未申请/.test(l)).join(' | '))

// 正样本
const p = build('positive', true)
check('正样本工程编出 release APK', p.ok, p.ok ? '' : p.log.split('\n').filter((l) => /error|FAIL/i.test(l)).slice(0, 3).join(' | '))
const ph = p.ok ? harden(p) : { ok: false, log: '' }
const pl = lines(ph.log)
check('正样本：加固照常成功（合规问题只出报告，不阻断加固）', ph.ok, ph.ok ? '' : ph.log.slice(-400))
const api = has(pl, /业务代码调用收集个人信息的接口/) || ''
check('业务代码个人信息接口：位置、ANDROID_ID、MAC、剪贴板、通讯录、IMEI 全部检出', ['位置', 'ANDROID_ID', 'MAC 地址', '剪贴板读取', '通讯录', '设备标识'].every((x) => api.includes(x)), api.slice(0, 220))
const st = has(pl, /启动即调用/) || ''
check('启动即调用：Application.onCreate（位置、ANDROID_ID）、ContentProvider.onCreate（MAC）、启动页 onCreate（剪贴板）都检出，点击后才调用的通讯录 / IMEI 不算', /位置（DemoApp\.onCreate）/.test(st) && /ANDROID_ID（DemoApp\.onCreate）/.test(st) && /MAC 地址（InitProvider\.onCreate）/.test(st) && /剪贴板读取（MainActivity\.onCreate）/.test(st) && !/通讯录|设备标识/.test(st), st.slice(0, 260))
const sdkApi = has(pl, /第三方 SDK \/ 库内部收集个人信息/) || ''
check('第三方 SDK 内部收集归到 SDK 名下：友盟（已安装应用列表），不混入业务结论', /友盟（已安装应用列表）/.test(sdkApi) && !/已安装应用列表/.test(api), sdkApi.slice(0, 160))
check('第三方 SDK 清单列出友盟', !!has(pl, /第三方 SDK 1 个：友盟/), has(pl, /第三方 SDK \d+ 个/) || '')
check('超范围申请：CAMERA 申请了但未使用（定位、电话状态有使用不算）', /超范围申请：申请了 CAMERA，/.test(has(pl, /超范围/) || ''), has(pl, /超范围/) || '')
check('缺权限：调用通讯录但未申请 READ_CONTACTS', /通讯录 需 READ_CONTACTS/.test(has(pl, /未申请权限/) || ''), has(pl, /未申请权限/) || '')
check('读应用列表未声明 QUERY_ALL_PACKAGES：如实说明 Android 11+ 只返回部分应用（不误报为运行失败）', /已安装应用列表但未声明 QUERY_ALL_PACKAGES：已安装应用列表（友盟）.*只能拿到部分应用/.test(has(pl, /QUERY_ALL_PACKAGES/) || '') && !/已安装应用列表 需/.test(has(pl, /未申请权限/) || ''))
check('明文流量：usesCleartextTraffic=true 检出', !!has(pl, /usesCleartextTraffic="true"/))
check('收集个人信息但没有隐私政策文案：提示首次启动须弹出隐私政策', !!has(pl, /未发现隐私政策/))
for (const b of [c, p]) for (const x of [b.T, b.T + '-shield.apk']) rmSync(x, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
