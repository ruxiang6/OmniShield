// 鸿蒙隐私合规检测实测（安装包模式，不需要设备）：
//   对照：自检工程原样编译 → 不应报启动即收集 / 第三方 SDK / 明文流量 / 缺理由；工程里申请了却没用的权限应如实报超范围
//   正样本：同一工程加上——入口 Ability 的 onCreate 里直接定位、页面读剪贴板 / 通讯录（不申请 READ_CONTACTS）/ 设备标识 ODID、
//           位置权限使用场景为空（编译器已强制 reason / usedScene 字段存在）、network_config 允许明文、依赖本地 HAR「@umeng/analytics」（模拟友盟）
//   原版 HAP 与源码加固版 HAP 都要逐项检出（加固后系统接口名仍可识别；SLB-Shield 自身防护读取的信息单独列出）
// 用法：node test/harmony-privacy.mjs <鸿蒙工程目录>
import { spawnSync } from 'child_process'
import { copyFileSync, cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const FX = join(HERE, 'fixtures', 'harmony-privacy')
const proj = process.argv[2]
if (!proj) {
  console.error('用法：harmony-privacy.mjs <鸿蒙工程目录>')
  process.exit(2)
}
const DEVECO = '/Applications/DevEco-Studio.app/Contents'
const env = { ...process.env, DEVECO_SDK_HOME: join(DEVECO, 'sdk') }
const { hardenHarmonyPackage } = await import(join(SHIELD, 'platforms', 'harmony', 'package.mjs'))
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const find = (d, f, out = []) => {
  if (!existsSync(d)) return out
  for (const e of readdirSync(d)) {
    const p = join(d, e)
    if (statSync(p).isDirectory()) {
      if (!/oh_modules|\.hvigor/.test(e)) find(p, f, out)
    } else if (f(p)) out.push(p)
  }
  return out
}

const prepare = (name, positive) => {
  const W = join(tmpdir(), `shield-privacy-${name}`)
  rmSync(W, { recursive: true, force: true })
  cpSync(proj, W, { recursive: true, filter: (s) => !/(^|\/)(build|\.hvigor|oh_modules)(\/|$)/.test(s.slice(proj.length)) })
  if (positive) {
    // 本地 HAR：@umeng/analytics
    const U = join(W, 'umeng')
    mkdirSync(join(U, 'src', 'main', 'ets'), { recursive: true })
    writeFileSync(join(U, 'oh-package.json5'), '{ "name": "@umeng/analytics", "version": "1.0.0", "main": "Index.ets", "dependencies": {} }\n')
    writeFileSync(join(U, 'Index.ets'), "export { UmengAnalytics } from './src/main/ets/Umeng';\n")
    copyFileSync(join(FX, 'UmengIndex.ets'), join(U, 'src', 'main', 'ets', 'Umeng.ets'))
    writeFileSync(join(U, 'src', 'main', 'module.json5'), '{ "module": { "name": "umeng", "type": "har", "deviceTypes": ["phone", "tablet"] } }\n')
    writeFileSync(join(U, 'build-profile.json5'), '{ "apiType": "stageMode", "targets": [ { "name": "default" } ] }\n')
    writeFileSync(join(U, 'hvigorfile.ts'), "import { harTasks } from '@ohos/hvigor-ohos-plugin';\nexport default { system: harTasks, plugins: [] }\n")
    const bp = join(W, 'build-profile.json5')
    writeFileSync(bp, readFileSync(bp, 'utf8').replace(/"modules"\s*:\s*\[/, '"modules": [\n    { "name": "umeng", "srcPath": "./umeng" },'))
    const op = join(W, 'entry', 'oh-package.json5')
    writeFileSync(op, readFileSync(op, 'utf8').replace(/"dependencies"\s*:\s*\{/, '"dependencies": { "@umeng/analytics": "file:../umeng",').replace(/,\s*\}/, ' }'))
    // 页面、入口 Ability 里启动即定位
    const ets = join(W, 'entry', 'src', 'main', 'ets')
    copyFileSync(join(FX, 'PrivacyDemo.ets'), join(ets, 'pages', 'PrivacyDemo.ets'))
    const mp = join(W, 'entry/src/main/resources/base/profile/main_pages.json')
    const pages = JSON.parse(readFileSync(mp, 'utf8'))
    pages.src.push('pages/PrivacyDemo')
    writeFileSync(mp, JSON.stringify(pages, null, 2))
    const ea = find(ets, (p) => /EntryAbility\.ets$/.test(p))[0]
    let t = readFileSync(ea, 'utf8')
    t = "import geoLocationManager from '@ohos.geoLocationManager';\n" + t
    t = t.replace(/onCreate\([^)]*\)[^{]*\{/, (m) => `${m}\n    geoLocationManager.getCurrentLocation().then((l) => { hilog.info(0x0000, 'testTag', 'loc %{public}d', l.latitude); }).catch(() => {});`)
    writeFileSync(ea, t)
    // 位置权限使用场景不写 Ability（编译器强制要求写 reason / usedScene，空的 abilities 能通过编译）；明文流量
    const mj = join(W, 'entry', 'src', 'main', 'module.json5')
    writeFileSync(mj, readFileSync(mj, 'utf8').replace(/"requestPermissions"\s*:\s*\[/, '"requestPermissions": [\n      { "name": "ohos.permission.APPROXIMATELY_LOCATION", "reason": "$string:internet_permission_reason", "usedScene": { "abilities": [], "when": "inuse" } },\n      { "name": "ohos.permission.LOCATION", "reason": "$string:internet_permission_reason", "usedScene": { "abilities": [], "when": "inuse" } },'))
    writeFileSync(join(W, 'entry/src/main/resources/base/profile/network_config.json'), JSON.stringify({ 'network-security-config': { 'base-config': { cleartextTrafficPermitted: true } } }, null, 2))
  }
  spawnSync(join(DEVECO, 'tools/ohpm/bin/ohpm'), ['install', '--all'], { cwd: W, env, encoding: 'utf8' })
  return W
}
const build = (W) => {
  const D = join(DEVECO, 'tools')
  const b = spawnSync(join(D, 'node/bin/node'), [join(D, 'hvigor/bin/hvigorw.js'), '--mode', 'module', '-p', 'product=default', '-p', 'buildMode=release', 'assembleHap', '--no-daemon'], { cwd: W, env, encoding: 'utf8', maxBuffer: 256 << 20 })
  return b.status === 0 ? null : (b.stdout + b.stderr).split('\n').filter((l) => /ERROR|Error Message|error:/.test(l)).slice(0, 5).join(' | ')
}
const hapOf = (dir) => find(join(dir, 'entry', 'build'), (p) => /\/outputs\//.test(p) && p.endsWith('.hap'))[0]
const scan = async (dir) => {
  const { findings } = await hardenHarmonyPackage(hapOf(dir), {}, {})
  const by = (id) => findings.filter((f) => f.id === id)
  return { findings, by, msg: (id) => by(id).map((f) => f.msg).join(' | ') }
}

// 对照
const C = prepare('clean', false)
const ec = build(C)
check('对照工程编译', !ec, ec || '')
if (!ec) {
  const r = await scan(C)
  check('对照：不报启动即收集 / 第三方 SDK / 明文流量 / 缺申请理由', !r.by('privacy-startup').length && r.by('privacy-sdk')[0]?.level === 'ok' && !r.by('privacy-cleartext').length && r.by('privacy-reason')[0]?.level !== 'error', ['privacy-startup', 'privacy-sdk', 'privacy-cleartext', 'privacy-reason'].map((i) => `${i}:${r.by(i).map((f) => f.level).join(',') || '-'}`).join(' '))
  check('对照：工程里申请了却没用的 CAMERA / MICROPHONE / READ_MEDIA 报超范围（源码中确无调用）', /CAMERA/.test(r.msg('privacy-overreach')) && /MICROPHONE/.test(r.msg('privacy-overreach')), r.msg('privacy-overreach'))
}
// 正样本：原版与源码加固版
const P = prepare('positive', true)
const ep = build(P)
check('正样本工程编译（含本地 HAR @umeng/analytics）', !ep, ep || '')
const verify = async (tag, dir) => {
  const r = await scan(dir)
  check(`${tag}：位置权限缺申请理由 / 使用场景（error）`, r.by('privacy-reason')[0]?.level === 'error' && /LOCATION/.test(r.msg('privacy-reason')), r.msg('privacy-reason'))
  const api = r.msg('privacy-api')
  check(`${tag}：个人信息接口清单含位置、剪贴板、通讯录、设备标识`, /位置/.test(api) && /剪贴板/.test(api) && /通讯录/.test(api) && /设备标识/.test(api), api)
  check(`${tag}：入口 Ability onCreate 里定位、页面 aboutToAppear 读设备标识被标为启动即调用`, /位置[^、]*onCreate/.test(r.msg('privacy-startup')) && /设备标识[^、]*aboutToAppear/.test(r.msg('privacy-startup')), r.msg('privacy-startup'))
  check(`${tag}：读通讯录未申请 READ_CONTACTS`, /通讯录 需 READ_CONTACTS/.test(r.msg('privacy-missing')), r.msg('privacy-missing'))
  check(`${tag}：识别第三方 SDK 友盟（@umeng/analytics）`, /友盟/.test(r.msg('privacy-sdk')) && r.by('privacy-sdk')[0].level === 'warn', r.msg('privacy-sdk'))
  check(`${tag}：明文流量开关（error）`, r.by('privacy-cleartext')[0]?.level === 'error', r.msg('privacy-cleartext'))
  check(`${tag}：位置已在用，不再算超范围`, !/LOCATION/.test(r.msg('privacy-overreach')), r.msg('privacy-overreach'))
  return r
}
if (!ep) {
  await verify('原版', P)
  const O = P + '-shield'
  rmSync(O, { recursive: true, force: true })
  const h = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', P, '--out', O], { encoding: 'utf8', maxBuffer: 64 << 20 })
  check('源码加固', h.status === 0, h.status ? (h.stdout + h.stderr).slice(-400) : '')
  if (h.status === 0) {
    const r = await verify('加固版', O)
    check('加固版：SLB-Shield 自身防护读取的信息单独列出，不混入业务结论', r.by('privacy-shield').length === 1 && !/slbshield|SlbGuard/i.test(r.msg('privacy-api')), r.msg('privacy-shield'))
  }
}
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
