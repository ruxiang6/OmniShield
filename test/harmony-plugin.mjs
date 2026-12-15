// 鸿蒙构建插件（hvigor-plugin）业务闭环测试：按客户真实用法构建，逐项核对
//   工程：给定鸿蒙工程 + 第二个产品 prod（测试 CA 签名，口令按 DevEco 的方式加密）+ HSP 共享包 shared1 + 崩溃堆栈页
//   对照：未装插件时构建 .app，记录原版
//   A. daemon（DevEco 界面构建方式）Build App，产品 prod：.app 内 HAP 有防护、HSP 明文消失；签名 HAP / HSP / .app 验签通过；临时目录已删；源码未改
//   B. daemon Build Hap(s)，产品 default：输出为加固版（只核对本产品）
//   C. debug 构建：不加固
//   D. 加固失败（策略文件损坏）：构建失败、提示原因、临时目录已删
//   E. 设备：装签名的加固 HAP + HSP，自检与原版一致、HSP 调用正常；崩溃页堆栈被混淆，restack 还原出原函数名
//   F. 移除：hvigorfile.ts 还原
// 用法：node test/harmony-plugin.mjs <鸿蒙工程目录（含 pages/SelfTest）>（E 需连接鸿蒙模拟器 / 设备）
import { spawnSync } from 'child_process'
import { copyFileSync, cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
import { createHash } from 'crypto'
import { tmpdir } from 'os'
import { dirname, join, relative } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const base = process.argv[2]
const DEVECO = process.env.DEVECO_HOME || '/Applications/DevEco-Studio.app/Contents'
const LIB = join(DEVECO, 'sdk/default/openharmony/toolchains/lib')
const JBR = join(DEVECO, 'jbr/Contents/Home/bin')
const NODE = join(DEVECO, 'tools/node/bin/node')
const HDC = join(DEVECO, 'sdk/default/openharmony/toolchains/hdc')
if (!base || !existsSync(join(base, 'hvigorfile.ts'))) {
  console.error('用法：harmony-plugin.mjs <鸿蒙工程目录>')
  process.exit(2)
}
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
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
const treeHash = (d) => createHash('sha256').update(find(d, () => true).sort().map((f) => relative(d, f) + ':' + createHash('sha256').update(readFileSync(f)).digest('hex')).join('\n')).digest('hex')
const W = join(tmpdir(), 'shield-plugin-test')
const T = join(tmpdir(), 'shield-plugin-tmp')
rmSync(W, { recursive: true, force: true })
rmSync(T, { recursive: true, force: true })
mkdirSync(T, { recursive: true })
cpSync(base, W, { recursive: true, filter: (s) => !/(^|\/)(build|\.hvigor|oh_modules|slbshield)(\/|$)/.test(s.slice(base.length)) })
const bundle = /"bundleName"\s*:\s*"([^"]+)"/.exec(readFileSync(join(W, 'AppScope', 'app.json5'), 'utf8'))[1]

// ── 准备工程：签名材料（测试 CA）、产品 prod、HSP、崩溃页、按启动参数选页面 ──
const P = '123456'
const st = (...a) => spawnSync(join(JBR, 'java'), ['-jar', join(LIB, 'hap-sign-tool.jar'), ...a], { encoding: 'utf8', cwd: join(W, 'sign') })
const kt = (...a) => spawnSync(join(JBR, 'keytool'), a, { encoding: 'utf8', cwd: join(W, 'sign') })
mkdirSync(join(W, 'sign'), { recursive: true })
copyFileSync(join(LIB, 'OpenHarmony.p12'), join(W, 'sign', 'oh.p12'))
kt('-exportcert', '-rfc', '-alias', 'openharmony application root ca', '-keystore', 'oh.p12', '-storepass', P, '-storetype', 'PKCS12', '-file', 'root.cer')
kt('-exportcert', '-rfc', '-alias', 'openharmony application ca', '-keystore', 'oh.p12', '-storepass', P, '-storetype', 'PKCS12', '-file', 'sub.cer')
st('generate-keypair', '-keyAlias', 'omni-app-key', '-keyPwd', P, '-keyAlg', 'ECC', '-keySize', 'NIST-P-256', '-keystoreFile', 'oh.p12', '-keystorePwd', P)
st('generate-app-cert', '-keyAlias', 'omni-app-key', '-signAlg', 'SHA256withECDSA', '-issuer', 'C=CN,O=OpenHarmony,OU=OpenHarmony Team,CN=OpenHarmony Application CA', '-issuerKeyAlias', 'openharmony application ca', '-subject', 'C=CN,O=OpenHarmony,OU=OpenHarmony Team,CN=OmniShield Plugin Test', '-keystoreFile', 'oh.p12', '-subCaCertFile', 'sub.cer', '-rootCaCertFile', 'root.cer', '-outForm', 'certChain', '-outFile', 'app.cer', '-keyPwd', P, '-keystorePwd', P, '-issuerKeyPwd', P, '-validity', '365')
const leaf = (readFileSync(join(W, 'sign', 'app.cer'), 'utf8').match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/) || [''])[0]
const tpl = JSON.parse(readFileSync(join(LIB, 'UnsgnedReleasedProfileTemplate.json'), 'utf8'))
const now = Math.floor(Date.now() / 1000)
tpl.validity = { 'not-before': now - 86400, 'not-after': now + 365 * 86400 }
tpl['bundle-info']['bundle-name'] = bundle
tpl['bundle-info']['distribution-certificate'] = leaf.replace(/\r/g, '') + '\n'
writeFileSync(join(W, 'sign', 'profile.json'), JSON.stringify(tpl, null, 2))
st('sign-profile', '-keyAlias', 'openharmony application profile release', '-signAlg', 'SHA256withECDSA', '-mode', 'localSign', '-profileCertFile', join(LIB, 'OpenHarmonyProfileRelease.pem'), '-inFile', 'profile.json', '-keystoreFile', 'oh.p12', '-outFile', 'profile.p7b', '-keyPwd', P, '-keystorePwd', P)
const { devecoMaterial } = await import(join(HERE, 'fixtures', 'harmony-plugin', 'devecosign.mjs'))
const [sp, kp] = devecoMaterial(join(W, 'sign'), [P, P])
let bp = readFileSync(join(W, 'build-profile.json5'), 'utf8')
bp = bp.replace(/"signingConfigs"\s*:\s*\[\s*\]/, `"signingConfigs": [{ "name": "prodsign", "type": "HarmonyOS", "material": { "certpath": "./sign/app.cer", "storePassword": "${sp}", "keyAlias": "omni-app-key", "keyPassword": "${kp}", "profile": "./sign/profile.p7b", "signAlg": "SHA256withECDSA", "storeFile": "./sign/oh.p12" } }]`)
bp = bp.replace(/("products"\s*:\s*\[\s*\{[\s\S]*?\})/, (m) => `${m},\n      { "name": "prod", "signingConfig": "prodsign", "compatibleSdkVersion": "4.0.0(10)", "runtimeOS": "HarmonyOS", "targetSdkVersion": "6.0.2(22)" }`)
bp = bp.replace(/"applyToProducts"\s*:\s*\[\s*"default"\s*\]/g, '"applyToProducts": ["default", "prod"]')
bp = bp.replace(/"modules"\s*:\s*\[/, '"modules": [\n    { "name": "shared1", "srcPath": "./shared1", "targets": [ { "name": "default", "applyToProducts": ["default", "prod"] } ] },')
writeFileSync(join(W, 'build-profile.json5'), bp)
const S = join(W, 'shared1')
mkdirSync(join(S, 'src/main/ets/utils'), { recursive: true })
mkdirSync(join(S, 'src/main/resources/base/element'), { recursive: true })
writeFileSync(join(S, 'build-profile.json5'), '{\n  "apiType": "stageMode",\n  "targets": [ { "name": "default" } ]\n}\n')
writeFileSync(join(S, 'hvigorfile.ts'), "export { hspTasks } from '@ohos/hvigor-ohos-plugin';\n")
writeFileSync(join(S, 'oh-package.json5'), '{\n  "name": "shared1",\n  "version": "1.0.0",\n  "main": "Index.ets",\n  "dependencies": {}\n}\n')
writeFileSync(join(S, 'Index.ets'), "export { greet } from './src/main/ets/utils/Greet';\n")
writeFileSync(join(S, 'src/main/ets/utils/Greet.ets'), "export function greet(n: string): string {\n  return 'SHARED1_PLAIN_MARKER ' + n;\n}\n")
writeFileSync(join(S, 'src/main/resources/base/element/string.json'), '{"string":[{"name":"shared_desc","value":"shared"}]}\n')
writeFileSync(join(S, 'src/main/module.json5'), '{\n  "module": {\n    "name": "shared1",\n    "type": "shared",\n    "description": "$string:shared_desc",\n    "deviceTypes": ["phone", "tablet", "2in1"],\n    "deliveryWithInstall": true\n  }\n}\n')
const eop = join(W, 'entry', 'oh-package.json5')
writeFileSync(eop, readFileSync(eop, 'utf8').replace(/"dependencies"\s*:\s*\{\s*\}/, '"dependencies": { "shared1": "file:../shared1" }'))
copyFileSync(join(HERE, 'fixtures', 'harmony-kit', 'StackTest.ets'), join(W, 'entry/src/main/ets/pages/StackTest.ets'))
const mp = join(W, 'entry/src/main/resources/base/profile/main_pages.json')
const pages = JSON.parse(readFileSync(mp, 'utf8'))
if (!pages.src.includes('pages/StackTest')) pages.src.push('pages/StackTest')
writeFileSync(mp, JSON.stringify(pages, null, 2))
const ea = find(join(W, 'entry/src/main/ets'), (p) => /EntryAbility\.ets$/.test(p))[0]
let eat = `import { greet } from 'shared1';\n` + readFileSync(ea, 'utf8')
eat = eat.replace(/onCreate\(want: Want, launchParam: AbilityConstant\.LaunchParam\): void \{/, (m) => `${m}\n    hilog.info(0x0000, 'testTag', '%{public}s', greet('hsp'));\n    const pg = want.parameters ? want.parameters['slbpage'] : undefined;\n    AppStorage.setOrCreate<string>('slbpage', typeof pg === 'string' ? pg : '');`)
eat = eat.replace(/windowStage\.loadContent\('([^']+)'/, (m, def) => `windowStage.loadContent(AppStorage.get<string>('slbpage') || '${def}'`)
writeFileSync(ea, eat)
const env = { ...process.env, DEVECO_SDK_HOME: join(DEVECO, 'sdk') }
spawnSync(join(DEVECO, 'tools/ohpm/bin/ohpm'), ['install', '--all'], { cwd: W, env, encoding: 'utf8' })
const hv = (args, daemon = true) => {
  const r = spawnSync(NODE, [join(DEVECO, 'tools/hvigor/bin/hvigorw.js'), ...args, daemon ? '--daemon' : '--no-daemon'], { cwd: W, env, encoding: 'utf8', maxBuffer: 256 << 20 })
  return { status: r.status, log: ((r.stdout || '') + (r.stderr || '')).replace(/\x1b\[[0-9;]*m/g, '') }
}
const appArgs = ['--mode', 'project', '-p', 'product=prod', '-p', 'buildMode=release', 'assembleApp']
const DIS = find(join(DEVECO, 'sdk'), (p) => /\/ark_disasm$/.test(p))[0]
const abcText = (pkg) => {
  const d = join(T, 'x' + Math.random().toString(36).slice(2))
  mkdirSync(d, { recursive: true })
  spawnSync('unzip', ['-q', '-o', pkg, '-d', d])
  const out = join(d, 'abc.txt')
  spawnSync(DIS, [join(d, 'ets', 'modules.abc'), out])
  return existsSync(out) ? readFileSync(out, 'utf8') : ''
}
const appParts = (app) => {
  const d = join(T, 'app' + Math.random().toString(36).slice(2))
  mkdirSync(d, { recursive: true })
  spawnSync('unzip', ['-q', '-o', app, '-d', d])
  return { hap: find(d, (p) => p.endsWith('.hap'))[0], hsp: find(d, (p) => p.endsWith('.hsp'))[0] }
}
const verify = (f) => /verify-app success/.test(spawnSync(join(JBR, 'java'), ['-jar', join(LIB, 'hap-sign-tool.jar'), 'verify-app', '-inFile', f, '-outCertChain', join(T, 'c.cer'), '-outProfile', join(T, 'p.p7b')], { encoding: 'utf8' }).stdout || '')
const works = () => readdirSync(tmpdir()).filter((x) => /^slbshield-[0-9a-f]{12}$/.test(x))

// ── 对照：未装插件 ──
const orig = hv(appArgs, false)
const origApp = find(join(W, 'build'), (p) => /-prod-signed\.app$/.test(p))[0]
const origDir = join(T, 'orig')
mkdirSync(origDir, { recursive: true })
for (const f of find(W, (p) => /\/build\/prod\/outputs\/default\/[^/]+-signed\.(hap|hsp)$/.test(p))) copyFileSync(f, join(origDir, f.split('/').pop()))
const op = origApp ? appParts(origApp) : {}
check('对照：未装插件时 Build App（prod、签名、含 HSP）成功，HSP 字节码里有明文标记', orig.status === 0 && !!origApp && abcText(op.hsp).includes('SHARED1_PLAIN_MARKER'), orig.status === 0 ? '' : orig.log.split('\n').filter((l) => /ERROR|Error Message/.test(l)).slice(0, 2).join(' | '))
const srcHash = treeHash(join(W, 'entry', 'src')) + treeHash(join(W, 'shared1', 'src'))

// ── 安装插件 ──
const ins = spawnSync(process.execPath, [join(SHIELD, 'hvigor-plugin', 'install.mjs'), W], { encoding: 'utf8' })
check('安装插件：slbshield/ 就位，hvigorfile.ts 已加入插件', ins.status === 0 && existsSync(join(W, 'slbshield', 'engine', 'shield.mjs')) && /slbShield\(\)/.test(readFileSync(join(W, 'hvigorfile.ts'), 'utf8')))
for (const d of works()) rmSync(join(tmpdir(), d), { recursive: true, force: true })

// ── A ──
rmSync(join(W, 'build'), { recursive: true, force: true })
const a = hv(appArgs)
check('A. daemon Build App（prod）成功，日志显示按产品 prod 加固、两个模块逐个核对一致', a.status === 0 && /开始加固（产品 prod，release/.test(a.log) && /模块 entry：.*核对一致/.test(a.log) && /模块 shared1：.*核对一致/.test(a.log), a.status ? a.log.split('\n').filter((l) => /ERROR/.test(l)).slice(0, 3).join(' | ') : '')
const app = find(join(W, 'build'), (p) => /-prod-signed\.app$/.test(p))[0]
const ap = app ? appParts(app) : {}
const hapText = ap.hap ? abcText(ap.hap) : ''
const hspText = ap.hsp ? abcText(ap.hsp) : ''
check('A. 上架 .app 内的 HAP 含运行时防护，HSP 字节码里明文标记已消失', /SlbGuard/.test(hapText) && hspText.length > 0 && !hspText.includes('SHARED1_PLAIN_MARKER'))
const sHap = find(join(W, 'entry/build/prod'), (p) => p.endsWith('-signed.hap'))[0]
const sHsp = find(join(W, 'shared1/build/prod'), (p) => p.endsWith('-signed.hsp'))[0]
check('A. 签名的加固 HAP / HSP / .app 验签通过（客户证书）', !!sHap && !!sHsp && verify(sHap) && verify(sHsp) && verify(app))
check('A. 临时加固目录（含源码副本）构建结束已删除', works().length === 0, works().join(','))
check('A. 客户源码未被改动（entry、shared1 源码目录逐文件一致）', treeHash(join(W, 'entry', 'src')) + treeHash(join(W, 'shared1', 'src')) === srcHash)
const hard = join(T, 'hard')
mkdirSync(hard, { recursive: true })
if (sHap) copyFileSync(sHap, join(hard, 'entry.hap'))
if (sHsp) copyFileSync(sHsp, join(hard, 'shared1.hsp'))
const bid = (/build=([\w-]+)/.exec(a.log) || [])[1]

// ── B ──
const b = hv(['--mode', 'module', '-p', 'product=default', '-p', 'buildMode=release', 'assembleHap'])
const bHap = find(join(W, 'entry/build/default'), (p) => /\/outputs\/.*\.hap$/.test(p))[0]
check('B. 紧接着 daemon Build Hap(s)（default）成功，输出为加固版（不受 prod 旧产物干扰）', b.status === 0 && !!bHap && /SlbGuard/.test(abcText(bHap)), b.status ? b.log.split('\n').filter((l) => /ERROR/.test(l)).slice(0, 3).join(' | ') : '')

// ── C ──
const c = hv(['--mode', 'module', '-p', 'product=default', '-p', 'buildMode=debug', 'assembleHap'])
const cHap = find(join(W, 'entry/build/default'), (p) => /\/outputs\/.*\.hap$/.test(p))[0]
check('C. debug 构建不加固（日志提示、输出无防护代码）', c.status === 0 && /本次为 debug 构建，不加固/.test(c.log) && !!cHap && !/SlbGuard/.test(abcText(cHap)))

// ── D ──
writeFileSync(join(W, 'slbshield', 'policy.json'), '{ broken')
const d = hv(appArgs)
rmSync(join(W, 'slbshield', 'policy.json'))
check('D. 加固失败时构建失败并提示原因，临时目录已删除', d.status !== 0 && /\[SLB-Shield\] 加固失败/.test(d.log) && works().length === 0)

// ── E：设备 ──
const target = (spawnSync(HDC, ['list', 'targets'], { encoding: 'utf8' }).stdout || '').split('\n').find((l) => l.trim() && !l.includes('Empty'))
if (target) {
  const h = (...x) => spawnSync(HDC, ['-t', target.trim(), ...x], { encoding: 'utf8', maxBuffer: 64 << 20 }).stdout || ''
  const run = (dir, page) => {
    h('uninstall', bundle)
    for (const f of readdirSync(dir).sort((x, y) => (x.endsWith('.hsp') ? -1 : 1) - (y.endsWith('.hsp') ? -1 : 1))) h('install', join(dir, f))
    h('shell', 'hilog -r')
    h('shell', `aa start -a EntryAbility -b ${bundle}${page ? ` --ps slbpage ${page}` : ''}`)
    sleep(9000)
    h('shell', 'uitest dumpLayout -p /data/local/tmp/plug.json')
    const lay = h('shell', 'cat /data/local/tmp/plug.json')
    const log = h('shell', 'hilog -x')
    h('uninstall', bundle)
    return { lay, log }
  }
  const o = run(origDir)
  const x = run(hard)
  const items = (l) => ((/SELFTEST ([^"]*)/.exec(l) || [])[1] || '').split(' ; ').filter(Boolean)
  const oi = items(o.lay)
  const xi = items(x.lay)
  const diff = oi.filter((v, i) => v !== xi[i] && !/^diskcheck=/.test(v))
  check('E. 设备：签名的加固 HAP + HSP 安装运行，自检与原版一致，HSP 调用正常', oi.length > 0 && xi.length === oi.length && diff.length === 0 && /SHARED1_PLAIN_MARKER hsp/.test(x.log), `${xi.length} 项，差异 ${diff.length}${diff.length ? '：' + diff[0] : ''}`)
  const s = run(hard, 'pages/StackTest')
  const stack = ((/"text":"STACK([^"]*)"/.exec(s.lay) || [])[1] || '').replace(/\\n/g, '\n')
  writeFileSync(join(T, 'stack.txt'), stack)
  const rs = spawnSync(NODE, [join(W, 'slbshield', 'restack.mjs'), bid || '', join(T, 'stack.txt')], { encoding: 'utf8' })
  const restored = rs.stdout || ''
  check('E. 崩溃堆栈：设备上为混淆后的名字，slbshield/restack.mjs 还原出原函数名与行号', /StackTest\.ts:1:/.test(stack) && /at validateAmount/.test(restored) && /at computeFee \([^)]*:21\)/.test(restored) && /at submitOrder \([^)]*:15\)/.test(restored), (restored.match(/at \w+ \([^)]*\)/g) || []).slice(0, 3).join(' | ') || (rs.stderr || '').slice(0, 200))
} else console.log('（未连接鸿蒙设备，跳过 E）')

// ── F ──
spawnSync(process.execPath, [join(SHIELD, 'hvigor-plugin', 'install.mjs'), W, '--remove'], { encoding: 'utf8' })
check('F. 移除插件：hvigorfile.ts 还原、插件与引擎已删、构建记录保留', !/slbShield/.test(readFileSync(join(W, 'hvigorfile.ts'), 'utf8')) && !existsSync(join(W, 'slbshield', 'engine')) && existsSync(join(W, 'slbshield', 'records')))
spawnSync(NODE, [join(DEVECO, 'tools/hvigor/bin/hvigorw.js'), '--stop-daemon'], { cwd: W, env, encoding: 'utf8' })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
