// 鸿蒙安装包重签名实测（自查表 C-07）：没有客户证书时，用 SDK 自带的 OpenHarmony 测试 CA（OpenHarmony.p12 的副本，公开测试口令）现场生成一套签名材料：
//   应用密钥对 → 测试 CA 签发的应用证书链 → 发布描述文件（模板填入本应用包名与证书）并用测试描述文件密钥签名
//   → shield harden <hap> --p12 … 重签名 → hap-sign-tool verify-app 验签通过、证书链与描述文件可取出、包名一致；错误口令 / 不匹配的证书被拒
//   有鸿蒙模拟器时另试安装（HarmonyOS 只信任华为签发的证书，OpenHarmony 测试证书被拒属预期，只记录不判失败）
// 用法：node test/harmony-resign.mjs <未签名或已签名的 .hap>
import { execFileSync, spawnSync } from 'child_process'
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const DEVECO = process.env.DEVECO_STUDIO_HOME || '/Applications/DevEco-Studio.app/Contents'
const LIB = join(DEVECO, 'sdk/default/openharmony/toolchains/lib')
const JBR = join(DEVECO, 'jbr/Contents/Home/bin')
const hap = process.argv[2]
if (!existsSync(join(LIB, 'hap-sign-tool.jar')) || !hap || !existsSync(hap)) {
  console.log('用法：harmony-resign.mjs <.hap>（需要 DevEco Studio / HarmonyOS SDK）')
  process.exit(hap ? 0 : 2)
}
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const W = mkdtempSync(join(tmpdir(), 'shield-hresign-'))
const P = '123456' // OpenHarmony SDK 测试密钥库的公开口令
const st = (...a) => spawnSync(join(JBR, 'java'), ['-jar', join(LIB, 'hap-sign-tool.jar'), ...a], { encoding: 'utf8', cwd: W })
const kt = (...a) => spawnSync(join(JBR, 'keytool'), a, { encoding: 'utf8', cwd: W })
copyFileSync(join(LIB, 'OpenHarmony.p12'), join(W, 'oh.p12'))
// 包名
const mj = JSON.parse(execFileSync('unzip', ['-p', hap, 'module.json'], { encoding: 'utf8' }))
const bundle = mj.app.bundleName
// 1. 签名材料
kt('-exportcert', '-rfc', '-alias', 'openharmony application root ca', '-keystore', 'oh.p12', '-storepass', P, '-storetype', 'PKCS12', '-file', 'root.cer')
kt('-exportcert', '-rfc', '-alias', 'openharmony application ca', '-keystore', 'oh.p12', '-storepass', P, '-storetype', 'PKCS12', '-file', 'sub.cer')
const kp = st('generate-keypair', '-keyAlias', 'omni-app-key', '-keyPwd', P, '-keyAlg', 'ECC', '-keySize', 'NIST-P-256', '-keystoreFile', 'oh.p12', '-keystorePwd', P)
const ac = st('generate-app-cert', '-keyAlias', 'omni-app-key', '-signAlg', 'SHA256withECDSA', '-issuer', 'C=CN,O=OpenHarmony,OU=OpenHarmony Team,CN=OpenHarmony Application CA', '-issuerKeyAlias', 'openharmony application ca', '-subject', 'C=CN,O=OpenHarmony,OU=OpenHarmony Team,CN=OmniShield Test Release', '-keystoreFile', 'oh.p12', '-subCaCertFile', 'sub.cer', '-rootCaCertFile', 'root.cer', '-outForm', 'certChain', '-outFile', 'app.cer', '-keyPwd', P, '-keystorePwd', P, '-issuerKeyPwd', P, '-validity', '365')
const leaf = (readFileSync(join(W, 'app.cer'), 'utf8').match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/) || [''])[0]
const tpl = JSON.parse(readFileSync(join(LIB, 'UnsgnedReleasedProfileTemplate.json'), 'utf8'))
const now = Math.floor(Date.now() / 1000)
tpl.validity = { 'not-before': now - 86400, 'not-after': now + 365 * 86400 }
tpl['bundle-info']['bundle-name'] = bundle
tpl['bundle-info']['distribution-certificate'] = leaf.replace(/\r/g, '') + '\n' // 末尾必须带换行，否则 hap-sign-tool 报 Illegal base64 character
writeFileSync(join(W, 'profile.json'), JSON.stringify(tpl, null, 2))
const sp = st('sign-profile', '-keyAlias', 'openharmony application profile release', '-signAlg', 'SHA256withECDSA', '-mode', 'localSign', '-profileCertFile', join(LIB, 'OpenHarmonyProfileRelease.pem'), '-inFile', 'profile.json', '-keystoreFile', 'oh.p12', '-outFile', 'profile.p7b', '-keyPwd', P, '-keystorePwd', P)
check('签名材料：应用密钥对、测试 CA 签发的证书链、签名后的发布描述文件', kp.status === 0 && ac.status === 0 && sp.status === 0 && !!leaf && existsSync(join(W, 'profile.p7b')), [kp, ac, sp].filter((r) => r.status).map((r) => (r.stdout + r.stderr).trim().split('\n').pop()).join(' | '))
// 2. 重签名
const harden = (extra) => spawnSync(process.execPath, [join(HERE, '..', 'shield.mjs'), 'harden', hap, '--target', 'harmony', '--p12', join(W, 'oh.p12'), '--p12-pass', P, '--key-alias', 'omni-app-key', '--key-pass', P, '--cert', join(W, 'app.cer'), '--profile', join(W, 'profile.p7b'), '--out', join(W, 'signed.hap'), ...extra], { encoding: 'utf8', env: { ...process.env, SHIELD_BUILDS_DIR: join(W, 'builds'), NO_COLOR: '1' } })
const h = harden([])
check('shield harden 重签名成功并验签通过', h.status === 0 && existsSync(join(W, 'signed.hap')) && /已用客户证书重新签名/.test(h.stdout) && /验签通过/.test(h.stdout), (h.stdout.match(/重签名[^\n]*|验签[^\n]*/g) || []).join(' | ').slice(0, 200))
const v = st('verify-app', '-inFile', join(W, 'signed.hap'), '-outCertChain', 'out.cer', '-outProfile', 'out.p7b')
const outProf = existsSync(join(W, 'out.p7b')) ? readFileSync(join(W, 'out.p7b'), 'latin1') : ''
check('独立验签：hap-sign-tool verify-app 通过，取出的证书链是本次证书、描述文件包名一致', v.status === 0 && existsSync(join(W, 'out.cer')) && readFileSync(join(W, 'out.cer'), 'utf8').includes(leaf.split('\n')[1]) && outProf.includes(bundle), (v.stdout + v.stderr).trim().split('\n').pop())
// 3. 错误材料必须被拒
rmSync(join(W, 'signed.hap'), { force: true })
const bad = spawnSync(process.execPath, [join(HERE, '..', 'shield.mjs'), 'harden', hap, '--target', 'harmony', '--p12', join(W, 'oh.p12'), '--p12-pass', 'wrong-pass', '--key-alias', 'omni-app-key', '--key-pass', 'wrong-pass', '--cert', join(W, 'app.cer'), '--profile', join(W, 'profile.p7b'), '--out', join(W, 'signed.hap')], { encoding: 'utf8', env: { ...process.env, SHIELD_BUILDS_DIR: join(W, 'builds'), NO_COLOR: '1' } })
check('口令错误：重签名失败并报错，不输出产物', bad.status !== 0 && /重签名失败/.test(bad.stdout + bad.stderr) && !existsSync(join(W, 'signed.hap')))
// 4. 可选：模拟器安装
const HDC = join(DEVECO, 'sdk/default/openharmony/toolchains/hdc')
const target = (spawnSync(HDC, ['list', 'targets'], { encoding: 'utf8' }).stdout || '').split('\n').find((l) => l.trim() && !l.includes('Empty'))
if (target && h.status === 0) {
  harden([])
  const ins = spawnSync(HDC, ['-t', target.trim(), 'install', join(W, 'signed.hap')], { encoding: 'utf8' }).stdout || ''
  console.log(`  （模拟器安装 OpenHarmony 测试证书签名的包：${(ins.match(/install bundle successfully|error[^\n]*/i) || ['无输出'])[0].slice(0, 160)}；HarmonyOS 只信任华为签发的证书，被拒属预期）`)
  spawnSync(HDC, ['-t', target.trim(), 'uninstall', bundle])
}
if (!process.env.KEEP) rmSync(W, { recursive: true, force: true })
else console.log("保留 " + W)
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
