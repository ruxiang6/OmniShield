// 动态模块（热更新）签名校验回归（BK-076）：生成组件包 → shield sign-module / 服务端脚本签名 → 三端用同一组用例校验
//   Node 参考实现、安卓 ModuleVerifier（本机 JVM 运行）、iOS SLBModuleVerifier（模拟器运行，需已启动的模拟器；没有则跳过）
//   用例：正常、内容篡改、别的私钥签名、清单被改、包名不符、过期、回滚、格式错误、通配包名、重复加载同版本、升级后再回滚
// 用法：node test/module-sign.mjs
import { execFileSync, spawnSync } from 'child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const FX = join(HERE, 'fixtures', 'module-sign')
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const W = mkdtempSync(join(tmpdir(), 'shield-modsign-'))
const node = (...a) => spawnSync(process.execPath, a, { encoding: 'utf8' })

const kit = node(join(SHIELD, 'shield.mjs'), 'kit', '--out', join(W, 'kit'), '--platforms', 'android,ios')
check('组件包生成（模块签名私钥 + iOS / 安卓校验器）', kit.status === 0, kit.stderr.slice(-200))
const key = join(W, 'kit', 'server', 'module-sign-private.pem')
// 用例文件
const C = join(W, 'cases')
mkdirSync(C)
const BUNDLE = 'com.slbshield.modtest'
const mod = (n, s) => (writeFileSync(join(C, n), s), join(C, n))
const sign = (file, out, ...extra) => node(join(SHIELD, 'shield.mjs'), 'sign-module', file, '--key', key, '--out', join(C, out), ...extra)
mod('v1.js', 'console.log("patch v1")')
mod('v2.js', 'console.log("patch v2") /* 新功能 */')
mod('v3.js', 'console.log("patch v3")')
const r1 = sign(join(C, 'v1.js'), 'v1.sig', '--name', 'patch', '--version', '1', '--bundle', BUNDLE)
sign(join(C, 'v2.js'), 'v2.sig', '--name', 'patch', '--version', '2', '--bundle', BUNDLE, '--expires-days', '30')
sign(join(C, 'v3.js'), 'v3.sig', '--name', 'patch', '--version', '3', '--bundle', '*')
sign(join(C, 'v2.js'), 'other.sig', '--name', 'patch', '--version', '9', '--bundle', 'com.other.app')
sign(join(C, 'v2.js'), 'expired.sig', '--name', 'patch', '--version', '9', '--bundle', BUNDLE, '--expires-days', '-1')
check('shield sign-module 签名', r1.status === 0 && /^[A-Za-z0-9+/=]+\.[A-Za-z0-9+/=]+\n$/.test(readFileSync(join(C, 'v1.sig'), 'utf8')), r1.stderr.slice(-200))
// 服务端独立脚本签名（同目录私钥）
copyFileSync(join(W, 'kit', 'server', 'sign-module.mjs'), join(W, 'kit', 'server', 'sm.mjs'))
mod('srv.js', 'console.log("server signed")')
const rs = node(join(W, 'kit', 'server', 'sign-module.mjs'), join(C, 'srv.js'), 'srvmod', '5', BUNDLE)
copyFileSync(join(C, 'srv.js.slbsig'), join(C, 'srv.sig'))
check('服务端 sign-module.mjs 签名', rs.status === 0, rs.stderr.slice(-200))
// 篡改：内容被改；清单载荷被改（版本号改大，签名不变）；别的私钥签名
mod('v2-tampered.js', 'console.log("patch v2") /* 新功能 */ ;stealData()')
const [p64, s64] = readFileSync(join(C, 'v2.sig'), 'utf8').trim().split('.')
writeFileSync(join(C, 'edited.sig'), Buffer.from(Buffer.from(p64, 'base64').toString().replace('version=2', 'version=99')).toString('base64') + '.' + s64)
const { moduleKeys, signModule } = await import('../core/kits/module/module.mjs')
writeFileSync(join(C, 'foreign.sig'), signModule(readFileSync(join(C, 'v2.js')), moduleKeys().privPem, { name: 'patch', version: 50, bundle: BUNDLE }))
writeFileSync(join(C, 'garbage.sig'), 'not-a-manifest')
// 用例：顺序有意义（防回滚状态）
const CASES = [
  ['valid_v2', 'v2.js', 'v2.sig', 0],
  ['tampered', 'v2-tampered.js', 'v2.sig', 3],
  ['foreign_key', 'v2.js', 'foreign.sig', 2],
  ['edited_manifest', 'v2.js', 'edited.sig', 2],
  ['wrong_bundle', 'v2.js', 'other.sig', 4],
  ['expired', 'v2.js', 'expired.sig', 5],
  ['rollback_v1', 'v1.js', 'v1.sig', 6],
  ['garbage', 'v2.js', 'garbage.sig', 1],
  ['reload_v2', 'v2.js', 'v2.sig', 0],
  ['any_bundle_v3', 'v3.js', 'v3.sig', 0],
  ['rollback_v2', 'v2.js', 'v2.sig', 6],
  ['server_signed', 'srv.js', 'srv.sig', 0]
]
writeFileSync(join(C, 'cases.txt'), CASES.map((c) => c.slice(0, 3).join(' ')).join('\n') + '\n')
const want = CASES.map(([n, , , code]) => `CASE ${n} ${code}`).join('\n') + '\nACCEPTED 3'
const judge = (label, outText) => {
  const got = outText.replace(/\r/g, '').split('\n').filter((l) => /^(CASE|ACCEPTED) /.test(l)).join('\n')
  const bad = CASES.filter(([n, , , code]) => !got.includes(`CASE ${n} ${code}`)).map(([n]) => n)
  check(`${label}：${CASES.length} 个用例全部符合（篡改 / 别的私钥 / 改清单 / 包名 / 过期 / 回滚 / 格式均拒绝）`, got === want, bad.length ? `不符：${bad.join(' ')} | ${got.replace(/\n/g, ' ')}` : '')
}

// 1. Node 参考实现
{
  const { verifyModule } = await import('../core/kits/module/module.mjs')
  const spki = readFileSync(join(W, 'kit', 'server', 'module-sign-public.der'))
  const state = {}
  const code = { format: 1, signature: 2, hash: 3, bundle: 4, expired: 5, rollback: 6 }
  const lines = CASES.map(([n, f, s]) => {
    const r = verifyModule(readFileSync(join(C, f)), readFileSync(join(C, s), 'utf8'), spki, { bundle: BUNDLE, state })
    return `CASE ${n} ${r.ok ? 0 : code[r.reason]}`
  })
  judge('Node 参考实现', lines.join('\n') + `\nACCEPTED ${state.patch}`)
}

// 2. 安卓 ModuleVerifier（JVM）
{
  const cls = join(W, 'jcls')
  mkdirSync(cls)
  const jc = spawnSync('javac', ['-nowarn', '-encoding', 'UTF-8', '-cp', join(W, 'kit', 'android', 'slb-kit.jar'), '-d', cls, join(FX, 'ModTest.java')], { encoding: 'utf8' })
  if (jc.error) console.log('- 跳过安卓 ModuleVerifier（本机没有 JDK）')
  else {
  const st = join(W, 'jstate')
  mkdirSync(st)
  const jr = spawnSync('java', ['-cp', `${cls}:${join(W, 'kit', 'android', 'slb-kit.jar')}`, 'ModTest', st, BUNDLE, C], { encoding: 'utf8' })
  check('安卓 ModuleVerifier 编译', jc.status === 0, jc.stderr.slice(-200))
  judge('安卓 ModuleVerifier（JVM）', jr.stdout + jr.stderr)
  }
}

// 3. iOS SLBModuleVerifier（模拟器）
{
  const sim = process.platform === 'darwin' ? (/\(([0-9A-F-]{36})\) \(Booted\)/.exec(spawnSync('xcrun', ['simctl', 'list', 'devices', 'booted'], { encoding: 'utf8' }).stdout || '') || [])[1] : null
  if (!sim) console.log('- 跳过 iOS（没有已启动的模拟器）')
  else {
    const app = join(W, 'ModTest.app')
    mkdirSync(app)
    const sdk = execFileSync('xcrun', ['--sdk', 'iphonesimulator', '--show-sdk-path'], { encoding: 'utf8' }).trim()
    const arch = process.arch === 'arm64' ? 'arm64' : 'x86_64'
    const k = join(W, 'kit', 'ios')
    const cc = spawnSync('xcrun', ['clang', '-fobjc-arc', '-Wall', '-isysroot', sdk, '-target', `${arch}-apple-ios15.0-simulator`, '-I', k, join(FX, 'main.m'), join(k, 'SLBModuleVerifier.m'), '-framework', 'UIKit', '-framework', 'Security', '-framework', 'Foundation', '-o', join(app, 'ModTest')], { encoding: 'utf8' })
    check('iOS SLBModuleVerifier 编译（ARC，iOS 15+）', cc.status === 0 && !/warning/.test(cc.stderr), cc.stderr.slice(-300))
    copyFileSync(join(FX, 'Info.plist'), join(app, 'Info.plist'))
    for (const f of ['cases.txt', ...new Set(CASES.flatMap((c) => [c[1], c[2]]))]) copyFileSync(join(C, f), join(app, f))
    execFileSync('codesign', ['-s', '-', '-f', app], { stdio: 'ignore' })
    spawnSync('xcrun', ['simctl', 'uninstall', sim, BUNDLE])
    spawnSync('xcrun', ['simctl', 'keychain', sim, 'reset']) // 钥匙串卸载后仍保留，清掉上次测试的版本记录
    execFileSync('xcrun', ['simctl', 'install', sim, app])
    const run = spawnSync('xcrun', ['simctl', 'launch', '--console-pty', sim, BUNDLE], { encoding: 'utf8', timeout: 60000 })
    judge('iOS SLBModuleVerifier（模拟器）', run.stdout)
    // 防回滚状态持久：重新启动后 v1 / v2 仍被拒绝
    writeFileSync(join(app, 'cases.txt'), 'rollback_after_restart v2.js v2.sig\n')
    execFileSync('codesign', ['-s', '-', '-f', app], { stdio: 'ignore' })
    execFileSync('xcrun', ['simctl', 'install', sim, app])
    const run2 = spawnSync('xcrun', ['simctl', 'launch', '--console-pty', sim, BUNDLE], { encoding: 'utf8', timeout: 60000 })
    check('iOS：重启 App 后已接受版本保持（回滚仍被拒绝）', /CASE rollback_after_restart 6/.test(run2.stdout) && /ACCEPTED 3/.test(run2.stdout), run2.stdout.replace(/\s+/g, ' ').slice(0, 120))
    spawnSync('xcrun', ['simctl', 'uninstall', sim, BUNDLE])
  }
}

console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
