// 安卓 SDK（AAR / JAR）加固测试：
//   静态：加固 jar / aar、内部类改名、敏感字符串搜不到、公开常量保留、宿主 App 能用加固版 SDK 编译
//   设备（设置 ANDROID_SERIAL 时）：同一个宿主 App 分别用原版 / 加固版 SDK 编译运行，界面结果必须一致、SDK 日志不再输出；
//         再对宿主 APK 整包加固（SDK 加固 + 安装包加固叠加），结果仍一致
import { execFileSync, spawnSync } from 'child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const F = join(HERE, 'fixtures', 'android-sdk')
const T = mkdtempSync(join(tmpdir(), 'shield-sdk-test-'))
const serial = process.env.ANDROID_SERIAL
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
const shield = (...a) => spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), ...a], { encoding: 'utf8' })

execFileSync('bash', [join(F, 'build.sh')], { stdio: 'ignore' })
for (const ext of ['jar', 'aar']) {
  const r = shield('harden', join(F, 'build', `paysdk.${ext}`), '--out', join(T, `paysdk-shield.${ext}`))
  check(`${ext.toUpperCase()}：加固成功（公开 API 逐条一致、d8 复检通过）`, r.status === 0, r.status ? r.stdout.split('\n').filter((l) => /✖|跳过/.test(l)).join(' ') : '')
}
const x = join(T, 'x')
execFileSync('unzip', ['-q', '-o', join(T, 'paysdk-shield.jar'), '-d', x])
const names = execFileSync('unzip', ['-Z1', join(T, 'paysdk-shield.jar')], { encoding: 'utf8' })
check('内部类改名、公开类保留', !names.includes('internal/Hex.class') && names.includes('paysdk/PaySdk.class') && names.includes('internal/Signer.class'))
const all = execFileSync('bash', ['-c', `cat $(find "${x}" -name '*.class')`], { maxBuffer: 64 << 20 }).toString('latin1')
check('敏感字符串（盐值、接口地址、日志文案）搜不到', !/sdk-secret-salt|pay-api\.bank|init merchant|0123456789abcdef/.test(all))
check('公开常量 VERSION 保留（宿主编译时会内联它）', all.includes('2.1.0'))
const aarList = execFileSync('unzip', ['-Z1', join(T, 'paysdk-shield.aar')], { encoding: 'utf8' })
check('AAR 结构保留（清单、R.txt、consumer 规则）', ['classes.jar', 'AndroidManifest.xml', 'R.txt', 'proguard.txt'].every((n) => aarList.split('\n').includes(n)))


// SDK 代码虚拟化 / Java2C（BK-035）：AAR 内全部方法虚拟化（其中一部分转 Java2C）
const vpol = join(T, 'vmp.json')
writeFileSync(vpol, JSON.stringify({ android: { sdk: { vmp: { include: ['com.example.*'] }, java2c: { include: ['com.example.paysdk.internal.Calc#tries', 'com.example.paysdk.internal.Calc#nested', 'com.example.paysdk.internal.Calc#mix', 'com.example.paysdk.internal.Signer#*'] } } } }))
const vaar = join(T, 'paysdk-vmp.aar')
const rv = shield('harden', join(F, 'build', 'paysdk.aar'), '--out', vaar, '--policy', vpol)
const vm = /SDK 代码虚拟化：(\d+) 个方法/.exec(rv.stdout)
const jc = /SDK Java2C：(\d+) 个方法/.exec(rv.stdout)
check('AAR 代码虚拟化：含 try/catch、synchronized 在内的方法全部虚拟化，部分转 Java2C', rv.status === 0 && vm && jc && +vm[1] + +jc[1] >= 25 && !/未虚拟化/.test(rv.stdout), (vm?.[0] || '') + ' ' + (jc?.[0] || '') + ' ' + (rv.stdout.match(/未虚拟化[^\n]*/g) || []).join(' '))
const vlist = execFileSync('unzip', ['-Z1', vaar], { encoding: 'utf8' }).split('\n')
check('AAR 带上 4 个 ABI 的原生解释器，consumer 规则保留入口', ['arm64-v8a', 'armeabi-v7a', 'x86_64', 'x86'].every((a) => vlist.some((l) => l.startsWith(`jni/${a}/lib`))) && /-keep class \S+\.V \{ \*; \}/.test(execFileSync('unzip', ['-p', vaar, 'proguard.txt'], { encoding: 'utf8' })))
const vx = join(T, 'vx')
execFileSync('unzip', ['-q', '-o', vaar, 'classes.jar', '-d', vx])
const dis = execFileSync('javap', ['-c', '-p', '-cp', join(vx, 'classes.jar'), 'com.example.paysdk.internal.Calc'], { encoding: 'utf8' })
check('虚拟化后 class 里没有原方法字节码（只剩调用桩）', !/idiv|lookupswitch|tableswitch|monitorenter|athrow/.test(dis) && /invokestatic\s+#\d+\s+\/\/ Method \w+\/V\.i:/.test(dis))

const orig = join(T, 'host-orig.apk')
const hard = join(T, 'host-shield.apk')
let built = true
try {
  execFileSync('bash', [join(F, 'build.sh'), 'host', join(F, 'build', 'paysdk.jar'), orig], { stdio: 'ignore' })
  execFileSync('bash', [join(F, 'build.sh'), 'host', join(T, 'paysdk-shield.jar'), hard], { stdio: 'ignore' })
} catch {
  built = false
}
check('宿主 App 用加固版 SDK 编译通过（不用改一行代码）', built)

if (serial && built) {
  const adb = (...a) => spawnSync('adb', ['-s', serial, ...a], { encoding: 'utf8' }).stdout || ''
  const P = 'com.example.sdkhost'
  const run = (apk) => {
    adb('uninstall', P)
    adb('install', apk)
    adb('logcat', '-c')
    adb('shell', 'am', 'start', '-n', `${P}/.MainActivity`)
    // 界面渲染完才读：连续两次读到相同的结果才采用（Android 10 模拟器首次启动较慢）
    let ui = ''
    let prev = null
    for (let i = 0; i < 12; i++) {
      sleep(i ? 1500 : 4000)
      ui = (adb('exec-out', 'uiautomator', 'dump', '/dev/tty').match(/SDK_HOST_OK[^"]*/) || [''])[0]
      if (ui && ui === prev) break
      prev = ui
    }
    const logs = (adb('logcat', '-d').match(/PaySdk|init merchant|signed ORD/g) || []).length
    return { ui, logs }
  }
  const a = run(orig)
  const b = run(hard)
  check('设备：加固版 SDK 运行结果与原版一致', a.ui.startsWith('SDK_HOST_OK') && a.ui === b.ui, b.ui.slice(0, 100))
  check('设备：SDK 日志不再输出', a.logs > 0 && b.logs === 0, `原版 ${a.logs} 条 / 加固版 ${b.logs} 条`)
  const both = join(T, 'host-both.apk')
  const r = shield('harden', hard, '--out', both)
  const c = r.status === 0 ? run(both) : { ui: 'HARDEN_FAIL' }
  check('设备：SDK 加固 + 宿主整包加固叠加后结果仍一致', c.ui === a.ui, c.ui.slice(0, 100))
  // SDK 防第三方调用：授权给本宿主 → 正常；授权给别的包 → 宿主用不了（SecurityException）
  for (const [who, pkgs] of [['本宿主', ['com.example.sdkhost']], ['其他包', ['com.other.bank']]]) {
    const pol = join(T, `bind-${pkgs[0]}.json`)
    writeFileSync(pol, JSON.stringify({ android: { sdk: { allowedPackages: pkgs } } }))
    const sj = join(T, `paysdk-bind-${pkgs[0]}.jar`)
    const hb = join(T, `host-bind-${pkgs[0]}.apk`)
    const rb = shield('harden', join(F, 'build', 'paysdk.jar'), '--out', sj, '--policy', pol)
    let okb = rb.status === 0
    try {
      execFileSync('bash', [join(F, 'build.sh'), 'host', sj, hb], { stdio: 'ignore' })
    } catch {
      okb = false
    }
    const x = okb ? run(hb) : { ui: 'BUILD_FAIL' }
    const sec = /SecurityException: SDK not licensed/.test(adb('logcat', '-d'))
    if (who === '本宿主') check('设备：SDK 授权给本宿主时正常运行、结果一致', okb && x.ui === a.ui, x.ui.slice(0, 80))
    else check('设备：SDK 授权给其他包时，本宿主无法使用（SecurityException）', okb && x.ui !== a.ui && sec, `界面「${x.ui.slice(0, 40)}」异常 ${sec}`)
  }
  // 代码虚拟化版 AAR（原生解释器随 jni/ 进宿主）：结果须与原版逐字一致
  const ho = join(T, 'host-aar-orig.apk')
  const hv = join(T, 'host-aar-vmp.apk')
  let okv = true
  try {
    execFileSync('bash', [join(F, 'build.sh'), 'hostaar', join(F, 'build', 'paysdk.aar'), ho], { stdio: 'ignore' })
    execFileSync('bash', [join(F, 'build.sh'), 'hostaar', vaar, hv], { stdio: 'ignore' })
  } catch {
    okv = false
  }
  const vo = okv ? run(ho) : { ui: 'BUILD_FAIL' }
  const vv = okv ? run(hv) : { ui: 'BUILD_FAIL' }
  if (vo.ui !== vv.ui) writeFileSync(join(tmpdir(), 'sdk-vmp-diff.txt'), `原版：${vo.ui}\n加固：${vv.ui}\n`)
  check('设备：SDK 代码虚拟化 + Java2C 后运行结果与原版逐字一致（含异常处理、同步块）', vo.ui.includes('calc=') && vo.ui === vv.ui, vv.ui.slice(-120))
  adb('uninstall', P)
} else if (!serial) console.log('  （未设置 ANDROID_SERIAL，跳过设备运行比对）')

rmSync(T, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
