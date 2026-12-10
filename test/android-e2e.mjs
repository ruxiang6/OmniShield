// 安卓加固端到端测试（需要一台已连接的设备或模拟器，默认取 ANDROID_SERIAL）：
//   构建演示 APK → 加固 → 安装运行（业务界面必须出现）→ 攻击者证书重签名（业务代码不得运行、出现安全提示）
// 用法：ANDROID_SERIAL=emulator-5610 node test/android-e2e.mjs [额外 APK 路径 包名/启动界面 ...]
import { execFileSync, spawnSync } from 'child_process'
import { existsSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const serial = process.env.ANDROID_SERIAL
if (!serial) {
  console.error('请设置 ANDROID_SERIAL（adb devices 里的设备名）。注意不要用正在做其他自动化任务的设备。')
  process.exit(2)
}
const adb = (...a) => spawnSync('adb', ['-s', serial, ...a], { encoding: 'utf8' }).stdout || ''
// 磁盘 / 内存映射类检查要读 /proc/<pid>/maps 与应用数据目录：userdebug 模拟器上切到 root adbd（真机 / user 版本会失败，相关项按无 root 处理）
if (!/uid=0/.test(adb('shell', 'id'))) {
  spawnSync('adb', ['-s', serial, 'root'], { encoding: 'utf8' })
  spawnSync('adb', ['-s', serial, 'wait-for-device'], { encoding: 'utf8' })
}
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
const { androidTools } = await import('../platforms/android/apk.mjs')
const t = androidTools()
const apksigner = t.apksigner
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))

// Android 6 及以下：uiautomator 不能 dump 到 /dev/tty，pidof 会列出所有进程——兜底
const dumpUi = () => {
  const d = adb('exec-out', 'uiautomator', 'dump', '/dev/tty')
  if (d.includes('<hierarchy')) return d
  adb('shell', 'uiautomator', 'dump', '/sdcard/shield-ui.xml')
  return adb('shell', 'cat', '/sdcard/shield-ui.xml')
}
const pidOf = (pkg) => {
  const p = adb('shell', 'pidof', pkg).trim()
  if (/^\d+$/.test(p)) return p
  const line = (adb('shell', 'ps', '-A') + adb('shell', 'ps')).split('\n').find((l) => l.trim().split(/\s+/).pop() === pkg)
  return line ? line.trim().split(/\s+/)[1] : ''
}

function launch(pkg, activity) {
  adb('shell', 'am', 'force-stop', pkg)
  // 旧系统上前一个变体的「已停止运行」弹窗会一直留着、挡住界面检查：先关掉
  for (let i = 0; i < 3 && /has stopped|已停止|keeps stopping/.test(dumpUi()); i++) adb('shell', 'input', 'keyevent', 'KEYCODE_BACK')
  adb('logcat', '-c')
  adb('shell', 'am', 'start', '-n', `${pkg}/${activity}`)
  sleep(7000)
  const log = adb('logcat', '-d')
  const top = adb('shell', 'dumpsys', 'activity', 'activities').split('\n').find((l) => /mResumedActivity|topResumedActivity/.test(l)) || ''
  const ui = dumpUi()
  const dialog = adb('shell', 'dumpsys', 'window', 'windows').includes('AlertDialog') || /Security Notice|安全提示/.test(ui)
  const alive = pidOf(pkg).length > 0
  return { log, ui, top, alive, died: (log.match(new RegExp(`Process ${pkg.replace(/\./g, '\\.')} .*died`, 'g')) || []).length, dialog }
}

function install(apk, pkg) {
  adb('uninstall', pkg)
  return /Success/.test(adb('install', '-r', apk))
}

const atk = join(tmpdir(), 'shield-attacker.jks')
if (!existsSync(atk)) execFileSync(t.keytool, ['-genkeypair', '-keystore', atk, '-storepass', 'attack1', '-keypass', 'attack1', '-alias', 'a', '-keyalg', 'RSA', '-keysize', '2048', '-validity', '100', '-dname', 'CN=Attacker'])
function resign(src, out) {
  execFileSync(apksigner, ['sign', '--ks', atk, '--ks-pass', 'pass:attack1', '--out', out, src])
  rmSync(out + '.idsig', { force: true })
}

// 1. 演示应用
execFileSync('bash', [join(HERE, 'fixtures', 'android-demo', 'build.sh')], { stdio: 'ignore' })
const cases = [[join(HERE, 'fixtures', 'android-demo', 'build', 'demo.apk'), 'com.example.shielddemo', '.MainActivity', (r) => r.ui.includes('SHIELD_DEMO_OK') && r.ui.includes('native=4242')]]
// 2. 额外样本：路径 包名/启动界面
for (let i = 2; i + 1 < process.argv.length; i += 2) {
  const [pkg, act] = process.argv[i + 1].split('/')
  // Android 13+ 首次启动常见系统权限弹窗（通知权限）占前台：进程存活且前台是应用或权限弹窗即算正常
  cases.push([process.argv[i], pkg, act, (r) => r.died === 0 && r.alive && (r.top.includes(pkg) || r.top.includes('permissioncontroller'))])
}

// 代码虚拟化自检的期望值：同一份 Calc 在本机 JVM 上跑出来的结果
const calcOut = join(tmpdir(), 'shield-e2e-calc')
execFileSync(t.javac, ['-nowarn', '-encoding', 'UTF-8', '-d', calcOut, join(HERE, 'fixtures', 'android-demo', 'src', 'com', 'example', 'shielddemo', 'Calc.java')])
const vmJvm = execFileSync(t.java, ['-Dfile.encoding=UTF-8', '-cp', calcOut, 'com.example.shielddemo.Calc'], { encoding: 'utf8' }).trim()
// 期望值以「原版 App 在同一台设备上的输出」为准（系统自身差异，如 Android 6 的 Float.toString 与 JVM 不同）；取不到再用 JVM
let vmExpect = vmJvm
{
  install(join(HERE, 'fixtures', 'android-demo', 'build', 'demo.apk'), 'com.example.shielddemo')
  const o = (launch('com.example.shielddemo', '.MainActivity').ui.match(/ vm=([^"]*)/) || [])[1]
  if (o) vmExpect = o
  if (o && vmExpect !== vmJvm) console.log('  （本机系统输出与 JVM 有差异，按原版在设备上的输出比对）')
}
const vmPol = join(tmpdir(), 'shield-e2e-vmp.json')
writeFileSync(vmPol, JSON.stringify({ android: { vmp: { include: ['com.example.shielddemo.Calc'] } } }))

for (const [apk, pkg, act, okFn] of cases) {
  const out = join(tmpdir(), `shield-e2e-${pkg}.apk`)
  const res = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', apk, '--out', out, ...(pkg === 'com.example.shielddemo' ? ['--policy', vmPol] : [])], { encoding: 'utf8' })
  check(`${pkg}：加固`, res.status === 0, res.status ? res.stdout.split('\n').filter((l) => l.includes('✖')).join(' ') : '')
  if (res.status) continue
  check(`${pkg}：安装`, install(out, pkg))
  let r = launch(pkg, act)
  check(`${pkg}：加固版正常运行`, okFn(r) && r.died === 0, `退出 ${r.died} 次，进程${r.alive ? '存活' : '不在'}，前台 ${(r.top.match(/\S+\/\S+/) || [''])[0]}`)
  if (pkg === 'com.example.shielddemo') {
    const vmN = (res.stdout.match(/代码虚拟化：(\d+) 个方法/) || [])[1]
    check(`${pkg}：代码虚拟化后结果与原版逐字一致（${vmN || 0} 个方法）`, +vmN >= 10 && r.ui.includes('vm=' + vmExpect), (r.ui.match(/vm=[^"]*/) || [''])[0].slice(0, 160))
    // Java2C：同一个 Calc 改为编译成原生代码，结果仍须与 JVM 逐字一致
    {
      const jp = join(tmpdir(), 'shield-e2e-j2c.json')
      writeFileSync(jp, JSON.stringify({ android: { java2c: { include: ['com.example.shielddemo.Calc'] } } }))
      const jo = out.replace(/\.apk$/, '-j2c.apk')
      const jr = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', apk, '--out', jo, '--policy', jp], { encoding: 'utf8' })
      const jn = (jr.stdout.match(/Java2C：(\d+) 个方法/) || [])[1]
      adb('uninstall', pkg)
      install(jo, pkg)
      const rj = launch(pkg, act)
      check(`${pkg}：Java2C 后结果与原版逐字一致（${jn || 0} 个方法编成原生代码）`, +jn >= 10 && rj.ui.includes('vm=' + vmExpect), (rj.ui.match(/vm=[^"]*/) || [''])[0].slice(0, 80))
      rmSync(jo, { force: true })
      // 控制流平坦化（BK-007）：全部业务方法平坦化后，ART 校验通过、结果仍与 JVM 逐字一致
      const cp = join(tmpdir(), 'shield-e2e-cff.json')
      writeFileSync(cp, JSON.stringify({ android: { cff: { enabled: true } } }))
      const co = out.replace(/\.apk$/, '-cff.apk')
      const cr = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', apk, '--out', co, '--policy', cp], { encoding: 'utf8' })
      const cn = (cr.stdout.match(/控制流平坦化：(\d+) 个方法/) || [])[1]
      adb('uninstall', pkg)
      adb('logcat', '-c')
      install(co, pkg)
      const rc = launch(pkg, act)
      const verr = /VerifyError|Rejecting|failed to verify/i.test(adb('logcat', '-d'))
      check(`${pkg}：控制流平坦化后 ART 校验通过、结果与原版逐字一致（${cn || 0} 个方法）`, +cn >= 5 && !verr && rc.ui.includes(' vm=' + vmExpect), (rc.ui.match(/ vm=[^"]*/) || [''])[0].slice(0, 80) + (verr ? ' VerifyError' : ''))
      rmSync(co, { force: true })
      // SO 虚拟化（BK-012，arm64）：libsotest.so 全部函数（含静态链接的 libc++）翻译成虚拟指令，结果须与原版逐字一致
      if (/arm64/.test(adb('shell', 'getprop', 'ro.product.cpu.abi'))) {
        adb('uninstall', pkg)
        install(apk, pkg)
        const ro = launch(pkg, act)
        const sp = join(tmpdir(), 'shield-e2e-sovm.json')
        writeFileSync(sp, JSON.stringify({ android: { soVmp: { include: ['libsotest.so#*'], maxFunctions: 100000 } } }))
        const so2 = out.replace(/\.apk$/, '-sovm.apk')
        const sr = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', apk, '--out', so2, '--policy', sp], { encoding: 'utf8' })
        const sn = (sr.stdout.match(/SO 虚拟化（BK-012）：\S+ 中 (\d+) 个函数/) || [])[1]
        adb('uninstall', pkg)
        install(so2, pkg)
        const rs = launch(pkg, act)
        const want = (ro.ui.match(/sovm=[^ "]*/) || [''])[0]
        const got = (rs.ui.match(/sovm=[^ "]*/) || [''])[0]
        check(`${pkg}：SO 虚拟化后结果与原版逐字一致（${sn || 0} 个函数，含 libc++）`, +sn >= 100 && want.length > 20 && got === want && rs.ui.includes('so=SO_OK b567fa60 len=24'), got.slice(0, 100))
        rmSync(so2, { force: true })
      }
      adb('uninstall', pkg)
      install(out, pkg)
      r = launch(pkg, act)
    }
    check(`${pkg}：SO 代码加壳后 NDK 库（C++ 静态初始化 / libc++ / JNI）运行结果不变`, !/so=ERR/.test(r.ui) && (!/so=/.test(r.ui) || /so=SO_OK b567fa60 len=24/.test(r.ui)) && /SO 代码加壳/.test(res.stdout), (r.ui.match(/so=[^"]*?len=\d+/) || ['(无 NDK 库)'])[0])
    check(`${pkg}：本地数据加密后业务读写正常`, r.ui.includes('sp=TOKEN-SECRET-123/1/new/3'), (r.ui.match(/sp=[^"]*/) || [''])[0])
    const soLeft = adb('shell', `ls /data/data/${pkg}/ | grep app_s | while read d; do ls /data/data/${pkg}/$d; done`).trim()
    const pid = pidOf(pkg)
    const soMapped = (adb('shell', `cat /proc/${pid}/maps`).match(/app_s\w+\/libshielddemo\.so[^\n]*/) || [''])[0]
    check(`${pkg}：SO 加载后磁盘上不留解密文件（落地即删）`, r.ui.includes('native=4242') && !soLeft && /\(deleted\)/.test(soMapped), `磁盘[${soLeft}] 映射[${soMapped.trim()}]`)
    check(`${pkg}：数据库透明加密后读写正常`, /db=1:SQL-SECRET-ROW- wal=1/.test(r.ui), (r.ui.match(/db=[^ ]* wal=\d+/) || [''])[0])
    // 升级场景：先装未加固的原版写下明文，再覆盖安装加固版 —— 旧数据照常读出，磁盘上转成密文
    adb('uninstall', pkg)
    adb('install', apk)
    launch(pkg, act)
    const plain = adb('shell', 'cat', `/data/data/${pkg}/shared_prefs/bank.xml`)
    if (/TOKEN-SECRET-123/.test(plain)) {
      adb('install', '-r', out)
      const up = launch(pkg, act)
      const after = adb('shell', 'cat', `/data/data/${pkg}/shared_prefs/bank.xml`)
      check(`${pkg}：从明文版本升级，旧数据可读、计数延续`, up.ui.includes('sp=TOKEN-SECRET-123/2/L-plain/3'), (up.ui.match(/sp=[^"]*/) || [''])[0])
      check(`${pkg}：数据库（回滚日志 + WAL）升级后旧记录可读、继续写入`, /db=2:SQL-SECRET-ROW- wal=2/.test(up.ui), (up.ui.match(/db=[^ ]* wal=\d+/) || [''])[0])
      const dbDisk = spawnSync('adb', ['-s', serial, 'shell', `cat /data/data/${pkg}/databases/bank.db /data/data/${pkg}/databases/wal.db /data/data/${pkg}/databases/wal.db-wal`], { encoding: 'latin1', maxBuffer: 64 << 20 }).stdout || ''
      check(`${pkg}：数据库文件落盘为密文（无 SQLite 文件头、无明文记录）`, dbDisk.length > 1000 && !/SQL-SECRET|WAL-SECRET|SQLite format 3|CREATE TABLE/.test(dbDisk), `${dbDisk.length} 字节`)
      check(`${pkg}：升级后配置文件里没有明文键名和值`, !/TOKEN-SECRET|legacy|"count"|"token"/.test(after) && /_e[\w-]{27}/.test(after), after.replace(/\s+/g, ' ').slice(0, 120))
    } else console.log('  （设备无 root，跳过磁盘明文检查）')
  }
  if (pkg === 'com.example.shielddemo') {
    // 虚拟定位：默认策略只上报（界面照常），策略改为 exit 后读到模拟位置即退出
    check(`${pkg}：读取经纬度正常（默认上报不打断业务；含高德 / 百度定位对象）`, r.ui.includes('loc=39.9042,116.4074') && r.ui.includes('bd=31.2304,121.4737'), (r.ui.match(/loc=[^ "]*|bd=[^ "]*/g) || []).join(' '))
    const pol = join(tmpdir(), 'shield-e2e-mock.json')
    writeFileSync(pol, JSON.stringify({ android: { detections: { mockLocation: { action: 'exit' } } } }))
    const mo = out.replace(/\.apk$/, '-mock.apk')
    const rm = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', apk, '--out', mo, '--policy', pol], { encoding: 'utf8' })
    adb('uninstall', pkg)
    install(mo, pkg)
    const rr = launch(pkg, act)
    if (+adb('shell', 'getprop', 'ro.build.version.sdk').trim() >= 31) check(`${pkg}：虚拟定位策略设为退出时，经高德定位对象读到模拟位置即退出（Android 12+）`, rm.status === 0 && !rr.alive && !rr.ui.includes('loc='), `进程${rr.alive ? '存活' : '已退出'}`)
    else console.log('  （Android 12 以下无法构造模拟位置，跳过虚拟定位退出检查）')
    rmSync(mo, { force: true })
    adb('uninstall', pkg)
    install(out, pkg)
  }
  if (pkg === 'com.example.shielddemo') {
    // 多渠道：渠道号写进签名块，装上后照常运行（证书读取、全文件完整性都不受影响）
    const { makeChannels, readChannel } = await import('../platforms/android/channel.mjs')
    const [c] = makeChannels(out, ['huawei'], out.replace(/\.apk$/, '-{channel}.apk'))
    adb('uninstall', pkg)
    check(`${pkg}：渠道包签名有效、可安装`, install(c.file, pkg) && readChannel(readFileSync(c.file)).channel === 'huawei')
    const rc = launch(pkg, act)
    check(`${pkg}：渠道包正常运行（无完整性误报）`, okFn(rc) && rc.alive && rc.died === 0, `进程${rc.alive ? '存活' : '不在'}`)
    rmSync(c.file, { force: true })
  }
  if (pkg === 'com.example.shielddemo') check(`${pkg}：业务日志已删除（界面有内容，logcat 里没有 Log.i 输出）`, r.ui.includes('SHIELD_DEMO_OK') && !r.log.includes('SHIELD_DEMO_OK') && !r.log.includes('APP_ONCREATE'))
  if (pkg === 'com.example.shielddemo') {
    // 用原证书重签、只改包内文件（绕过签名绑定的情形）：加入一个文件 / 改一个资源文件，完整性校验必须触发
    const { testKeystore } = await import('../platforms/android/apk.mjs')
    const k = testKeystore(t)
    const W = join(tmpdir(), 'shield-e2e-tamper')
    rmSync(W, { recursive: true, force: true })
    execFileSync('mkdir', ['-p', join(W, 'assets')])
    for (const mode of ['added', 'changed']) {
      const tz = join(W, `${mode}.zip`)
      execFileSync('cp', [out, tz])
      if (mode === 'added') {
        execFileSync('bash', ['-c', 'echo injected > assets/evil.dex'], { cwd: W })
        execFileSync('zip', ['-q', tz, 'assets/evil.dex'], { cwd: W })
      } else {
        const victim = execFileSync('unzip', ['-Z1', tz], { encoding: 'utf8' }).split('\n').find((n) => /^(res\/.+\.(png|xml)|lib\/.+\.so)$/.test(n))
        execFileSync('unzip', ['-q', '-o', tz, victim, '-d', W])
        execFileSync('bash', ['-c', `printf '\\0' >> "${victim}"`], { cwd: W })
        execFileSync('zip', ['-q', tz, victim], { cwd: W })
      }
      execFileSync('zip', ['-q', '-d', tz, 'META-INF/*'], { cwd: W, stdio: 'ignore' })
      const al = join(W, `${mode}-al.apk`)
      const sg = join(W, `${mode}.apk`)
      execFileSync(t.zipalign, ['-p', '-f', '4', tz, al])
      execFileSync(apksigner, ['sign', '--ks', k.ks, '--ks-pass', `pass:${k.storePass}`, '--ks-key-alias', k.alias, '--key-pass', `pass:${k.keyPass}`, '--out', sg, al])
      install(sg, pkg)
      const rr = launch(pkg, act)
      check(`${pkg}：原证书重签但${mode === 'added' ? '加入了文件' : '改了资源 / SO 文件'}，完整性校验触发（退出 / 提示）`, !rr.alive || rr.dialog, `进程${rr.alive ? '存活' : '已退出'}，提示框${rr.dialog ? '有' : '无'}`)
    }
    rmSync(W, { recursive: true, force: true })
  }
  const bad = out.replace(/\.apk$/, '-resigned.apk')
  resign(out, bad)
  install(bad, pkg)
  r = launch(pkg, act)
  const ran = pkg === 'com.example.shielddemo' ? r.ui.includes('SHIELD_DEMO_OK') : false
  check(`${pkg}：二次打包版不运行业务代码、不闪退循环`, !ran && r.died <= 1, `退出 ${r.died} 次`)
  adb('uninstall', pkg)
}
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
