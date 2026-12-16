// Android Studio 插件回归（android-plugin/studio/）：用 Android Studio 自带 JDK 编译 → 装进隔离的 Android Studio 实例（配置 / 插件 / 日志都在临时目录，
//   不碰本机 Android Studio 设置）→ 无界面自检 `studio slbshield-selftest`（菜单注册、自带引擎、接入、设置页默认值 / 修改 / 写入 / 回读 / 校验、移除）
//   → 日志里插件已加载、没有本插件引起的 SEVERE → 由插件接入的工程真实 assembleRelease 得到加固版
// 用法：node test/android-studio-plugin.mjs [Android Studio 安装目录（默认 /Applications/Android Studio.app/Contents）]
import { spawnSync } from 'child_process'
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'fs'
import { tmpdir, homedir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const D = process.argv[2] || '/Applications/Android Studio.app/Contents'
const BIN = join(D, 'MacOS', 'studio')
if (!existsSync(BIN)) {
  console.log('- 跳过（没有 Android Studio）')
  process.exit(0)
}
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const SDIR = join(SHIELD, 'android-plugin', 'studio')
const b = spawnSync('sh', [join(SDIR, 'build.sh'), D], { encoding: 'utf8', timeout: 600000 })
const zip = existsSync(join(SDIR, 'out')) ? readdirSync(join(SDIR, 'out')).find((f) => /^SLB-Shield-AndroidStudio.*\.zip$/.test(f)) : null
check('用 Android Studio 自带 JDK + 平台 jar 编译插件，生成完整安装包（自带引擎、使用引导）', b.status === 0 && !!zip, (b.stderr || '').trim().slice(0, 300))
if (!zip) process.exit(1)

const T = mkdtempSync(join(tmpdir(), 'shield-studio-'))
mkdirSync(join(T, 'plugins'))
spawnSync('unzip', ['-q', join(SDIR, 'out', zip), '-d', join(T, 'plugins')])
writeFileSync(join(T, 'idea.properties'), ['config', 'system', 'plugins', 'log'].map((k) => `idea.${k}.path=${join(T, k)}`).join('\n') + '\n')
const P = join(T, 'proj')
cpSync(join(HERE, 'fixtures', 'android-gradle'), P, { recursive: true })
const SDK = process.env.ANDROID_HOME || '/opt/homebrew/share/android-commandlinetools'
writeFileSync(join(P, 'local.properties'), `sdk.dir=${SDK}\n`)
spawnSync('keytool', ['-genkeypair', '-keystore', join(P, 'app', 'demo.jks'), '-storepass', 'demopass', '-keypass', 'demopass', '-alias', 'demo', '-keyalg', 'RSA', '-keysize', '2048', '-validity', '3650', '-dname', 'CN=Demo'])
const orig = readFileSync(join(P, 'app', 'build.gradle'), 'utf8')
const env = { ...process.env, STUDIO_PROPERTIES: join(T, 'idea.properties') }
const st = spawnSync(BIN, ['slbshield-selftest', P], { cwd: tmpdir(), encoding: 'utf8', timeout: 600000, env })
const lines = (st.stdout || '').split('\n').filter((l) => /^\[selftest\] [✔✖]/.test(l))
for (const l of lines) console.log('   ' + l.replace('[selftest] ', ''))
check(`Android Studio 内自检（${lines.length} 项）全部通过`, st.status === 0 && lines.length >= 12 && !lines.some((l) => l.includes('✖')), `退出码 ${st.status}`)
const log = existsSync(join(T, 'log', 'idea.log')) ? readFileSync(join(T, 'log', 'idea.log'), 'utf8') : ''
check('Android Studio 加载插件「SLB-Shield 加固」', /Loaded custom plugins: SLB-Shield 加固/.test(log))
const severe = log.split('\n').filter((l) => /SEVERE|ERROR/.test(l) && /slbshield|omnishield|SLB-Shield/i.test(l))
check('日志里没有本插件引起的错误（含「界面线程上同步执行进程」）', severe.length === 0 && !/Synchronous execution on EDT: .*install\.mjs/.test(log), severe[0]?.slice(0, 200) || '')
check('移除后 app/build.gradle 与接入前逐字节一致', readFileSync(join(P, 'app', 'build.gradle'), 'utf8') === orig)

// 用插件接入（保留接入状态）→ 真实 Gradle 构建（先清掉上一轮留下的配置：移除时配置是保留的，自检要从默认值开始）
rmSync(join(P, 'slbshield'), { recursive: true, force: true })
const st2 = spawnSync(BIN, ['slbshield-selftest', P], { cwd: tmpdir(), encoding: 'utf8', timeout: 600000, env: { ...env, SLBSHIELD_SELFTEST_KEEP: '1' } })
const GRADLE = process.env.GRADLE || [join(homedir(), '.slb-shield/tools/gradle-8.11.1/bin/gradle')].find(existsSync) || 'gradle'
const g = spawnSync(GRADLE, ['-p', P, '--console=plain', 'assembleRelease'], { encoding: 'utf8', timeout: 1200000 })
const out = (g.stdout || '') + (g.stderr || '')
const apk = join(P, 'app/build/outputs/apk/release/app-release.apk')
let dex = ''
if (existsSync(apk)) {
  const x = join(T, 'x')
  spawnSync('unzip', ['-q', '-o', apk, '*.dex', '-d', x])
  dex = readdirSync(x).map((f) => readFileSync(join(x, f)).toString('latin1')).join('')
}
check('插件接入的工程：assembleRelease 得到加固版（用插件设置页保存的策略，业务类不再明文）', st2.status === 0 && g.status === 0 && /\[SLB-Shield\] 加固完成/.test(out) && !!dex && !dex.includes('Lcom/example/gradledemo/MainActivity;'),
  g.status === 0 ? `自检退出码 ${st2.status}` : out.split('\n').filter((l) => /SLB-Shield|error|FAIL/i.test(l)).slice(-3).join(' | '))
rmSync(T, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
