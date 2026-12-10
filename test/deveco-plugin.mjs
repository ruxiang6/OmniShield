// DevEco Studio 插件回归（H-05）：用 DevEco 自带 JDK 编译插件 → 装进隔离的 DevEco 实例（配置 / 插件 / 日志都在临时目录，不碰本机 DevEco 设置）
//   → 无界面命令 `devecostudio omnishield` 在 DevEco 进程里走与菜单相同的代码路径加固 H5 样例；检查插件已加载、菜单项已注册、产物生成
// 用法：node test/deveco-plugin.mjs [DevEco 安装目录（默认 /Applications/DevEco-Studio.app/Contents）]
import { spawnSync } from 'child_process'
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const D = process.argv[2] || '/Applications/DevEco-Studio.app/Contents'
const BIN = join(D, 'MacOS', 'devecostudio')
if (!existsSync(BIN)) {
  console.log('- 跳过（没有 DevEco Studio）')
  process.exit(0)
}
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const T = mkdtempSync(join(tmpdir(), 'shield-deveco-'))
const b = spawnSync('sh', [join(SHIELD, 'platforms/harmony/deveco-plugin/build.sh'), D], { encoding: 'utf8' })
const jar = join(SHIELD, 'platforms/harmony/deveco-plugin/out/omnishield-deveco.jar')
check('用 DevEco 自带 JDK + 平台 jar 编译插件', b.status === 0 && existsSync(jar), (b.stderr || '').trim().slice(0, 200))
mkdirSync(join(T, 'plugins'))
cpSync(jar, join(T, 'plugins', 'omnishield-deveco.jar'))
writeFileSync(join(T, 'idea.properties'), ['config', 'system', 'plugins', 'log'].map((k) => `idea.${k}.path=${join(T, k)}`).join('\n') + '\n')
cpSync(join(HERE, 'fixtures', 'h5'), join(T, 'h5'), { recursive: true })
const r = spawnSync(BIN, ['omnishield', '--shield', join(SHIELD, 'shield.mjs'), join(T, 'h5'), '--target', 'web'], { encoding: 'utf8', timeout: 400000, env: { ...process.env, DEVECOSTUDIO_PROPERTIES: join(T, 'idea.properties'), SHIELD_BUILDS_DIR: join(T, 'builds') } })
const log = existsSync(join(T, 'log', 'idea.log')) ? readFileSync(join(T, 'log', 'idea.log'), 'utf8') : ''
check('DevEco 加载插件', /Loaded custom plugins: OmniShield/.test(log))
check('菜单项「OmniShield 加固」已注册在工具菜单', /菜单项已注册：true，位于工具菜单：true/.test(r.stdout))
check('在 DevEco 进程里调用 OmniShield 加固成功，产物生成', r.status === 0 && existsSync(join(T, 'h5-shield', 'index.html')), `退出码 ${r.status}`)
rmSync(T, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
