// 鸿蒙构建插件的公共逻辑：准备加固引擎、把插件装进 / 移出鸿蒙工程（install.mjs、pack.mjs、客户端共用）
import { spawnSync } from 'child_process'
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join, resolve } from 'path'
import { fileURLToPath } from 'url'

export const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = resolve(HERE, '..')
// 引擎只带鸿蒙源码加固用到的部分（不需要 npm 依赖）
const ENGINE_KEEP = ['shield.mjs', 'package.json', 'policy.json', 'LICENSE', 'core', 'platforms', 'bin', 'vendor'] // bin：LLVM 编译器级混淆（omni-clang，原生模块的编译器启动器）
const ENGINE_SKIP = /(^|\/)(deveco-plugin|test|fixtures)(\/|$)/

/**
 * 准备引擎目录：发布包里已带 slbshield/engine 就直接用；在开发仓库里则先导出开源副本（去掉内部资料、扫描密钥），再取需要的部分
 */
export function engineDir() {
  const bundled = join(HERE, 'slbshield', 'engine')
  if (existsSync(join(bundled, 'shield.mjs'))) return bundled
  // 开发仓库：先导出商业版引擎副本（去掉内部资料、扫描密钥）；客户端 / 服务器里没有导出脚本，引擎本身就是发布副本，直接取
  let oss = SHIELD
  if (existsSync(join(SHIELD, 'scripts', 'export-oss.mjs'))) {
    oss = join(tmpdir(), 'slbshield-engine-oss')
    // 商业版引擎：去掉内部资料、扫描密钥，但保留核心能力（开源导出会把核心模块换成占位实现）
    const r = spawnSync(process.execPath, [join(SHIELD, 'scripts', 'export-oss.mjs'), oss, '--commercial'], { encoding: 'utf8' })
    if (r.status !== 0) throw new Error(`导出引擎失败：${(r.stdout + r.stderr).slice(-800)}`)
  }
  const out = join(tmpdir(), 'slbshield-engine')
  rmSync(out, { recursive: true, force: true })
  mkdirSync(out, { recursive: true })
  // 引擎本身已是受保护的发布形态（客户端 / 服务器镜像里再打插件包）：引擎里全部代码文件都参与密钥派生，要整体原样带上（依赖另配）
  if (existsSync(join(oss, 'core', 'sealed.keys'))) cpSync(oss, out, { recursive: true, filter: (s) => !/(^|[\\/])(node_modules|test|\.cache|builds|reports|server-data)([\\/]|$)/.test(s.slice(oss.length)) })
  else for (const k of ENGINE_KEEP) if (existsSync(join(oss, k))) cpSync(join(oss, k), join(out, k), { recursive: true, filter: (s) => !ENGINE_SKIP.test(s.slice(oss.length).replace(/\\/g, '/')) })
  // 运行依赖（纯 JS，随引擎附带，客户机器不用 npm install）：fflate（zip，MIT）、source-map-js（崩溃堆栈还原，BSD-3）
  for (const dep of ['fflate', 'source-map-js']) {
    const d = [join(SHIELD, 'node_modules', dep), join(SHIELD, '..', '..', 'node_modules', dep)].find((x) => existsSync(join(x, 'package.json')))
    if (!d) throw new Error(`找不到依赖 ${dep}（在仓库根目录 npm install）`)
    cpSync(d, join(out, 'node_modules', dep), { recursive: true, filter: (s) => !/(^|[\\/])(test|tests|\.github)([\\/]|$)/.test(s.slice(d.length)) })
  }
  // 交付保护（开发仓库里打包时）：闭源实现与核心 C 源码加密、授权相关文件强混淆（scripts/protect-engine.mjs）
  const protect = join(SHIELD, 'scripts', 'protect-engine.mjs')
  if (existsSync(protect) && /EDITION = 'commercial'/.test(readFileSync(join(out, 'core', 'edition.mjs'), 'utf8')) && process.env.SHIELD_NO_PROTECT !== '1') {
    const r = spawnSync(process.execPath, [protect, out], { encoding: 'utf8' })
    if (r.status !== 0) throw new Error(`引擎交付保护失败：${(r.stdout + r.stderr).slice(-800)}`)
  }
  return out
}

/** 是否为鸿蒙工程根目录 */
export function isHarmonyProject(dir) {
  return existsSync(join(dir, 'hvigorfile.ts')) && existsSync(join(dir, 'build-profile.json5')) && existsSync(join(dir, 'AppScope'))
}

const IMPORT = "import { slbShield } from './slbshield/hvigor';"

/** 改工程根目录 hvigorfile.ts：加上插件（原文件备份为 hvigorfile.ts.slbshield.bak） */
function patchHvigorfile(dir) {
  const f = join(dir, 'hvigorfile.ts')
  const src = readFileSync(f, 'utf8')
  if (src.includes('slbShield(')) return 'already'
  let out = null
  // 1. DevEco 生成的默认写法：export { appTasks } from '@ohos/hvigor-ohos-plugin';
  if (/export\s*\{\s*appTasks\s*\}\s*from\s*['"]@ohos\/hvigor-ohos-plugin['"];?/.test(src)) {
    out = src.replace(/export\s*\{\s*appTasks\s*\}\s*from\s*['"]@ohos\/hvigor-ohos-plugin['"];?/, `import { appTasks } from '@ohos/hvigor-ohos-plugin';\n${IMPORT}\n\nexport default {\n  system: appTasks,\n  plugins: [slbShield()]\n}`)
  } else if (/plugins\s*:\s*\[/.test(src)) {
    // 2. 已有 export default { system: appTasks, plugins: [...] }：插入到 plugins 数组第一个
    out = `${IMPORT}\n` + src.replace(/plugins\s*:\s*\[/, (m) => `${m}slbShield(), `)
  } else if (/system\s*:\s*appTasks\s*,?/.test(src)) {
    out = `${IMPORT}\n` + src.replace(/system\s*:\s*appTasks\s*(,?)/, (m, c) => `system: appTasks,\n  plugins: [slbShield()]${c ? ',' : ''}`)
  }
  if (!out) throw new Error('无法识别工程根目录 hvigorfile.ts 的写法，请按 README 手动加入两行')
  writeFileSync(f + '.slbshield.bak', src)
  writeFileSync(f, out)
  return 'patched'
}

/** 装进工程：复制插件与引擎（保留工程里已有的 config.json / policy.json），改 hvigorfile.ts */
export function install(dir) {
  dir = resolve(dir)
  if (!isHarmonyProject(dir)) throw new Error(`${dir} 不是鸿蒙工程根目录（需要 hvigorfile.ts、build-profile.json5、AppScope）`)
  const engine = engineDir()
  const home = join(dir, 'slbshield')
  mkdirSync(home, { recursive: true })
  cpSync(join(HERE, 'slbshield', 'hvigor.ts'), join(home, 'hvigor.ts'))
  cpSync(join(HERE, 'slbshield', '.gitignore'), join(home, '.gitignore'))
  cpSync(join(HERE, 'slbshield', 'restack.mjs'), join(home, 'restack.mjs'))
  if (!existsSync(join(home, 'config.json'))) cpSync(join(HERE, 'slbshield', 'config.json'), join(home, 'config.json'))
  rmSync(join(home, 'engine'), { recursive: true, force: true })
  cpSync(engine, join(home, 'engine'), { recursive: true })
  const how = patchHvigorfile(dir)
  return { home, hvigorfile: how }
}

/** 从工程移除：还原 hvigorfile.ts，删除 slbshield 目录（records 里的构建记录另存，不删） */
export function uninstall(dir) {
  dir = resolve(dir)
  const f = join(dir, 'hvigorfile.ts')
  const bak = f + '.slbshield.bak'
  if (existsSync(bak)) {
    writeFileSync(f, readFileSync(bak, 'utf8'))
    rmSync(bak)
  } else if (existsSync(f)) {
    writeFileSync(f, readFileSync(f, 'utf8').replace(IMPORT + '\n', '').replace(/slbShield\(\),?\s*/g, ''))
  }
  const home = join(dir, 'slbshield')
  for (const k of ['engine', 'hvigor.ts', 'restack.mjs', 'config.json', '.gitignore', 'reports']) rmSync(join(home, k), { recursive: true, force: true })
  return { home }
}
