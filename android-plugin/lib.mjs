// SLB-Shield 安卓构建插件的公共逻辑：把加固接入 / 移出 Android Gradle 工程（install.mjs、客户端、Android Studio 插件共用）
//   接入 = 工程根目录放 slbshield/（加固引擎、slbshield.gradle、配置），每个应用模块（com.android.application）的
//   build.gradle / build.gradle.kts 末尾加一行 apply from（带「// SLB-Shield」标记，原文件备份为 *.slbshield.bak）
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
import { dirname, join, resolve } from 'path'
import { fileURLToPath } from 'url'

export const HERE = dirname(fileURLToPath(import.meta.url))
const MARK = '// SLB-Shield'
const LINE = { groovy: `apply from: "$rootDir/slbshield/slbshield.gradle" ${MARK}`, kts: `apply(from = "$rootDir/slbshield/slbshield.gradle") ${MARK}` }

export async function engineDir() {
  const bundled = join(HERE, 'slbshield', 'engine')
  if (existsSync(join(bundled, 'shield.mjs'))) return bundled
  return (await import('../hvigor-plugin/lib.mjs')).engineDir()
}

/** 工程根目录：有 settings.gradle(.kts)；返回应用模块的构建脚本 */
export function findProject(dir) {
  dir = resolve(dir)
  if (!['settings.gradle', 'settings.gradle.kts'].some((f) => existsSync(join(dir, f)))) throw new Error(`${dir} 不是 Gradle 工程根目录（没有 settings.gradle / settings.gradle.kts）`)
  const apps = []
  const walk = (d, depth) => {
    for (const f of ['build.gradle', 'build.gradle.kts']) {
      const p = join(d, f)
      // 真正应用了安卓应用插件的模块（根目录里「id 'com.android.application' version … apply false」只是声明版本，不算）
      if (existsSync(p) && readFileSync(p, 'utf8').split('\n').some((l) => /com\.android\.application|libs\.plugins\.android\.application/.test(l) && !/apply\s*\(?\s*false/.test(l) && !/^\s*\/\//.test(l))) apps.push(p)
    }
    if (depth >= 2) return
    for (const e of readdirSync(d)) {
      if (/^(\.|build$|slbshield$|gradle$|node_modules$)/.test(e)) continue
      const p = join(d, e)
      if (statSync(p).isDirectory()) walk(p, depth + 1)
    }
  }
  walk(dir, 0)
  if (!apps.length) throw new Error(`${dir} 里没有应用模块（build.gradle 里应用 com.android.application 插件的模块）`)
  return { root: dir, apps }
}

const DEFAULT_CONFIG = {
  _说明: 'enable：是否加固；buildTypes：哪些构建类型加固（默认 release，debug 运行调试不受影响）；failOnError：加固失败时让构建失败（推荐）；policy：策略文件（slbshield 目录下）',
  enable: true,
  buildTypes: ['release'],
  failOnError: true,
  policy: 'policy.json',
  _nativeObfuscation: '原生代码（NDK：CMake / ndk-build）编译器级混淆：off 不混淆（默认）；all 全部函数（原生代码运行会变慢约 1～2 倍）；key 只混淆 keyFunctions 里的函数（其余保持原性能）。只作用于上面 buildTypes 里的构建类型',
  nativeObfuscation: 'off',
  _keyFunctions: 'nativeObfuscation=key 时要混淆的函数名，支持 C++ 的 类名::方法 与 * 通配，如 ["SignOrder", "Crypto::*", "Java_com_example_*"]',
  keyFunctions: []
}

export async function install(dir) {
  const { root, apps } = findProject(dir)
  const home = join(root, 'slbshield')
  mkdirSync(home, { recursive: true })
  rmSync(join(home, 'engine'), { recursive: true, force: true })
  cpSync(await engineDir(), join(home, 'engine'), { recursive: true })
  cpSync(join(HERE, 'slbshield', 'slbshield.gradle'), join(home, 'slbshield.gradle'))
  const cfgFile = join(home, 'config.json')
  const prev = existsSync(cfgFile) ? JSON.parse(readFileSync(cfgFile, 'utf8')) : {}
  writeFileSync(cfgFile, JSON.stringify({ ...DEFAULT_CONFIG, ...prev }, null, 2) + '\n')
  if (!existsSync(join(home, 'policy.json'))) writeFileSync(join(home, 'policy.json'), JSON.stringify({ _说明: '与默认策略深合并：android.detections.<检测项>.action = ignore / log / report / warn / block / exit；android.vmp.include 代码虚拟化的类 / 方法；server.url 风控服务器', android: { detections: {} } }, null, 2) + '\n')
  writeFileSync(join(home, '.gitignore'), '# 加固报告与构建记录（构建记录含混淆映射，请另行妥善保存）\nreports/\nrecords/\n.hardened\n')
  const patched = []
  for (const f of apps) {
    const src = readFileSync(f, 'utf8')
    if (src.includes(MARK)) continue
    if (!existsSync(f + '.slbshield.bak')) writeFileSync(f + '.slbshield.bak', src)
    writeFileSync(f, src.replace(/\s*$/, '\n') + '\n' + (f.endsWith('.kts') ? LINE.kts : LINE.groovy) + '\n')
    patched.push(f)
  }
  return { root, home, apps, patched }
}

export function uninstall(dir) {
  const { root, apps } = findProject(dir)
  for (const f of apps) {
    const src = readFileSync(f, 'utf8')
    if (!src.includes(MARK)) continue
    writeFileSync(f, src.split('\n').filter((l) => !l.includes(MARK)).join('\n').replace(/\n+$/, '\n'))
    rmSync(f + '.slbshield.bak', { force: true })
  }
  const home = join(root, 'slbshield')
  for (const x of ['engine', 'slbshield.gradle']) rmSync(join(home, x), { recursive: true, force: true })
  return { root, apps }
}
