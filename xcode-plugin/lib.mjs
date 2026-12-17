// SLB-Shield Xcode 插件的公共逻辑：把加固接入 / 移出 Xcode 工程（install.mjs、Xcode 包插件、客户端共用）
//   接入 = 工程目录下放 slbshield/（加固引擎、编译器包装、配置），pbxproj 里只给指定配置（默认 Release）加编译设置：
//     工程级：CC → slbshield/bin/clang（C / ObjC / C++）、SWIFT_EXEC → slbshield/bin/swiftc、SWIFT_USE_INTEGRATED_DRIVER = NO
//     App 目标：SLBSHIELD_GUARD_LIB[sdk=…] + OTHER_LDFLAGS 追加 -force_load（运行时防护静态库，构建时按平台现场生成）
//   每处改动都带 SLBSHIELD = YES 标记，移除时只删我们加的内容（不整文件还原，工程之后的其它修改保留）
import { spawnSync } from 'child_process'
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync, chmodSync } from 'fs'
import { join, resolve, dirname, basename } from 'path'
import { fileURLToPath } from 'url'

export const HERE = dirname(fileURLToPath(import.meta.url))

/** 引擎：发布包里已带 slbshield/engine 就用；开发仓库里复用鸿蒙构建插件的引擎准备逻辑（导出开源副本） */
export async function engineDir() {
  const bundled = join(HERE, 'slbshield', 'engine')
  if (existsSync(join(bundled, 'shield.mjs'))) return bundled
  return (await import('../hvigor-plugin/lib.mjs')).engineDir()
}

/** 找工程：目录本身是 .xcodeproj，或目录下有 .xcodeproj（多个时取与目录同名的，否则第一个） */
export function findProject(dir) {
  dir = resolve(dir)
  if (dir.endsWith('.xcodeproj') && existsSync(join(dir, 'project.pbxproj'))) return { proj: dir, root: dirname(dir) }
  if (!existsSync(dir)) throw new Error(`找不到目录：${dir}`)
  const list = readdirSync(dir).filter((f) => f.endsWith('.xcodeproj') && existsSync(join(dir, f, 'project.pbxproj')))
  if (!list.length) throw new Error(`${dir} 里没有 .xcodeproj（请选择含 .xcodeproj 的工程目录）`)
  const pick = list.find((f) => f === basename(dir) + '.xcodeproj') || list[0]
  return { proj: join(dir, pick), root: dir }
}

const DEFAULT_CONFIG = {
  _说明: 'enable：是否加固；configurations：哪些构建配置加固（默认只 Release，Debug 运行调试不受影响）；nativeObfuscation：编译器级混淆 all = 全部（最强，原生代码运行约慢 1～2 倍）/ key = 只混淆 keyFunctions / off = 不做控制流混淆；strings：字符串加密；guard：运行时防护（越狱 / 调试 / 注入 / Hook / 重签名等，处置见 policy.json）',
  enable: true,
  configurations: ['Release'],
  nativeObfuscation: 'all',
  keyFunctions: [],
  strings: true,
  guard: true,
  policy: 'policy.json'
}

// 编译器包装：找 node（Xcode 构建环境的 PATH 里通常没有 Homebrew），交给 slbshield/run.mjs
const WRAPPER = (tool) => `#!/bin/sh
# SLB-Shield 编译器包装（自动生成）：Xcode 构建时调用，按 slbshield/config.json 加固后交给真正的 ${tool}
D="$(cd "$(dirname "$0")/.." && pwd)"
for n in "$SLBSHIELD_NODE" /opt/homebrew/bin/node /usr/local/bin/node "$(command -v node 2>/dev/null)" $(ls -d "$HOME"/.nvm/versions/node/*/bin/node 2>/dev/null | sort -r) /Applications/DevEco-Studio.app/Contents/tools/node/bin/node; do
  if [ -n "$n" ] && [ -x "$n" ]; then exec "$n" "$D/run.mjs" ${tool} "$@"; fi
done
echo "SLB-Shield：找不到 Node.js（请安装 Node 20+，或设置环境变量 SLBSHIELD_NODE），本次不加固" >&2
${tool === 'swiftc' ? 'exec xcrun swiftc "$@"' : 'exec xcrun clang "$@"'}
`

/** 接入：复制引擎与包装、写默认配置、改 pbxproj；返回 { root, proj, changed } */
export async function install(dir, opts = {}) {
  const { proj, root } = findProject(dir)
  const home = join(root, 'slbshield')
  const cfgFile = join(home, 'config.json')
  const prev = existsSync(cfgFile) ? JSON.parse(readFileSync(cfgFile, 'utf8')) : null
  mkdirSync(home, { recursive: true })
  const eng = await engineDir()
  rmSync(join(home, 'engine'), { recursive: true, force: true })
  cpSync(eng, join(home, 'engine'), { recursive: true })
  cpSync(join(HERE, 'slbshield', 'run.mjs'), join(home, 'run.mjs'))
  mkdirSync(join(home, 'bin'), { recursive: true })
  for (const t of ['clang', 'swiftc']) {
    writeFileSync(join(home, 'bin', t), WRAPPER(t))
    chmodSync(join(home, 'bin', t), 0o755)
  }
  const cfg = { ...DEFAULT_CONFIG, ...(prev || {}), ...(opts.config || {}) }
  writeFileSync(cfgFile, JSON.stringify(cfg, null, 2) + '\n')
  if (!existsSync(join(home, 'policy.json'))) writeFileSync(join(home, 'policy.json'), JSON.stringify({ _说明: '与默认策略深合并：ios.detections.<检测项>.action = ignore / log / report / warn / block / exit；server.url 风控服务器', ios: { detections: {} } }, null, 2) + '\n')
  // lib/（运行时防护库）要随工程提交：Xcode 规划构建时就要求它存在，新检出的工程（同事 / CI）里没有会构建失败
  writeFileSync(join(home, '.gitignore'), '# 构建报告与临时文件（lib/ 运行时防护库要随工程提交）\nreports/\nbuild/\nlib/.lock-*\n')
  // 运行时防护库：Xcode 规划构建时就要求链接输入文件存在，所以接入时先生成真机 / 模拟器两份（构建时策略变了会自动重新生成）
  if (cfg.guard !== false) {
    mkdirSync(join(home, 'lib'), { recursive: true })
    for (const p of ['iphoneos', 'iphonesimulator']) {
      const r = spawnSync(process.execPath, [join(home, 'run.mjs'), '--build-guard', p, '12.0'], { encoding: 'utf8' })
      // 生成失败（如本机没有该平台 SDK）：放一个空静态库占位，第一次构建时再生成
      if (r.status !== 0 && !existsSync(join(home, 'lib', `libslbguard-${p}.a`))) writeFileSync(join(home, 'lib', `libslbguard-${p}.a`), '!<arch>\n')
    }
  }
  const pbx = join(proj, 'project.pbxproj')
  const src = readFileSync(pbx, 'utf8')
  if (!existsSync(pbx + '.slbshield.bak')) writeFileSync(pbx + '.slbshield.bak', src)
  const r = patchPbxproj(unpatchPbxproj(src), cfg.configurations || ['Release'], cfg.guard !== false)
  writeFileSync(pbx, r.text)
  return { root, proj, home, changed: r.changed }
}

/** 移除：去掉 pbxproj 里我们加的设置，删除引擎与包装（records / reports 保留） */
export function uninstall(dir) {
  const { proj, root } = findProject(dir)
  const pbx = join(proj, 'project.pbxproj')
  writeFileSync(pbx, unpatchPbxproj(readFileSync(pbx, 'utf8')))
  const home = join(root, 'slbshield')
  for (const x of ['engine', 'bin', 'run.mjs', 'lib', 'build']) rmSync(join(home, x), { recursive: true, force: true })
  rmSync(pbx + '.slbshield.bak', { force: true })
  return { root, proj }
}

// ---------------- pbxproj 编辑（旧式 plist 文本：只在 buildSettings 里插入 / 删除行） ----------------
const KEYS = { CC: '"$(PROJECT_DIR)/slbshield/bin/clang"', SWIFT_EXEC: '"$(PROJECT_DIR)/slbshield/bin/swiftc"', SWIFT_USE_INTEGRATED_DRIVER: 'NO', SLBSHIELD: 'YES' }
const GUARD = { '"SLBSHIELD_GUARD_LIB[sdk=iphoneos*]"': '"$(PROJECT_DIR)/slbshield/lib/libslbguard-iphoneos.a"', '"SLBSHIELD_GUARD_LIB[sdk=iphonesimulator*]"': '"$(PROJECT_DIR)/slbshield/lib/libslbguard-iphonesimulator.a"' }

/** 解析：XCBuildConfiguration 块（id、名称、文本区间）与归属（工程 / 目标及其产品类型） */
function parse(text) {
  const confs = []
  const re = /\t\t([0-9A-F]{24}) \/\* ([^*]*?) \*\/ = \{\n\t\t\tisa = XCBuildConfiguration;\n([\s\S]*?)\n\t\t\};/g
  let m
  while ((m = re.exec(text))) {
    const name = (/\n\t\t\tname = "?([^";]+)"?;/.exec(m[3]) || [])[1]
    confs.push({ id: m[1], name, start: m.index, end: m.index + m[0].length })
  }
  const owner = new Map() // 配置 id → { kind: 'project' | 'target', productType }
  const lists = new Map()
  for (const l of text.matchAll(/\t\t([0-9A-F]{24}) \/\* Build configuration list for (PBXProject|PBXNativeTarget) "([^"]*)" \*\/ = \{\n\t\t\tisa = XCConfigurationList;\n\t\t\tbuildConfigurations = \(([\s\S]*?)\);/g)) {
    lists.set(l[1], { kind: l[2] === 'PBXProject' ? 'project' : 'target', name: l[3], ids: [...l[4].matchAll(/([0-9A-F]{24})/g)].map((x) => x[1]) })
  }
  for (const t of text.matchAll(/\t\t([0-9A-F]{24}) \/\* ([^*]*?) \*\/ = \{\n\t\t\tisa = PBXNativeTarget;([\s\S]*?)\n\t\t\};/g)) {
    const list = (/buildConfigurationList = ([0-9A-F]{24})/.exec(t[3]) || [])[1]
    const pt = (/productType = "([^"]+)"/.exec(t[3]) || [])[1] || ''
    if (lists.has(list)) lists.get(list).productType = pt
  }
  for (const l of lists.values()) for (const id of l.ids) owner.set(id, { kind: l.kind, productType: l.productType || '', target: l.name })
  return { confs, owner }
}

export function patchPbxproj(text, configurations = ['Release'], guard = true) {
  const { confs, owner } = parse(text)
  let changed = 0
  // 从后往前改，前面块的偏移不受影响
  for (const c of [...confs].reverse()) {
    if (!configurations.includes(c.name)) continue
    const o = owner.get(c.id)
    if (!o) continue
    const block = text.slice(c.start, c.end)
    const at = block.indexOf('buildSettings = {\n')
    if (at < 0) continue
    const ins = at + 'buildSettings = {\n'.length
    let add = ''
    let body = block
    if (o.kind === 'project') {
      for (const [k, v] of Object.entries(KEYS)) add += `\t\t\t\t${k} = ${v};\n`
    } else if (guard && o.productType === 'com.apple.product-type.application') {
      add += `\t\t\t\tSLBSHIELD = YES;\n`
      for (const [k, v] of Object.entries(GUARD)) add += `\t\t\t\t${k} = ${v};\n`
      // OTHER_LDFLAGS：已有数组就追加两项，已有单值就改成数组，没有就新建（带 $(inherited)）
      const ld = /\n\t\t\t\tOTHER_LDFLAGS = (\([\s\S]*?\)|"[^"\n]*"|[^;\n]*);/.exec(body)
      const ours = ['"-force_load"', '"$(SLBSHIELD_GUARD_LIB)"']
      if (!ld) add += `\t\t\t\tOTHER_LDFLAGS = (\n\t\t\t\t\t"$(inherited)",\n${ours.map((x) => `\t\t\t\t\t${x},`).join('\n')}\n\t\t\t\t);\n`
      else {
        const items = ld[1].startsWith('(') ? [...ld[1].slice(1, -1).matchAll(/\s*("(?:[^"\\]|\\.)*"|[^,\s]+),?/g)].map((x) => x[1]).filter(Boolean) : [ld[1].trim()]
        const neu = `\n\t\t\t\tOTHER_LDFLAGS = (\n${[...items, ...ours].map((x) => `\t\t\t\t\t${x},`).join('\n')}\n\t\t\t\t);`
        body = body.replace(ld[0], neu)
      }
    } else continue
    const nb = body.slice(0, body.indexOf('buildSettings = {\n') + 'buildSettings = {\n'.length) + add + body.slice(body.indexOf('buildSettings = {\n') + 'buildSettings = {\n'.length)
    text = text.slice(0, c.start) + nb + text.slice(c.end)
    changed++
  }
  return { text, changed }
}

export function unpatchPbxproj(text) {
  let out = text
  for (const k of [...Object.keys(KEYS), ...Object.keys(GUARD)]) out = out.split(`\n\t\t\t\t${k} = ${KEYS[k] || GUARD[k]};`).join('')
  // OTHER_LDFLAGS 里去掉我们追加的两项；只剩 $(inherited) 的（我们新建的）整项删掉
  out = out.replace(/\n\t\t\t\tOTHER_LDFLAGS = \(([\s\S]*?)\n\t\t\t\t\);/g, (all, inner) => {
    const items = inner.split('\n').map((x) => x.trim().replace(/,$/, '')).filter(Boolean)
    if (!items.includes('"$(SLBSHIELD_GUARD_LIB)"')) return all
    const rest = items.filter((x) => x !== '"-force_load"' || false).filter((x) => x !== '"$(SLBSHIELD_GUARD_LIB)"')
    // -force_load 可能是用户自己的（后面跟别的库）：只删紧挨我们库的那一个
    const keep = []
    for (let i = 0; i < items.length; i++) {
      if (items[i] === '"-force_load"' && items[i + 1] === '"$(SLBSHIELD_GUARD_LIB)"') { i++; continue }
      keep.push(items[i])
    }
    void rest
    if (keep.length === 1 && keep[0] === '"$(inherited)"') return ''
    return `\n\t\t\t\tOTHER_LDFLAGS = (\n${keep.map((x) => `\t\t\t\t\t${x},`).join('\n')}\n\t\t\t\t);`
  })
  return out
}
