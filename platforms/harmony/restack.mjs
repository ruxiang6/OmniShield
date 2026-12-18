// 鸿蒙崩溃堆栈还原（H-07）：release 包的堆栈帧形如
//   at <函数名> (entry|entry|1.0.0|src/main/ets/pages/Index.ts:12:5)
// 还原三步：① 编译器 sourceMaps：编译产物位置 → 加固后 .ets 行 ② 加固记录的行号映射：加固后行 → 原文行
//           ③ 名称：ArkGuard 名称缓存（混淆名 → 原名）+ 加固时的局部改名表
import { readMaybeSealed } from '../../core/secure-store.mjs'
import { existsSync, readFileSync } from 'fs'
import { createRequire } from 'module'
import { join } from 'path'
import { PROJECT_ROOT } from '../../core/util.mjs'
import { buildDir } from '../../core/build-record.mjs'

export function harmonyRestack(rec, text) {
  const hd = join(buildDir(rec.buildId), 'harmony')
  if (!existsSync(join(hd, 'lines.json'))) throw new Error(`构建 ${rec.buildId} 没有鸿蒙堆栈还原映射（1.1.0 之前的构建不支持）`)
  const { SourceMapConsumer } = createRequire(join(PROJECT_ROOT, 'package.json'))('source-map-js')
  const lines = JSON.parse(readMaybeSealed(join(hd, 'lines.json')).toString('utf8'))
  const maps = JSON.parse(readMaybeSealed(join(hd, 'sourceMaps.json')).toString('utf8'))
  const names = JSON.parse(readMaybeSealed(join(hd, 'nameCache.json')).toString('utf8'))
  const cons = {}
  const consumer = (key) => {
    if (!(key in cons)) {
      const m = maps[key]
      cons[key] = m ? new SourceMapConsumer({ ...m, sources: Array.isArray(m.sources) ? m.sources : JSON.parse(String(m.sources).replace(/'/g, '"')), names: Array.isArray(m.names) ? m.names : [] }) : null
    }
    return cons[key]
  }
  // 源文件（加固后 .ets 的工程相对路径）→ 行号映射条目：按路径后缀匹配（sources 里是「模块/src/main/ets/…」）
  const lineEntry = (src) => {
    const k = Object.keys(lines).find((p) => p === src || p.endsWith('/' + src) || src.endsWith(p))
    return k ? lines[k] : null
  }
  const nameEntry = (src) => {
    const k = Object.keys(names).find((p) => p === src || p.endsWith('/' + src) || src.endsWith(p))
    return k ? names[k] : null
  }
  const realName = (n, src, le) => {
    let r = n
    const ne = nameEntry(src)
    if (ne) {
      for (const cache of [ne.IdentifierCache || {}, ne.MemberMethodCache || {}]) {
        const hit = Object.entries(cache).find(([, v]) => v === n)
        if (hit) {
          r = hit[0].split('#').filter(Boolean).pop().replace(/:\d+:\d+$/, '')
          break
        }
      }
    }
    if (le && le.renames && le.renames[r]) r = le.renames[r]
    return r
  }
  // 按名字还原（位置映射不可用时，例如开启了华为官方字节码混淆：调试位置被改写，只剩名字可还原）
  const byName = (m, fn, key, rel) => {
    const mod = key.split('|')[0]
    const src = `${mod}/${rel.replace(/\.ts$/, '.ets')}`
    const le = lineEntry(src) || lineEntry(rel.replace(/\.ts$/, '.ets'))
    const name = realName(fn, src, le)
    const mid = realName(fn, src, null) // 只经名称缓存、未经加固改名表的名字（函数定义行表按它登记）
    const line = le && le.funcs ? le.funcs[name] || le.funcs[mid] : undefined
    if (name === fn && !line) return m
    return line ? `at ${name} (${src}:${line}，函数所在行；字节码混淆后位置信息不可得)` : `at ${name} (${src})`
  }
  return text.replace(/at\s+([^\s(]+)\s+\(([^()|\s]+\|[^()|\s]+\|[^()|\s]+\|([^():]+\.ts)):(\d+):(\d+)\)/g, (m, fn, key, rel, l, c) => {
    const sc = consumer(key)
    if (!sc) return byName(m, fn, key, rel)
    let p = sc.originalPositionFor({ line: +l, column: Math.max(0, +c - 1) })
    // 行首等位置没有精确映射时取同一行之后最近的映射
    if (!p.line) p = sc.originalPositionFor({ line: +l, column: Math.max(0, +c - 1), bias: SourceMapConsumer.LEAST_UPPER_BOUND })
    if (!p.line || !p.source) return byName(m, fn, key, rel)
    const le = lineEntry(p.source)
    const name = realName(fn, p.source, le)
    // ArkGuard 压缩（-compact）后整个文件在一行，引擎对抛出点只给第 1 列：行号不可得，退回到函数所在行并注明
    if (+l === 1 && +c === 1 && le && le.funcs && le.funcs[name]) return `at ${name} (${p.source}:${le.funcs[name]}，函数所在行；压缩后抛出点行号不可得)`
    const orig = le && le.lines[p.line - 1] ? le.lines[p.line - 1] : p.line
    return `at ${name} (${p.source}:${orig})`
  })
}
