// 安卓 NDK 源码混淆（BK-009，有 C / C++ 源码时）：编译前对源码做字符串加密、控制流平坦化、虚假控制流、位运算指令替换
// （与鸿蒙原生模块、iOS 用同一套源到源变换），产出可直接交给 ndk-build / CMake 编译的源码目录
import { cpSync, readFileSync, readdirSync, statSync, writeFileSync } from 'fs'
import { join, relative } from 'path'
import { log } from '../../core/util.mjs'
import { transformFile } from '../../core/c-obfuscate/transform.mjs'

const SKIP = /(^|\/)(third[-_]?party|thirdparty|vendor|external|deps|\.git|build|\.cxx|obj)(\/|$)/i

export function obfuscateNative(src, out, opts = {}) {
  cpSync(src, out, { recursive: true })
  const files = []
  const walk = (d) => {
    for (const e of readdirSync(d)) {
      const p = join(d, e)
      const rel = relative(out, p)
      if (SKIP.test(rel)) continue
      if (statSync(p).isDirectory()) walk(p)
      else if (/\.(c|cc|cpp|cxx)$/.test(e)) files.push(p)
    }
  }
  walk(out)
  const tot = { strings: 0, cff: 0, cffStmts: 0, op: 0, subst: 0 }
  for (const f of files) {
    const r = transformFile(readFileSync(f, 'utf8'), 'objc', { strings: new Set(), noCff: new Set(), noAll: new Set() }, { c: true, cpp: !/\.c$/.test(f), subst: opts.subst !== false, strings: opts.strings !== false, cff: opts.cff !== false, op: opts.op !== false, minRun: 2 })
    writeFileSync(f, r.code)
    for (const k of Object.keys(tot)) tot[k] += r.stats[k] || 0
  }
  log.ok(`NDK 源码混淆：${files.length} 个 C / C++ 文件，字符串加密 ${tot.strings} 处、平坦化 ${tot.cff} 段 / ${tot.cffStmts} 条语句、虚假控制流 ${tot.op} 处、指令替换 ${tot.subst} 处 → ${out}`)
  return { files: files.length, ...tot }
}
