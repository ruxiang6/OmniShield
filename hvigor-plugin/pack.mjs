#!/usr/bin/env node
// 打包鸿蒙构建插件发布包：dist/SLB-Shield-鸿蒙构建插件-<版本>.zip（客户端「下载插件」提供的就是它）
//   内容：slbshield/（hvigor 插件 + 默认配置 + 加固引擎，引擎取自开源导出副本，附带唯一依赖 fflate）、安装 / 移除脚本、README
// 用法：node hvigor-plugin/pack.mjs [输出目录]
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join, resolve } from 'path'
import { HERE, engineDir } from './lib.mjs'
import { SHIELD_VERSION } from '../core/util.mjs'
import { zipDir } from '../core/cli.mjs'

export function pack(outDir = join(HERE, 'dist')) {
  const name = `SLB-Shield-鸿蒙构建插件-${SHIELD_VERSION}`
  const stage = join(tmpdir(), 'slbshield-plugin-stage', name)
  rmSync(stage, { recursive: true, force: true })
  mkdirSync(join(stage, 'slbshield'), { recursive: true })
  for (const f of ['hvigor.ts', 'config.json', '.gitignore', 'restack.mjs']) cpSync(join(HERE, 'slbshield', f), join(stage, 'slbshield', f))
  cpSync(engineDir(), join(stage, 'slbshield', 'engine'), { recursive: true })
  for (const f of ['lib.mjs', 'install.mjs', 'README.md']) cpSync(join(HERE, f), join(stage, f))
  for (const f of ['安装到鸿蒙工程（Mac双击）.command', '从鸿蒙工程移除（Mac双击）.command']) cpSync(join(HERE, 'scripts', f), join(stage, f))
  // .bat 用 CRLF 换行（cmd 对 LF 换行的批处理偶有解析问题）
  for (const f of ['安装到鸿蒙工程（Windows双击）.bat', '从鸿蒙工程移除（Windows双击）.bat']) writeFileSync(join(stage, f), readFileSync(join(HERE, 'scripts', f), 'utf8').replace(/\r?\n/g, '\r\n'))
  // lib.mjs 在发布包里只用随包引擎（不再从仓库导出）
  mkdirSync(outDir, { recursive: true })
  const out = join(outDir, `${name}.zip`)
  rmSync(out, { force: true })
  // 文件名带 UTF-8 标记（Windows 资源管理器解压中文名不乱码）；.command 记为可执行（macOS 解压后可直接双击）
  zipDir(join(stage, '..'), out, { executable: ['.command'] })
  return out
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(HERE, 'pack.mjs')) {
  const out = pack(process.argv[2] ? resolve(process.argv[2]) : undefined)
  console.log(`✔ ${out}`)
}
