#!/usr/bin/env node
// 打包安卓构建插件发布包：dist/SLB-Shield-安卓构建插件-<版本>.zip（客户端 / 服务器「下载插件」提供的就是它）
//   内容：slbshield/（Gradle 脚本插件 slbshield.gradle + 加固引擎）、安装 / 移除脚本（命令行与双击版）、README
// 用法：node android-plugin/pack.mjs [输出目录]
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join, resolve } from 'path'
import { HERE, engineDir } from './lib.mjs'
import { SHIELD_VERSION } from '../core/util.mjs'
import { zipDir } from '../core/cli.mjs'

export async function pack(outDir = join(HERE, 'dist')) {
  const name = `SLB-Shield-安卓构建插件-${SHIELD_VERSION}`
  const stage = join(tmpdir(), 'slbshield-android-stage', name)
  rmSync(join(stage, '..'), { recursive: true, force: true })
  mkdirSync(join(stage, 'slbshield'), { recursive: true })
  cpSync(join(HERE, 'slbshield', 'slbshield.gradle'), join(stage, 'slbshield', 'slbshield.gradle'))
  cpSync(await engineDir(), join(stage, 'slbshield', 'engine'), { recursive: true })
  for (const f of ['lib.mjs', 'install.mjs', 'README.md']) cpSync(join(HERE, f), join(stage, f))
  for (const f of ['安装到安卓工程（Mac双击）.command', '从安卓工程移除（Mac双击）.command']) cpSync(join(HERE, 'scripts', f), join(stage, f))
  // .bat 用 CRLF 换行
  for (const f of ['安装到安卓工程（Windows双击）.bat', '从安卓工程移除（Windows双击）.bat']) writeFileSync(join(stage, f), readFileSync(join(HERE, 'scripts', f), 'utf8').replace(/\r?\n/g, '\r\n'))
  mkdirSync(outDir, { recursive: true })
  const out = join(outDir, `${name}.zip`)
  rmSync(out, { force: true })
  zipDir(join(stage, '..'), out, { executable: ['.command'] })
  return out
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(HERE, 'pack.mjs')) {
  const out = await pack(process.argv[2] ? resolve(process.argv[2]) : undefined)
  console.log(`✔ ${out}`)
}
