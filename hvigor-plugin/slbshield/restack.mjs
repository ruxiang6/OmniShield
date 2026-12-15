#!/usr/bin/env node
// 还原线上崩溃堆栈：node slbshield/restack.mjs <构建号> <堆栈文件>
// 构建号见加固报告或构建日志（build=…）；构建记录在 slbshield/records（含混淆映射，请保存好、不要外传）
import { spawnSync } from 'child_process'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HOME = dirname(fileURLToPath(import.meta.url))
const r = spawnSync(process.execPath, [join(HOME, 'engine', 'shield.mjs'), 'restack', ...process.argv.slice(2)], { stdio: 'inherit', env: { ...process.env, SHIELD_BUILDS_DIR: join(HOME, 'records') } })
process.exit(r.status ?? 1)
