// 构建记录：每次加固一份（builds/<buildId>/build.json），记下加载器哈希、各平台清单摘要、混淆映射位置等。
// 服务端用它识别「重打包 / 被改过的客户端」（D-19），本地用它做崩溃堆栈还原（H-07）与统计报表（H-04）。
// 注意：在线密钥（secrets）只存在构建记录和服务端，不进安装包。
import { existsSync, readFileSync, writeFileSync, readdirSync } from 'fs'
import { join } from 'path'
import { SHIELD_DIR, ensureDir } from './util.mjs'

export const BUILDS_DIR = process.env.SHIELD_BUILDS_DIR || join(SHIELD_DIR, 'builds')
const CURRENT = () => join(BUILDS_DIR, 'current.json')

export const buildDir = (id) => ensureDir(join(BUILDS_DIR, id))

export function saveBuild(rec, { current = false } = {}) {
  writeFileSync(join(buildDir(rec.buildId), 'build.json'), JSON.stringify(rec, null, 2))
  if (current) writeFileSync(CURRENT(), JSON.stringify({ buildId: rec.buildId }))
}

export function loadBuild(id) {
  if (!id) {
    if (!existsSync(CURRENT())) throw new Error('没有找到当前加固记录：请先运行 shield prepare（build.mjs 会自动调用）')
    id = JSON.parse(readFileSync(CURRENT(), 'utf8')).buildId
  }
  const f = join(BUILDS_DIR, id, 'build.json')
  if (!existsSync(f)) throw new Error(`找不到加固记录 ${id}`)
  return JSON.parse(readFileSync(f, 'utf8'))
}

export function listBuilds() {
  if (!existsSync(BUILDS_DIR)) return []
  return readdirSync(BUILDS_DIR)
    .filter((d) => existsSync(join(BUILDS_DIR, d, 'build.json')))
    .map((d) => JSON.parse(readFileSync(join(BUILDS_DIR, d, 'build.json'), 'utf8')))
    .sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)))
}
