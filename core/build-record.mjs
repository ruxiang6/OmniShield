// 构建记录：每次加固一份（builds/<buildId>/build.json），记下加载器哈希、各平台清单摘要、混淆映射位置等。
// 服务端用它识别「重打包 / 被改过的客户端」（D-19），本地用它做崩溃堆栈还原（H-07）与统计报表（H-04）。
// 注意：在线密钥（secrets）只存在构建记录和服务端，不进安装包。
import { existsSync, readFileSync, writeFileSync, readdirSync } from 'fs'
import { readMaybeSealed, writeMaybeSealed } from './secure-store.mjs'
import { join } from 'path'
import { randomBytes } from 'crypto'
import { SHIELD_DIR, ensureDir } from './util.mjs'

export const BUILDS_DIR = process.env.SHIELD_BUILDS_DIR || join(SHIELD_DIR, 'builds')
const CURRENT = () => join(BUILDS_DIR, 'current.json')

export const buildDir = (id) => ensureDir(join(BUILDS_DIR, id))

/**
 * 构建号：YYYYMMDD-<4 位随机><4 位标记>。发布引擎里标记由原生守护模块按授权号计算（构建号水印：每个加固包都带构建号，
 * 厂商用 scripts/watermark.mjs 可据此追溯加固包来自哪份授权）；开发仓库 / 开源版里标记也是随机数。nonceHex：调用方的 2 字节随机（十六进制）
 */
export function newBuildId(nonceHex, tag = null) {
  const date = new Date().toISOString().slice(0, 10).replace(/-/g, '')
  const nonce = String(nonceHex).slice(0, 4).padStart(4, '0')
  return `${date}-${nonce}${tag || (WM ? WM(`${date}-${nonce}`) : null) || randomBytes(2).toString('hex')}`
}
let WM = null
/** 由加载器注册水印函数（发布引擎） */
export function setWatermark(fn) {
  WM = fn
}

export function saveBuild(rec, { current = false } = {}) {
  // 服务器部署（有主密钥）时加密存放：构建记录里有在线托管密钥与混淆种子
  writeMaybeSealed(join(buildDir(rec.buildId), 'build.json'), JSON.stringify(rec, null, 2))
  if (current) writeFileSync(CURRENT(), JSON.stringify({ buildId: rec.buildId }))
}

export function loadBuild(id) {
  if (!id) {
    if (!existsSync(CURRENT())) throw new Error('没有找到当前加固记录：请先运行 shield prepare（build.mjs 会自动调用）')
    id = JSON.parse(readFileSync(CURRENT(), 'utf8')).buildId
  }
  const f = join(BUILDS_DIR, id, 'build.json')
  if (!existsSync(f)) throw new Error(`找不到加固记录 ${id}`)
  return JSON.parse(readMaybeSealed(f).toString('utf8'))
}

export function listBuilds() {
  if (!existsSync(BUILDS_DIR)) return []
  return readdirSync(BUILDS_DIR)
    .filter((d) => existsSync(join(BUILDS_DIR, d, 'build.json')))
    .map((d) => {
      try {
        return JSON.parse(readMaybeSealed(join(BUILDS_DIR, d, 'build.json')).toString('utf8'))
      } catch {
        return null
      }
    })
    .filter(Boolean)
    .sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)))
}
