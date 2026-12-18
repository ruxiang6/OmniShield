// 现场运维命令（服务器数据目录）：
//   shield admin-token --reset [--data 目录]    重置管理员令牌（新令牌只显示这一次，数据目录里只存摘要）
//   shield rekey [--data 目录]                   更换主密钥：用现在的主密钥（SHIELD_MASTER_KEY / _FILE / 数据目录 master.key）解开，
//                                                 用新主密钥（SHIELD_NEW_MASTER_KEY 或 SHIELD_NEW_MASTER_KEY_FILE）重新加密全部密文（数据目录 + 构建记录）
// 两个命令都要在服务器停止时执行。
import { createHash, randomBytes } from 'crypto'
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from 'fs'
import { basename, join, resolve } from 'path'
import { SHIELD_DIR } from './util.mjs'

const dataDir = (opt) => resolve(opt || process.env.SHIELD_DATA || join(SHIELD_DIR, 'server-data'))

export async function adminTokenReset(opt) {
  const DATA = dataDir(opt)
  if (!existsSync(join(DATA, 'config.json'))) throw new Error(`${DATA} 不是服务器数据目录（没有 config.json）`)
  const SS = await import('./secure-store.mjs')
  if (!process.env.SHIELD_MASTER_KEY && !process.env.SHIELD_MASTER_KEY_FILE && existsSync(join(DATA, 'master.key'))) process.env.SHIELD_MASTER_KEY_FILE = join(DATA, 'master.key')
  const cfg = JSON.parse(SS.readMaybeSealed(join(DATA, 'config.json')).toString('utf8'))
  const tok = randomBytes(24).toString('base64url')
  cfg.adminTokenHash = createHash('sha256').update(tok).digest('hex')
  delete cfg.adminToken
  SS.writeMaybeSealed(join(DATA, 'config.json'), JSON.stringify(cfg, null, 2))
  return tok
}

export async function rekey(opt) {
  const DATA = dataDir(opt)
  const SS = await import('./secure-store.mjs')
  if (!process.env.SHIELD_MASTER_KEY && !process.env.SHIELD_MASTER_KEY_FILE && existsSync(join(DATA, 'master.key'))) process.env.SHIELD_MASTER_KEY_FILE = join(DATA, 'master.key')
  const oldKey = SS.masterKey()
  if (!oldKey) throw new Error('没有现在的主密钥（SHIELD_MASTER_KEY / SHIELD_MASTER_KEY_FILE / 数据目录 master.key）')
  const nk = process.env.SHIELD_NEW_MASTER_KEY || (process.env.SHIELD_NEW_MASTER_KEY_FILE && existsSync(process.env.SHIELD_NEW_MASTER_KEY_FILE) ? readFileSync(process.env.SHIELD_NEW_MASTER_KEY_FILE, 'utf8') : '')
  const newKey = nk && [Buffer.from(nk.trim(), 'base64'), Buffer.from(nk.trim(), 'hex')].find((b) => b.length === 32)
  if (!newKey) throw new Error('新主密钥：设置 SHIELD_NEW_MASTER_KEY（32 字节 base64）或 SHIELD_NEW_MASTER_KEY_FILE')
  if (!existsSync(join(DATA, 'master.check')) || !SS.openSealed(readFileSync(join(DATA, 'master.check')), 'master.check', oldKey)) throw new Error('现在的主密钥解不开数据目录（master.check）：请确认用的是当前主密钥')
  const { BUILDS_DIR } = await import('./build-record.mjs')
  const files = []
  const walk = (d) => {
    if (!existsSync(d)) return
    for (const e of readdirSync(d)) {
      const p = join(d, e)
      const st = statSync(p)
      if (st.isDirectory()) {
        if (e !== 'jobs' && e !== 'cache' && e !== 'uploads') walk(p)
      } else if (SS.isSealed(readFileSync(p))) files.push(p)
    }
  }
  walk(DATA)
  if (resolve(BUILDS_DIR) !== resolve(DATA, 'builds')) walk(BUILDS_DIR)
  // 先全部解开（任何一个解不开就不动），再全部写回
  const plain = files.map((f) => {
    const p = SS.openSealed(readFileSync(f), basename(f), oldKey)
    if (!p) throw new Error(`${f} 用现在的主密钥解不开，未做任何改动`)
    return [f, p]
  })
  // 数据库里字段级加密的记录（事件 / 设备）：先换（一个事务，失败不改动任何文件），再写回文件
  const { rekeyDb } = await import('../server/store.mjs')
  const rows = rekeyDb(DATA, oldKey, newKey)
  for (const [f, p] of plain) writeFileSync(f, SS.seal(p, basename(f), newKey), { mode: 0o600 })
  return { files: plain.length, rows }
}

/**
 * 查看 / 修改数据目录里加密存放的文件（配置是密文，不能直接用编辑器改）：
 *   shield datafile cat config.json [--data 目录]          解密输出
 *   shield datafile put config.json [--data 目录] < 新内容    校验 JSON 后加密写回（服务器 1 秒内读到新配置）
 */
export async function dataFile(sub, name, opt) {
  const DATA = dataDir(opt)
  if (!/^[\w.-]+$/.test(String(name || '')) || name === 'master.key') throw new Error('文件名不对（只能是数据目录下的文件名，如 config.json、riskctl.json）')
  const SS = await import('./secure-store.mjs')
  if (!process.env.SHIELD_MASTER_KEY && !process.env.SHIELD_MASTER_KEY_FILE && existsSync(join(DATA, 'master.key'))) process.env.SHIELD_MASTER_KEY_FILE = join(DATA, 'master.key')
  const f = join(DATA, name)
  if (sub === 'cat') {
    if (!existsSync(f)) throw new Error(`${f} 不存在`)
    return SS.readMaybeSealed(f).toString('utf8')
  }
  if (sub === 'put') {
    const chunks = []
    for await (const c of process.stdin) chunks.push(c)
    const text = Buffer.concat(chunks).toString('utf8')
    if (/\.json$/.test(name)) JSON.parse(text)
    SS.writeMaybeSealed(f, text)
    return `已写回 ${f}${SS.masterKey() ? '（加密）' : ''}`
  }
  throw new Error('用法：shield datafile cat|put <文件名> [--data 数据目录]')
}
