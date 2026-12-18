// 服务端存储（BK-082）：SQLite（Node 自带 node:sqlite，零第三方依赖）——事件表 + 设备表，WAL、批量事务写入；
// 运行环境没有 node:sqlite（如 Electron 客户端内置的 Node）时退回 JSON 文件（devices.json + events.jsonl），接口一致
import { appendFileSync, existsSync, readFileSync, renameSync, writeFileSync } from 'fs'
import { join } from 'path'
import { createRequire } from 'module'
import { masterKey, seal, openSealed, readMaybeSealed, writeMaybeSealed } from '../core/secure-store.mjs'

const require = createRequire(import.meta.url)

// 字段级加密（服务器部署有主密钥时）：事件 / 设备记录的 JSON 内容用主密钥 AES-256-GCM 加密存成「E1:base64」，附加数据 = 表名；
// 查询要用的列（时间、类型、设备号、构建号、检测项、风险代码、是否被改）保持明文；老的明文记录照常可读，后台分批转成密文
export function encBody(obj, aad, key = masterKey()) {
  const j = JSON.stringify(obj)
  return key ? 'E1:' + seal(Buffer.from(j), aad, key).toString('base64') : j
}
export function decBody(s, aad, key = masterKey()) {
  if (typeof s === 'string' && s.startsWith('E1:')) {
    const p = openSealed(Buffer.from(s.slice(3), 'base64'), aad, key)
    if (!p) throw new Error(`数据库记录（${aad}）解不开：主密钥不对或记录被改动`)
    return JSON.parse(p.toString('utf8'))
  }
  return JSON.parse(s)
}

export function createStore(DATA, { cacheMax = 100_000 } = {}) {
  let sqlite = null
  try {
    if (process.env.SHIELD_STORE !== 'json') sqlite = require('node:sqlite')
  } catch {}
  return sqlite ? sqliteStore(DATA, sqlite, cacheMax) : jsonStore(DATA)
}

function sqliteStore(DATA, { DatabaseSync }, cacheMax) {
  const db = new DatabaseSync(join(DATA, 'shield.db'))
  db.exec(`PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, type TEXT NOT NULL, device TEXT, build TEXT, name TEXT, body TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS events_type ON events(type);
    CREATE INDEX IF NOT EXISTS events_device ON events(device);
    CREATE INDEX IF NOT EXISTS events_at ON events(at);
    CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, last TEXT, license TEXT, body TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS devices_last ON devices(last);
    CREATE INDEX IF NOT EXISTS devices_license ON devices(license);`)
  // 新增明文查询列（老库补列并回填）：风险代码、设备是否被改——原来从 body 里 json_extract，body 加密后不能再这样查
  const cols = (t) => new Set(db.prepare(`PRAGMA table_info(${t})`).all().map((c) => c.name))
  if (!cols('events').has('code')) {
    db.exec('ALTER TABLE events ADD COLUMN code TEXT')
    db.exec("UPDATE events SET code = json_extract(body, '$.code') WHERE body NOT LIKE 'E1:%'")
  }
  if (!cols('devices').has('tampered')) {
    db.exec('ALTER TABLE devices ADD COLUMN tampered INTEGER NOT NULL DEFAULT 0')
    db.exec("UPDATE devices SET tampered = CASE WHEN json_array_length(json_extract(body, '$.tampered')) > 0 THEN 1 ELSE 0 END WHERE body NOT LIKE 'E1:%'")
  }
  // 旧版 JSON 数据一次性导入
  if (existsSync(join(DATA, 'devices.json')) && !db.prepare('SELECT 1 FROM devices LIMIT 1').get()) {
    try {
      const old = JSON.parse(readFileSync(join(DATA, 'devices.json'), 'utf8'))
      const ins = db.prepare('INSERT OR REPLACE INTO devices (id, last, license, body) VALUES (?, ?, ?, ?)')
      db.exec('BEGIN')
      for (const [id, d] of Object.entries(old)) ins.run(id, d.last || '', d.licenseId || null, encBody(d, 'devices'))
      db.exec('COMMIT')
    } catch {}
  }
  const insEv = db.prepare('INSERT INTO events (at, type, device, build, name, code, body) VALUES (?, ?, ?, ?, ?, ?, ?)')
  const upDev = db.prepare('INSERT INTO devices (id, last, license, tampered, body) VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET last = excluded.last, license = excluded.license, tampered = excluded.tampered, body = excluded.body')
  const getDev = db.prepare('SELECT body FROM devices WHERE id = ?')
  const evQ = []
  const dirty = new Set()
  const cache = new Map() // 设备缓存（最近使用在后）
  let timer = null
  let closed = false // 关闭后仍在处理的请求可能还会写审计：不再挂定时器、不再访问已关闭的数据库
  const flush = () => {
    if (timer) {
      clearTimeout(timer)
      timer = null
    }
    if (closed || (!evQ.length && !dirty.size)) return
    db.exec('BEGIN')
    try {
      for (const e of evQ.splice(0)) insEv.run(e.at, e.type, e.device || null, e.buildId || null, e.name || null, e.code == null ? null : String(e.code), encBody(e, 'events'))
      for (const id of dirty) {
        const d = cache.get(id)
        if (d) upDev.run(id, d.last || '', d.licenseId || null, Array.isArray(d.tampered) && d.tampered.length ? 1 : 0, encBody(d, 'devices'))
      }
      dirty.clear()
      db.exec('COMMIT')
    } catch (e) {
      db.exec('ROLLBACK')
      throw e
    }
  }
  const later = () => {
    if (closed) return
    if (evQ.length >= 500 || dirty.size >= 500) flush()
    else if (!timer) timer = setTimeout(flush, 50)
  }
  const device = (id) => {
    let d = cache.get(id)
    if (d) {
      cache.delete(id)
      cache.set(id, d)
      return d
    }
    const r = getDev.get(id)
    if (!r) return null
    d = decBody(r.body, 'devices')
    cache.set(id, d)
    if (cache.size > cacheMax) {
      for (const k of cache.keys()) {
        if (dirty.has(k)) continue
        cache.delete(k)
        if (cache.size <= cacheMax * 0.9) break
      }
    }
    return d
  }
  // 有主密钥时把老的明文记录分批转成密文（后台进行，不挡请求）。secure_delete：被覆盖 / 删除的内容清零（否则旧明文还留在空闲页里）；
  // 迁移完成后截断 WAL 并 VACUUM 重建库文件，老明文彻底不留
  if (masterKey()) {
    // 只在迁移老明文期间开 secure_delete（之后写入的都是密文，旧密文残留无妨；常开会拖慢写入）
    const plainLeft = db.prepare("SELECT 1 FROM events WHERE body NOT LIKE 'E1:%' UNION ALL SELECT 1 FROM devices WHERE body NOT LIKE 'E1:%' LIMIT 1").get()
    if (plainLeft) db.exec('PRAGMA secure_delete = ON')
    let migrated = 0
    const pick = (t) => db.prepare(`SELECT id, body FROM ${t} WHERE body NOT LIKE 'E1:%' LIMIT 2000`)
    const upd = { events: db.prepare('UPDATE events SET body = ? WHERE id = ?'), devices: db.prepare('UPDATE devices SET body = ? WHERE id = ?') }
    const step = () => {
      if (closed) return
      let n = 0
      db.exec('BEGIN')
      try {
        for (const t of ['events', 'devices'])
          for (const r of pick(t).all()) {
            upd[t].run(encBody(JSON.parse(r.body), t), r.id)
            n++
          }
        db.exec('COMMIT')
      } catch {
        db.exec('ROLLBACK')
        return
      }
      migrated += n
      if (n) {
        const t = setTimeout(step, 20)
        if (t.unref) t.unref()
      } else if (migrated) {
        try {
          db.exec('PRAGMA wal_checkpoint(TRUNCATE)')
          db.exec('VACUUM')
          db.exec('PRAGMA wal_checkpoint(TRUNCATE)')
        } catch {}
        db.exec('PRAGMA secure_delete = OFF')
      }
    }
    const t0 = setTimeout(step, 200)
    if (t0.unref) t0.unref()
  }
  return {
    kind: 'sqlite',
    event(e) {
      evQ.push({ at: new Date().toISOString(), ...e })
      later()
    },
    events(limit = 300, type) {
      flush()
      const rows = type ? db.prepare('SELECT body FROM events WHERE type = ? ORDER BY id DESC LIMIT ?').all(type, limit) : db.prepare('SELECT body FROM events ORDER BY id DESC LIMIT ?').all(limit)
      return rows.map((r) => decBody(r.body, 'events'))
    },
    /** 时间范围内的事件（取证统计用）：from / to 为 ISO 时间（含 from、不含 to），按时间正序 */
    eventsRange(from, to, limit = 500_000) {
      flush()
      return db.prepare('SELECT body FROM events WHERE at >= ? AND at < ? ORDER BY id LIMIT ?').all(from, to, limit).map((r) => decBody(r.body, 'events'))
    },
    /** 某台设备的全部事件（按时间正序） */
    deviceEvents(id, limit = 5000) {
      flush()
      return db.prepare('SELECT body FROM (SELECT id, body FROM events WHERE device = ? ORDER BY id DESC LIMIT ?) ORDER BY id').all(id, limit).map((r) => decBody(r.body, 'events'))
    },
    count(type) {
      flush()
      return (type ? db.prepare('SELECT count(*) n FROM events WHERE type = ?').get(type) : db.prepare('SELECT count(*) n FROM events').get()).n
    },
    countByName(type, limit = 5000) {
      flush()
      return db.prepare('SELECT name, code, count(*) n FROM (SELECT name, code FROM events WHERE type = ? ORDER BY id DESC LIMIT ?) GROUP BY name, code').all(type, limit)
    },
    device,
    touch(id, patch) {
      const d = device(id) || { first: new Date().toISOString(), risks: 0 }
      Object.assign(d, patch)
      cache.set(id, d)
      dirty.add(id)
      later()
      return d
    },
    devices(limit = 1000) {
      flush()
      const out = {}
      for (const r of db.prepare('SELECT id, body FROM devices ORDER BY last DESC LIMIT ?').all(limit)) out[r.id] = decBody(r.body, 'devices')
      return out
    },
    deviceStats() {
      flush()
      const day = new Date(Date.now() - 86400_000).toISOString()
      return {
        total: db.prepare('SELECT count(*) n FROM devices').get().n,
        activeToday: db.prepare('SELECT count(*) n FROM devices WHERE last >= ?').get(day).n,
        tampered: db.prepare('SELECT count(*) n FROM devices WHERE tampered = 1').get().n
      }
    },
    licenseDevices(lic, except) {
      flush()
      return db.prepare('SELECT count(*) n FROM devices WHERE license = ? AND id != ?').get(lic, except || '').n
    },
    flush,
    close() {
      if (closed) return
      flush()
      closed = true
      db.close()
    }
  }
}

function jsonStore(DATA) {
  const F = (n) => join(DATA, n)
  let devices = {}
  try {
    devices = JSON.parse(readMaybeSealed(F('devices.json')).toString('utf8'))
  } catch {}
  let t = null
  const save = () => {
    if (t) return
    t = setTimeout(() => {
      t = null
      writeMaybeSealed(F('devices.json'), JSON.stringify(devices, null, 2))
    }, 1000)
  }
  const all = () => (existsSync(F('events.jsonl')) ? readFileSync(F('events.jsonl'), 'utf8').split('\n').filter(Boolean).map((l) => decBody(l, 'events')) : [])
  return {
    kind: 'json',
    event(e) {
      appendFileSync(F('events.jsonl'), encBody({ at: new Date().toISOString(), ...e }, 'events') + '\n')
    },
    events(limit = 300, type) {
      return all()
        .filter((e) => !type || e.type === type)
        .slice(-limit)
        .reverse()
    },
    eventsRange(from, to, limit = 500_000) {
      return all().filter((e) => e.at >= from && e.at < to).slice(0, limit)
    },
    deviceEvents(id, limit = 5000) {
      return all().filter((e) => e.device === id).slice(-limit)
    },
    count(type) {
      return all().filter((e) => !type || e.type === type).length
    },
    countByName(type, limit = 5000) {
      const m = {}
      for (const e of all().filter((x) => x.type === type).slice(-limit)) {
        const k = `${e.code} ${e.name}`
        m[k] = m[k] || { name: e.name, code: e.code, n: 0 }
        m[k].n++
      }
      return Object.values(m)
    },
    device: (id) => devices[id] || null,
    touch(id, patch) {
      const d = (devices[id] ||= { first: new Date().toISOString(), risks: 0 })
      Object.assign(d, patch)
      save()
      return d
    },
    devices: () => devices,
    deviceStats() {
      const dv = Object.values(devices)
      return { total: dv.length, activeToday: dv.filter((d) => Date.now() - Date.parse(d.last) < 86400_000).length, tampered: dv.filter((d) => d.tampered?.length).length }
    },
    licenseDevices: (lic, except) => Object.entries(devices).filter(([id, d]) => d.licenseId === lic && id !== except).length,
    flush() {},
    close() {
      if (t) {
        clearTimeout(t)
        writeMaybeSealed(F('devices.json'), JSON.stringify(devices, null, 2))
      }
    }
  }
}

/** 更换主密钥（shield rekey）：数据库里加密的记录用旧密钥解开、新密钥重新加密（一个事务，失败不改动）；JSON 存储的 events.jsonl 同样处理 */
export function rekeyDb(DATA, oldKey, newKey) {
  let n = 0
  const dbf = join(DATA, 'shield.db')
  if (existsSync(dbf)) {
    const { DatabaseSync } = require('node:sqlite')
    const db = new DatabaseSync(dbf)
    try {
      db.exec('PRAGMA secure_delete = ON') // 旧密钥加密的内容不留在空闲页里
      db.exec('BEGIN')
      for (const t of ['events', 'devices']) {
        const upd = db.prepare(`UPDATE ${t} SET body = ? WHERE id = ?`)
        for (const r of db.prepare(`SELECT id, body FROM ${t} WHERE body LIKE 'E1:%'`).all()) {
          upd.run(encBody(decBody(r.body, t, oldKey), t, newKey), r.id)
          n++
        }
      }
      db.exec('COMMIT')
      db.exec('PRAGMA wal_checkpoint(TRUNCATE)')
      db.exec('VACUUM')
    } catch (e) {
      try {
        db.exec('ROLLBACK')
      } catch {}
      throw e
    } finally {
      db.close()
    }
  }
  const ev = join(DATA, 'events.jsonl')
  if (existsSync(ev)) {
    const lines = readFileSync(ev, 'utf8').split('\n').filter(Boolean).map((l) => (l.startsWith('E1:') ? (n++, encBody(decBody(l, 'events', oldKey), 'events', newKey)) : l))
    writeFileSync(ev + '.tmp', lines.join('\n') + '\n', { mode: 0o600 })
    renameSync(ev + '.tmp', ev)
  }
  return n
}
