// 服务端存储（BK-082）：SQLite（Node 自带 node:sqlite，零第三方依赖）——事件表 + 设备表，WAL、批量事务写入；
// 运行环境没有 node:sqlite（如 Electron 客户端内置的 Node）时退回 JSON 文件（devices.json + events.jsonl），接口一致
import { appendFileSync, existsSync, readFileSync, writeFileSync } from 'fs'
import { join } from 'path'
import { createRequire } from 'module'

const require = createRequire(import.meta.url)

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
  // 旧版 JSON 数据一次性导入
  if (existsSync(join(DATA, 'devices.json')) && !db.prepare('SELECT 1 FROM devices LIMIT 1').get()) {
    try {
      const old = JSON.parse(readFileSync(join(DATA, 'devices.json'), 'utf8'))
      const ins = db.prepare('INSERT OR REPLACE INTO devices (id, last, license, body) VALUES (?, ?, ?, ?)')
      db.exec('BEGIN')
      for (const [id, d] of Object.entries(old)) ins.run(id, d.last || '', d.licenseId || null, JSON.stringify(d))
      db.exec('COMMIT')
    } catch {}
  }
  const insEv = db.prepare('INSERT INTO events (at, type, device, build, name, body) VALUES (?, ?, ?, ?, ?, ?)')
  const upDev = db.prepare('INSERT INTO devices (id, last, license, body) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET last = excluded.last, license = excluded.license, body = excluded.body')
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
      for (const e of evQ.splice(0)) insEv.run(e.at, e.type, e.device || null, e.buildId || null, e.name || null, JSON.stringify(e))
      for (const id of dirty) {
        const d = cache.get(id)
        if (d) upDev.run(id, d.last || '', d.licenseId || null, JSON.stringify(d))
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
    d = JSON.parse(r.body)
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
  return {
    kind: 'sqlite',
    event(e) {
      evQ.push({ at: new Date().toISOString(), ...e })
      later()
    },
    events(limit = 300, type) {
      flush()
      const rows = type ? db.prepare('SELECT body FROM events WHERE type = ? ORDER BY id DESC LIMIT ?').all(type, limit) : db.prepare('SELECT body FROM events ORDER BY id DESC LIMIT ?').all(limit)
      return rows.map((r) => JSON.parse(r.body))
    },
    /** 时间范围内的事件（取证统计用）：from / to 为 ISO 时间（含 from、不含 to），按时间正序 */
    eventsRange(from, to, limit = 500_000) {
      flush()
      return db.prepare('SELECT body FROM events WHERE at >= ? AND at < ? ORDER BY id LIMIT ?').all(from, to, limit).map((r) => JSON.parse(r.body))
    },
    /** 某台设备的全部事件（按时间正序） */
    deviceEvents(id, limit = 5000) {
      flush()
      return db.prepare('SELECT body FROM (SELECT id, body FROM events WHERE device = ? ORDER BY id DESC LIMIT ?) ORDER BY id').all(id, limit).map((r) => JSON.parse(r.body))
    },
    count(type) {
      flush()
      return (type ? db.prepare('SELECT count(*) n FROM events WHERE type = ?').get(type) : db.prepare('SELECT count(*) n FROM events').get()).n
    },
    countByName(type, limit = 5000) {
      flush()
      return db.prepare('SELECT name, json_extract(body, \'$.code\') code, count(*) n FROM (SELECT * FROM events WHERE type = ? ORDER BY id DESC LIMIT ?) GROUP BY name, code').all(type, limit)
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
      for (const r of db.prepare('SELECT id, body FROM devices ORDER BY last DESC LIMIT ?').all(limit)) out[r.id] = JSON.parse(r.body)
      return out
    },
    deviceStats() {
      flush()
      const day = new Date(Date.now() - 86400_000).toISOString()
      return {
        total: db.prepare('SELECT count(*) n FROM devices').get().n,
        activeToday: db.prepare('SELECT count(*) n FROM devices WHERE last >= ?').get(day).n,
        tampered: db.prepare("SELECT count(*) n FROM devices WHERE json_extract(body, '$.tampered') IS NOT NULL AND json_array_length(json_extract(body, '$.tampered')) > 0").get().n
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
    devices = JSON.parse(readFileSync(F('devices.json'), 'utf8'))
  } catch {}
  let t = null
  const save = () => {
    if (t) return
    t = setTimeout(() => {
      t = null
      writeFileSync(F('devices.json'), JSON.stringify(devices, null, 2))
    }, 1000)
  }
  const all = () => (existsSync(F('events.jsonl')) ? readFileSync(F('events.jsonl'), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)) : [])
  return {
    kind: 'json',
    event(e) {
      appendFileSync(F('events.jsonl'), JSON.stringify({ at: new Date().toISOString(), ...e }) + '\n')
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
        writeFileSync(F('devices.json'), JSON.stringify(devices, null, 2))
      }
    }
  }
}
