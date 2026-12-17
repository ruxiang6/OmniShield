// 在线租约服务（厂商授权服务器才开：SHIELD_VENDOR_MODE=1 + 厂商私钥 SHIELD_VENDOR_KEY + 引擎密钥 SHIELD_ENGINE_KEY）：
//   POST /api/lease { license, machine } → { lease }：验授权签名、期限、需要租约（lease）、绑定机器、是否被吊销，
//   签发短期租约（到期 = min(现在 + lease.hours, 授权到期)），引擎密钥按本机机器码加密后放进租约；每次签发记审计。
//   管理：GET /api/admin/leases（最近签发）、POST /api/admin/lease-revoke { id, undo }（吊销 / 恢复某份授权的租约）。
// makeLease 也给离线续期工具（scripts/lease-issue.mjs）用。
import { appendFileSync, existsSync, readFileSync } from 'fs'
import { createCipheriv, createPrivateKey, hkdfSync, randomBytes, sign } from 'crypto'
import { join } from 'path'

/** 签一份租约：lic（授权内容）、machine（机器码）、ek（{ kid, key }）、hours、privateKeyPem */
export function makeLease({ lic, machine, ek, hours = 72, privateKeyPem, now = Date.now() }) {
  const secret = Buffer.from(hkdfSync('sha256', Buffer.from(ek.key, 'base64url'), Buffer.alloc(0), 'slb-native|lease', 32))
  const km = Buffer.from(hkdfSync('sha256', secret, Buffer.from(machine), `slb-lease|${ek.kid}`, 32))
  const iv = randomBytes(12)
  const c = createCipheriv('aes-256-gcm', km, iv)
  c.setAAD(Buffer.from('lease'))
  const ct = Buffer.concat([c.update(Buffer.from(ek.key, 'base64url')), c.final()])
  const exp = Math.min(now + Math.max(1, hours) * 3600_000, lic.expires)
  const body = Buffer.from(JSON.stringify({ v: 1, lic: lic.id, machine, kid: ek.kid, iat: now, exp, ck: Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64url') })).toString('base64url')
  return { token: `SLBLS1.${body}.${sign(null, Buffer.from(`SLBLS1.${body}`), createPrivateKey(privateKeyPem)).toString('base64url')}`, exp }
}

export async function createLeaseService({ DATA, readJson, writeJson, event }) {
  if (process.env.SHIELD_VENDOR_MODE !== '1') return null
  const vk = process.env.SHIELD_VENDOR_KEY
  const ekf = process.env.SHIELD_ENGINE_KEY
  if (!vk || !ekf || !existsSync(vk) || !existsSync(ekf)) {
    console.error('! 厂商授权服务器：SHIELD_VENDOR_KEY / SHIELD_ENGINE_KEY 未配置或文件不存在，在线租约不可用')
    return null
  }
  const { parseLicense } = await import('../core/license.mjs')
  const pem = readFileSync(vk, 'utf8')
  const ek = JSON.parse(readFileSync(ekf, 'utf8'))
  const revoked = () => readJson('lease-revoked.json', [])
  return {
    issue(body, ip) {
      const p = parseLicense(String(body.license || ''))
      if (!p.ok) return { status: 400, error: p.reason }
      const lic = p.lic
      const machine = String(body.machine || '')
      if (!/^[0-9A-F]{4}(-[0-9A-F]{4}){5}$/.test(machine)) return { status: 400, error: '机器码格式不对' }
      if (!lic.lease) return { status: 400, error: '本授权不是在线租约授权' }
      if (Date.now() >= lic.expires) return { status: 403, error: '授权已到期' }
      if ((lic.machines || []).length && !lic.machines.includes(machine)) return { status: 403, error: '本机不在授权绑定的机器里' }
      if (revoked().includes(lic.id)) return { status: 403, error: '本授权已被供应商停用，请联系供应商' }
      const { token, exp } = makeLease({ lic, machine, ek, hours: +lic.lease.hours || 72, privateKeyPem: pem })
      appendFileSync(join(DATA, 'leases.jsonl'), JSON.stringify({ at: new Date().toISOString(), lic: lic.id, customer: lic.customer, machine, ip, exp }) + '\n')
      event({ type: 'lease', lic: lic.id, machine })
      return { status: 200, lease: token, exp }
    },
    recent(n = 200) {
      const f = join(DATA, 'leases.jsonl')
      return existsSync(f) ? readFileSync(f, 'utf8').trim().split('\n').filter(Boolean).slice(-n).reverse().map((l) => JSON.parse(l)) : []
    },
    revoke(id, undo) {
      const r = revoked().filter((x) => x !== id)
      if (!undo) r.push(id)
      writeJson('lease-revoked.json', r)
      event({ type: 'admin', action: undo ? 'lease-unrevoke' : 'lease-revoke', id })
      return r
    }
  }
}
