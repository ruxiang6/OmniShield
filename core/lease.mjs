// 在线租约（可选，默认关闭）：授权里带 lease = { url, hours } 时，授权本身不含引擎密钥，引擎要定期向授权服务器领取短期租约
// （SLBLS1.<内容>.<厂商签名>：授权号、本机机器码、引擎密钥编号、到期时间、按本机机器码加密的引擎密钥），过期 / 吊销由服务端决定。
// 原生守护模块验租约签名、对应的授权、本机、期限，再解出引擎密钥。没有网络的环境用厂商签发的离线续期文件（shield license lease <文件>）。
// 租约存放：$SHIELD_HOME/lease.slb（或环境变量 SHIELD_LEASE：内容或路径）。剩余有效期不到一半时自动续租；续租失败但旧租约还有效时继续用。
import { createPublicKey, verify } from 'crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs'
import { homedir } from 'os'
import { join } from 'path'

const HOME = process.env.SHIELD_HOME || join(homedir(), '.slb-shield')
const LEASE_FILE = () => join(HOME, 'lease.slb')

/** 当前租约（内容），没有返回 '' */
export function findLease() {
  const e = process.env.SHIELD_LEASE
  if (e) return e.trim().startsWith('SLBLS1.') ? e.trim() : existsSync(e) ? readFileSync(e, 'utf8').trim() : ''
  return existsSync(LEASE_FILE()) ? readFileSync(LEASE_FILE(), 'utf8').trim() : ''
}

/** 解析租约并验签（公钥与授权同一把）；不查期限 */
export function parseLease(token, pubDerB64) {
  const t = String(token || '').replace(/\s+/g, '')
  const [p, b, s] = t.split('.')
  if (p !== 'SLBLS1' || !b || !s) return { ok: false, reason: '租约格式不对' }
  let good = false
  try {
    good = verify(null, Buffer.from(`${p}.${b}`), createPublicKey({ key: Buffer.from(pubDerB64, 'base64'), format: 'der', type: 'spki' }), Buffer.from(s, 'base64url'))
  } catch {}
  if (!good) return { ok: false, reason: '租约签名无效' }
  try {
    return { ok: true, token: t, body: JSON.parse(Buffer.from(b, 'base64url').toString('utf8')) }
  } catch {
    return { ok: false, reason: '租约内容损坏' }
  }
}

export function installLease(token, pubDerB64) {
  const r = parseLease(token, pubDerB64)
  if (!r.ok) return r
  mkdirSync(HOME, { recursive: true })
  writeFileSync(LEASE_FILE(), r.token + '\n', { mode: 0o600 })
  return { ...r, path: LEASE_FILE() }
}

/**
 * 需要时续租：授权没有 lease → 返回 ''（不用租约）；有 → 返回可用的租约内容，拿不到抛错（说明原因）
 *   licToken：授权内容；lic：授权内容解析结果；machine：本机机器码；pub：授权公钥
 */
export async function ensureLease(licToken, lic, machine, pub, now = Date.now()) {
  if (!lic || !lic.lease) return ''
  const cur = parseLease(findLease(), pub)
  const valid = cur.ok && cur.body.lic === lic.id && cur.body.machine === machine && cur.body.exp > now
  const hours = Math.max(1, +lic.lease.hours || 72)
  if (valid && cur.body.exp - now > (hours * 3600_000) / 2) return cur.token
  let why = ''
  if (lic.lease.url) {
    try {
      const ctl = new AbortController()
      const timer = setTimeout(() => ctl.abort(), 15000)
      const r = await fetch(`${String(lic.lease.url).replace(/\/+$/, '')}/api/lease`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ license: licToken.replace(/\s+/g, ''), machine }), signal: ctl.signal })
      clearTimeout(timer)
      const j = await r.json().catch(() => ({}))
      if (r.ok && j.lease) {
        const ins = installLease(j.lease, pub)
        if (ins.ok) return ins.token
        why = ins.reason
      } else why = j.error || `HTTP ${r.status}`
    } catch (e) {
      why = e.name === 'AbortError' ? '连接超时' : e.message
    }
  } else why = '授权里没有授权服务器地址'
  if (valid) return cur.token // 续租失败，旧租约还有效：继续用
  throw new Error(`商业授权：本授权需要在线租约，领取失败（${why}）：请确认能访问授权服务器 ${lic.lease.url || ''}，或向供应商申请离线续期文件（shield license lease <文件>）`)
}
