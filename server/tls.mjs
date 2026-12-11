// 服务端 TLS / 客户端证书双向认证（自查表 E-08 / JR/T 0092 通信安全）：
//   config.json 的 tls：{ "cert": "server.crt", "key": "server.key", "clientCa": "client-ca.crt" }（相对数据目录）
//   配了 cert / key 就直接起 HTTPS；再配 clientCa 时，客户端接口（/api/v1/*）必须出示由该 CA 签发的客户端证书，
//   控制台、管理接口、加固工具页不强制（同一端口，浏览器无需客户端证书）。放在 nginx 后面时改由 nginx 校验（见 deploy/server/nginx.conf.example）
import http from 'http'
import https from 'https'
import { readFileSync } from 'fs'
import { isAbsolute, join } from 'path'

export function createServerFor(cfg, dataDir, handler) {
  const t = cfg?.tls
  if (!t?.cert || !t?.key) return http.createServer(handler)
  const f = (p) => readFileSync(isAbsolute(p) ? p : join(dataDir, p))
  return https.createServer({ cert: f(t.cert), key: f(t.key), ...(t.clientCa ? { ca: f(t.clientCa), requestCert: true, rejectUnauthorized: false } : {}), minVersion: 'TLSv1.2' }, handler)
}

/** 客户端接口的证书检查：没配 clientCa 时不要求；配了则必须是该 CA 签发、在有效期内的证书。返回 { ok, cn } */
export function clientCert(req, cfg) {
  if (!cfg?.tls?.clientCa) return { ok: true, cn: null }
  const s = req.socket
  const c = typeof s.getPeerCertificate === 'function' ? s.getPeerCertificate() : null
  return { ok: s.authorized === true && !!c?.subject, cn: c?.subject?.CN || null, reason: s.authorizationError || (c?.subject ? null : 'no-cert') }
}
