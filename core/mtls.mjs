// 客户端证书双向认证（E-08）的证书工具：openssl 生成
//   客户端 CA（client-ca.crt / .key，服务端 config.json 的 tls.clientCa）、
//   服务端证书（server.crt / .key，带 SAN；没有正式证书的自建 / 测试环境用，客户端用 server-ca.crt 信任它）、
//   应用客户端证书（<名称>.p12 给安卓，<名称>.crt + .key 给鸿蒙；CN = 应用包名，由客户端 CA 签发）
import { execFileSync } from 'child_process'
import { existsSync, mkdirSync, writeFileSync } from 'fs'
import { join } from 'path'
import { randomBytes } from 'crypto'

const ossl = (dir, ...a) => execFileSync('openssl', a, { cwd: dir, stdio: 'pipe' })
const ecKey = (dir, f) => ossl(dir, 'ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', f)

/** 客户端 CA + 服务端证书（hosts：域名 / IP，写进 SAN）。已存在则复用 */
export function initMtls(dir, hosts = ['localhost', '127.0.0.1']) {
  mkdirSync(dir, { recursive: true })
  if (!existsSync(join(dir, 'client-ca.key'))) {
    ecKey(dir, 'client-ca.key')
    ossl(dir, 'req', '-x509', '-new', '-key', 'client-ca.key', '-sha256', '-days', '3650', '-subj', '/O=OmniShield/CN=OmniShield Client CA', '-out', 'client-ca.crt')
  }
  if (!existsSync(join(dir, 'server.key'))) {
    ecKey(dir, 'server-ca.key')
    ossl(dir, 'req', '-x509', '-new', '-key', 'server-ca.key', '-sha256', '-days', '3650', '-subj', '/O=OmniShield/CN=OmniShield Server CA', '-out', 'server-ca.crt')
    ecKey(dir, 'server.key')
    ossl(dir, 'req', '-new', '-key', 'server.key', '-subj', `/O=OmniShield/CN=${hosts[0]}`, '-out', 'server.csr')
    writeFileSync(join(dir, 'server.ext'), `subjectAltName=${hosts.map((h) => (/^[\d.]+$|:/.test(h) ? `IP:${h}` : `DNS:${h}`)).join(',')}\nextendedKeyUsage=serverAuth\n`)
    ossl(dir, 'x509', '-req', '-in', 'server.csr', '-CA', 'server-ca.crt', '-CAkey', 'server-ca.key', '-CAcreateserial', '-days', '825', '-sha256', '-extfile', 'server.ext', '-out', 'server.crt')
  }
  return { clientCa: join(dir, 'client-ca.crt'), serverCert: join(dir, 'server.crt'), serverKey: join(dir, 'server.key'), serverCa: join(dir, 'server-ca.crt') }
}

/** 给一个应用签发客户端证书：返回 p12 路径与口令、PEM 证书与私钥路径 */
export function issueClient(dir, name, days = 825) {
  const b = name.replace(/[^\w.-]/g, '_')
  ecKey(dir, `${b}.key`)
  ossl(dir, 'req', '-new', '-key', `${b}.key`, '-subj', `/O=OmniShield/CN=${name}`, '-out', `${b}.csr`)
  writeFileSync(join(dir, `${b}.ext`), 'extendedKeyUsage=clientAuth\n')
  ossl(dir, 'x509', '-req', '-in', `${b}.csr`, '-CA', 'client-ca.crt', '-CAkey', 'client-ca.key', '-CAcreateserial', '-days', String(days), '-sha256', '-extfile', `${b}.ext`, '-out', `${b}.crt`)
  const pass = randomBytes(12).toString('base64url')
  // 安卓 KeyStore 读老式 PBE（OpenSSL 3+ 的 -legacy）兼容性最好；不支持 -legacy 的 openssl / LibreSSL 退回默认
  const args = ['pkcs12', '-export', '-inkey', `${b}.key`, '-in', `${b}.crt`, '-name', 'client', '-passout', `pass:${pass}`, '-out', `${b}.p12`]
  try {
    ossl(dir, args[0], '-legacy', ...args.slice(1))
  } catch {
    ossl(dir, ...args)
  }
  return { p12: join(dir, `${b}.p12`), pass, cert: join(dir, `${b}.crt`), key: join(dir, `${b}.key`) }
}
