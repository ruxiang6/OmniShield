// 按 hvigor DecipherUtil 的逆过程生成签名口令密文（DevEco「签名配置」写进 build-profile.json5 的格式）：
// material/fd/{3 个目录各 1 个 16 字节文件}、material/ac/{盐}、material/ce/{用根密钥加密的工作密钥}；口令 = hex(AES-128-GCM(工作密钥))
import { createCipheriv, pbkdf2Sync, randomBytes } from 'crypto'
import { mkdirSync, writeFileSync } from 'fs'
import { join } from 'path'
const COMPONENT = Buffer.from(new Int8Array([49, 243, 9, 115, 214, 175, 91, 184, 211, 190, 177, 88, 101, 131, 192, 119]).buffer)
const seal = (key, data) => {
  const iv = randomBytes(12)
  const c = createCipheriv('aes-128-gcm', key, iv)
  const ct = Buffer.concat([c.update(data), c.final()])
  const len = Buffer.alloc(4)
  len.writeUInt32BE(ct.length + 16)
  return Buffer.concat([len, iv, ct, c.getAuthTag()])
}
export function devecoMaterial(dir, passwords) {
  const m = join(dir, 'material')
  const fd = [randomBytes(16), randomBytes(16), randomBytes(16)]
  fd.forEach((b, i) => { mkdirSync(join(m, 'fd', String(i)), { recursive: true }); writeFileSync(join(m, 'fd', String(i), 'k'), b) })
  const salt = randomBytes(16)
  mkdirSync(join(m, 'ac'), { recursive: true }); writeFileSync(join(m, 'ac', 's'), salt)
  let x = Buffer.alloc(16)
  for (const b of [...fd, COMPONENT]) x = Buffer.from(x.map((v, i) => v ^ b[i]))
  const root = pbkdf2Sync(x.toString(), salt, 10000, 16, 'sha256')
  const work = randomBytes(16)
  mkdirSync(join(m, 'ce'), { recursive: true }); writeFileSync(join(m, 'ce', 'w'), seal(root, work))
  return passwords.map((p) => seal(work, Buffer.from(p, 'utf8')).toString('hex'))
}
