// 鸿蒙国密 SDK 互通核对：node test/harmony-gm-check.mjs <GmTest 页面输出文本文件>（fixtures/harmony-kit/GmTest.ets 在设备上的输出）
import { createHash, createHmac, createCipheriv, createPublicKey, verify } from 'crypto'
import { readFileSync } from 'fs'
import { ctr } from '../core/kits/whitebox/sm4wb.mjs'
const t = readFileSync(process.argv[2], 'utf8').trim()
const v = Object.fromEntries(t.replace(/^GM /, '').split(' ').map((x) => x.split('=')))
const msg = Buffer.from('SLB-Shield 国密自检')
const key = Buffer.from('0123456789abcdeffedcba9876543210', 'hex'), iv = Buffer.from('00112233445566778899aabbccddeeff', 'hex')
const res = {}
res.sm3 = v.sm3 === createHash('sm3').update(msg).digest('hex')
res.hmac = v.hmac === createHmac('sm3', Buffer.from('000102030405060708090a0b0c0d0e0f', 'hex')).update(msg).digest('hex')
const c = createCipheriv('sm4-cbc', key, iv); res.cbc = v.cbc === Buffer.concat([c.update(msg), c.final()]).toString('hex')
const g = createCipheriv('sm4-gcm', key, iv.subarray(0, 12)); g.setAAD(Buffer.from('aad')); const gc = Buffer.concat([g.update(msg), g.final(), g.getAuthTag()]); res.gcm = v.gcm === gc.toString('hex')
res.cbcdec = v.cbcdec === 'true'; res.gcmdec = v.gcmdec === 'true'; res.sm2verify = v.sm2verify === 'true'; res.sm2dec = v.sm2dec === 'true'
try {
  const pub = createPublicKey({ key: Buffer.from(v.sm2pub, 'hex'), format: 'der', type: 'spki' })
  res.sm2SigOnHost = verify('sm3', msg, pub, Buffer.from(v.sm2sig, 'hex'))
} catch (e) { res.sm2SigOnHost = 'ERR ' + e.message }
res.wbsm4 = v.wbsm4 === createCipheriv('sm4-ctr', key, Buffer.concat([Buffer.from('0102030405060708090a0b0c', 'hex'), Buffer.alloc(4)])).update(msg).toString('hex')
console.log(res)
