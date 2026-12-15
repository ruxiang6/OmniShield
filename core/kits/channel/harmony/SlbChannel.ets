// SLB-Shield 通信加密组件（鸿蒙）：请求 / 响应报文加密，配套服务端 core/kits/channel/server/channel.mjs
//   每次请求：一次性 ECC P-256 密钥对与服务端公钥做 ECDH → HKDF-SHA256 派生请求密钥 / 响应密钥 → AES-256-GCM 加密
//   附加数据（AAD）绑定时间戳、随机数与接口路径：报文被篡改、挪到别的接口、超时或重放都会被服务端拒绝
//   只用 API 9 起就有的系统密码接口（cryptoFramework），不含任何第三方算法实现
// 用法：
//   const ch = new SlbChannel(SERVER_PUBLIC_KEY_BASE64);            // 服务端公钥（SPKI DER 的 Base64，shield kit 生成）
//   const req = await ch.seal('/api/pay', JSON.stringify(body));    // 得到加密信封（字符串），作为请求体发送
//   const text = await ch.open(req, responseBody);                  // 解开服务端返回的加密响应
import cryptoFramework from '@ohos.security.cryptoFramework';
import util from '@ohos.util';

export interface SealedRequest {
  envelope: string;
  respKey: Uint8Array;
}

interface Envelope {
  v: number;
  k: string;
  t: number;
  n: string;
  p: string;
  i: string;
  c: string;
}

interface RespEnvelope {
  i: string;
  c: string;
}

const B64: util.Base64Helper = new util.Base64Helper();

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const r = new Uint8Array(a.length + b.length);
  r.set(a, 0);
  r.set(b, a.length);
  return r;
}

function hex(b: Uint8Array): string {
  let s = '';
  for (let i = 0; i < b.length; i++) {
    s += (b[i] < 16 ? '0' : '') + b[i].toString(16);
  }
  return s;
}

function utf8(s: string): Uint8Array {
  return new util.TextEncoder().encodeInto(s);
}

async function random(n: number): Promise<Uint8Array> {
  return (await cryptoFramework.createRandom().generateRandom(n)).data;
}

/** UTF-8 解码（不用 TextDecoder.create / decodeToString：那是 API 11 / 12 才有的接口） */
function fromUtf8(b: Uint8Array): string {
  let s = '';
  let i = 0;
  while (i < b.length) {
    const c = b[i++];
    let cp = c;
    if (c >= 0xf0) {
      cp = ((c & 7) << 18) | ((b[i] & 63) << 12) | ((b[i + 1] & 63) << 6) | (b[i + 2] & 63);
      i += 3;
    } else if (c >= 0xe0) {
      cp = ((c & 15) << 12) | ((b[i] & 63) << 6) | (b[i + 1] & 63);
      i += 2;
    } else if (c >= 0xc0) {
      cp = ((c & 31) << 6) | (b[i] & 63);
      i += 1;
    }
    s += String.fromCodePoint(cp);
  }
  return s;
}

async function hmac(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const gen = cryptoFramework.createSymKeyGenerator('HMAC');
  const k = await gen.convertKey({ data: key });
  const mac = cryptoFramework.createMac('SHA256');
  await mac.init(k);
  await mac.update({ data: data });
  return (await mac.doFinal()).data;
}

/** HKDF-SHA256（RFC 5869），输出 32 字节 */
async function hkdf(ikm: Uint8Array, salt: Uint8Array, info: string): Promise<Uint8Array> {
  const prk = await hmac(salt, ikm);
  return await hmac(prk, concat(utf8(info), new Uint8Array([1])));
}

async function aesGcm(encrypt: boolean, key: Uint8Array, iv: Uint8Array, aad: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const gen = cryptoFramework.createSymKeyGenerator('AES256');
  const k = await gen.convertKey({ data: key });
  const c = cryptoFramework.createCipher('AES256|GCM|NoPadding');
  if (encrypt) {
    const spec: cryptoFramework.GcmParamsSpec = { iv: { data: iv }, aad: { data: aad }, authTag: { data: new Uint8Array(16) }, algName: 'GcmParamsSpec' };
    await c.init(cryptoFramework.CryptoMode.ENCRYPT_MODE, k, spec);
    const body = await c.update({ data: data });
    const tag = await c.doFinal(null);
    return concat(body.data, tag.data); // 密文 ‖ 16 字节认证标签
  }
  const spec: cryptoFramework.GcmParamsSpec = { iv: { data: iv }, aad: { data: aad }, authTag: { data: data.slice(data.length - 16) }, algName: 'GcmParamsSpec' };
  await c.init(cryptoFramework.CryptoMode.DECRYPT_MODE, k, spec);
  const body = await c.update({ data: data.slice(0, data.length - 16) });
  const fin = await c.doFinal(null);
  return fin && fin.data ? concat(body.data, fin.data) : body.data;
}

export class SlbChannel {
  private serverKey: Uint8Array;

  constructor(serverPublicKeyBase64: string) {
    this.serverKey = B64.decodeSync(serverPublicKeyBase64);
  }

  /** 加密请求体：返回加密信封（JSON 字符串，作为请求体发送）与本次响应密钥（解响应用，用完即弃） */
  async seal(path: string, plaintext: string): Promise<SealedRequest> {
    const agen = cryptoFramework.createAsyKeyGenerator('ECC256');
    const serverPub = (await agen.convertKey({ data: this.serverKey }, null)).pubKey;
    const eph = await agen.generateKeyPair();
    const shared = (await cryptoFramework.createKeyAgreement('ECC256').generateSecret(eph.priKey, serverPub)).data;
    const nonce = await random(16);
    const t = Date.now();
    const reqKey = await hkdf(shared, nonce, 'slb-channel/v1 request');
    const respKey = await hkdf(shared, nonce, 'slb-channel/v1 response');
    shared.fill(0);
    const iv = await random(12);
    const aad = utf8(`slb-channel/v1|${t}|${hex(nonce)}|${path}`);
    const ct = await aesGcm(true, reqKey, iv, aad, utf8(plaintext));
    reqKey.fill(0);
    const env: Envelope = { v: 1, k: B64.encodeToStringSync(eph.pubKey.getEncoded().data), t: t, n: hex(nonce), p: path, i: B64.encodeToStringSync(iv), c: B64.encodeToStringSync(ct) };
    return { envelope: JSON.stringify(env), respKey: respKey };
  }

  /** 解开服务端返回的加密响应（JSON 信封 { i, c }）；被篡改时抛出异常 */
  async open(req: SealedRequest, responseBody: string): Promise<string> {
    const env = JSON.parse(responseBody) as RespEnvelope;
    const iv = B64.decodeSync(env.i);
    const plain = await aesGcm(false, req.respKey, iv, utf8('slb-channel/v1|response'), B64.decodeSync(env.c));
    req.respKey.fill(0);
    return fromUtf8(plain);
  }
}
