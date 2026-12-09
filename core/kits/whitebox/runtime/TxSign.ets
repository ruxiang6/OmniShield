// SLB-Shield 关键交易数据防篡改（E-07，ArkTS）：对交易字段计算白盒 CMAC（AES / SM4），服务端用真实密钥核对；规范串与 Java / JS / iOS 版一致
import { WbCipher } from './WhiteBox';
import util from '@ohos.util';
import cryptoFramework from '@ohos.security.cryptoFramework';

function esc(s: string): string {
  return s.split('%').join('%25').split('&').join('%26').split('=').join('%3D');
}

function shift(inp: Uint8Array): Uint8Array {
  const out = new Uint8Array(16);
  let carry = 0;
  for (let i = 15; i >= 0; i--) {
    out[i] = ((inp[i] << 1) | carry) & 255;
    carry = inp[i] >> 7;
  }
  if ((inp[0] & 0x80) !== 0) {
    out[15] ^= 0x87;
  }
  return out;
}

function hex(u: Uint8Array): string {
  let s = '';
  for (let i = 0; i < u.length; i++) {
    s += (u[i] < 16 ? '0' : '') + u[i].toString(16);
  }
  return s;
}

export class TxSign {
  static canonical(fields: Map<string, string>, ts: number, nonce: string, challenge: string): string {
    const keys: string[] = Array.from(fields.keys()).sort();
    let s = 'SLBTX1';
    keys.forEach((k: string) => {
      s += '&' + esc(k) + '=' + esc(fields.get(k) ?? '');
    });
    return s + '&_ts=' + ts + '&_n=' + nonce + '&_c=' + esc(challenge);
  }

  static cmac(c: WbCipher, msg: Uint8Array): Uint8Array {
    const l = c.encryptBlock(new Uint8Array(16));
    const k1 = shift(l);
    const k2 = shift(k1);
    const n = Math.max(1, Math.ceil(msg.length / 16));
    const full = msg.length > 0 && msg.length % 16 === 0;
    let x = new Uint8Array(16);
    for (let i = 0; i < n; i++) {
      const blk = new Uint8Array(16);
      const off = i * 16;
      if (i === n - 1) {
        const len = msg.length - off;
        blk.set(msg.subarray(off, off + Math.max(0, len)), 0);
        if (full) {
          for (let k = 0; k < 16; k++) {
            blk[k] ^= k1[k];
          }
        } else {
          blk[Math.max(0, len)] = 0x80;
          for (let k = 0; k < 16; k++) {
            blk[k] ^= k2[k];
          }
        }
      } else {
        blk.set(msg.subarray(off, off + 16), 0);
      }
      for (let k = 0; k < 16; k++) {
        blk[k] ^= x[k];
      }
      x = c.encryptBlock(blk);
    }
    return x;
  }

  /** 对交易字段签名：返回 ts.nonce.mac */
  static sign(c: WbCipher, fields: Map<string, string>, challenge: string): string {
    const ts = Date.now();
    const nonce = hex(cryptoFramework.createRandom().generateRandomSync(8).data);
    const msg = new util.TextEncoder().encodeInto(TxSign.canonical(fields, ts, nonce, challenge));
    return ts + '.' + nonce + '.' + hex(TxSign.cmac(c, msg));
  }
}
