// SLB-Shield SM4 密钥白盒（ArkTS / TypeScript）：表里没有密钥；只能加密，服务端用普通 SM4 解密
import { WbCipher } from './WhiteBox';

const SM4_ROUND: number = 8 * 6 * 256 + 4 * 256 * 4;
const SM4_OUT: number = 4 + 32 * SM4_ROUND;
const SM4_SIZE: number = SM4_OUT + 4 * 8 * 16;

export class WhiteBoxSM4 implements WbCipher {
  private t: Uint8Array;

  constructor(tables: Uint8Array) {
    if (tables.length !== SM4_SIZE || tables[0] !== 87 || tables[1] !== 66 || tables[2] !== 83 || tables[3] !== 49) {
      throw new Error('sm4 whitebox table');
    }
    this.t = tables;
  }

  private u32(o: number): number {
    return (this.t[o] | (this.t[o + 1] << 8) | (this.t[o + 2] << 16) | (this.t[o + 3] << 24)) >>> 0;
  }

  encryptBlock(inp: Uint8Array): Uint8Array {
    const t = this.t;
    const X: number[] = [];
    for (let i = 0; i < 4; i++) {
      X.push(((inp[4 * i] << 24) | (inp[4 * i + 1] << 16) | (inp[4 * i + 2] << 8) | inp[4 * i + 3]) >>> 0);
    }
    for (let r = 0; r < 32; r++) {
      const base = 4 + r * SM4_ROUND;
      const a = X[r];
      const b = X[r + 1];
      const c = X[r + 2];
      const d = X[r + 3];
      let y = 0;
      for (let n = 0; n < 8; n++) {
        const xb = base + n * 1536;
        const s = 4 * n;
        const t1 = t[xb + ((((b >>> s) & 15) << 4) | ((c >>> s) & 15))];
        y = (y | (t[xb + 256 + ((t1 << 4) | ((d >>> s) & 15))] << s)) >>> 0;
      }
      const tb = base + 12288;
      const q0 = this.u32(tb + (y & 255) * 4);
      const q1 = this.u32(tb + (256 + ((y >>> 8) & 255)) * 4);
      const q2 = this.u32(tb + (512 + ((y >>> 16) & 255)) * 4);
      const q3 = this.u32(tb + (768 + (y >>> 24)) * 4);
      let nw = 0;
      for (let n = 0; n < 8; n++) {
        const xb = base + n * 1536;
        const s = 4 * n;
        const p = t[xb + 512 + ((((q0 >>> s) & 15) << 4) | ((q1 >>> s) & 15))];
        const q = t[xb + 768 + ((((q2 >>> s) & 15) << 4) | ((q3 >>> s) & 15))];
        const u = t[xb + 1024 + ((p << 4) | q)];
        nw = (nw | (t[xb + 1280 + ((u << 4) | ((a >>> s) & 15))] << s)) >>> 0;
      }
      X.push(nw);
    }
    const out = new Uint8Array(16);
    for (let w = 0; w < 4; w++) {
      let v = 0;
      const x = X[35 - w];
      for (let n = 0; n < 8; n++) {
        v = (v | (t[SM4_OUT + (w * 8 + n) * 16 + ((x >>> (4 * n)) & 15)] << (4 * n))) >>> 0;
      }
      out[4 * w] = (v >>> 24) & 255;
      out[4 * w + 1] = (v >>> 16) & 255;
      out[4 * w + 2] = (v >>> 8) & 255;
      out[4 * w + 3] = v & 255;
    }
    return out;
  }

  ctr(nonce12: Uint8Array, data: Uint8Array): Uint8Array {
    const out = new Uint8Array(data.length);
    const cb = new Uint8Array(16);
    cb.set(nonce12.subarray(0, 12), 0);
    let n = 0;
    for (let off = 0; off < data.length; off += 16) {
      cb[12] = (n >>> 24) & 255;
      cb[13] = (n >>> 16) & 255;
      cb[14] = (n >>> 8) & 255;
      cb[15] = n & 255;
      const ks = this.encryptBlock(cb);
      for (let k = 0; k < 16 && off + k < data.length; k++) {
        out[off + k] = data[off + k] ^ ks[k];
      }
      n++;
    }
    return out;
  }
}
