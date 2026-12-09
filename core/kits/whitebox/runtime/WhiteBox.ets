// SLB-Shield 密钥白盒（AES-128 查表实现，ArkTS / TypeScript 通用）：表里没有密钥；只能加密，服务端用普通 AES 解密
const SR: number[] = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11];
const XT_OFF: number = 4 + 9 * 16 * 256 * 4;
const FT_OFF: number = XT_OFF + 9 * 4 * 8 * 3 * 256;
const WB_SIZE: number = FT_OFF + 16 * 256;

/** 白盒 CTR 加密接口（AES / SM4 通用） */
export interface WbCipher {
  ctr(nonce12: Uint8Array, data: Uint8Array): Uint8Array;
  encryptBlock(inp: Uint8Array): Uint8Array;
}

export class WhiteBox implements WbCipher {
  private tt: Uint32Array;
  private t: Uint8Array;

  constructor(tables: Uint8Array) {
    if (tables.length !== WB_SIZE || (tables[0] | (tables[1] << 8) | (tables[2] << 16) | (tables[3] << 24)) !== 0x31414257) {
      throw new Error('whitebox table');
    }
    this.t = tables;
    this.tt = new Uint32Array(9 * 16 * 256);
    for (let i = 0; i < this.tt.length; i++) {
      const o = 4 + i * 4;
      this.tt[i] = (tables[o] | (tables[o + 1] << 8) | (tables[o + 2] << 16) | (tables[o + 3] << 24)) >>> 0;
    }
  }

  encryptBlock(inp: Uint8Array): Uint8Array {
    let s = new Uint8Array(16);
    const x = new Uint8Array(16);
    for (let i = 0; i < 16; i++) {
      s[i] = inp[i];
    }
    for (let r = 0; r < 9; r++) {
      for (let i = 0; i < 16; i++) {
        x[i] = s[SR[i]];
      }
      const o = new Uint8Array(16);
      for (let j = 0; j < 4; j++) {
        const tb = (r * 16 + 4 * j) * 256;
        const a = this.tt[tb + x[4 * j]];
        const b = this.tt[tb + 256 + x[4 * j + 1]];
        const c = this.tt[tb + 512 + x[4 * j + 2]];
        const d = this.tt[tb + 768 + x[4 * j + 3]];
        for (let n = 0; n < 8; n++) {
          const base = XT_OFF + (((r * 4 + j) * 8 + n) * 3) * 256;
          const sh = 4 * n;
          const p = this.t[base + ((((a >>> sh) & 15) << 4) | ((b >>> sh) & 15))];
          const q = this.t[base + 256 + ((((c >>> sh) & 15) << 4) | ((d >>> sh) & 15))];
          const v = this.t[base + 512 + ((p << 4) | q)];
          o[4 * j + (n >> 1)] |= (n & 1) !== 0 ? (v << 4) : v;
        }
      }
      s = o;
    }
    const res = new Uint8Array(16);
    for (let i = 0; i < 16; i++) {
      res[i] = this.t[FT_OFF + i * 256 + s[SR[i]]];
    }
    s.fill(0);
    x.fill(0);
    return res;
  }

  /** CTR：计数器块 = nonce(12) ‖ 块号(4，大端) */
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
