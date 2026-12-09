// SM4 密钥白盒（E-10 / BK-083 国密版）：32 轮的「S 盒 + 轮密钥 + 线性变换 L」合并为编码查找表，所有中间字（32 位）按半字节用随机 4 位双射编码，
// 异或全部经编码表完成；表里不出现轮密钥。生成：generate(key16) → 表（约 512 KB）；各端运行时只用表加密（CTR），服务端用普通 SM4 解密。
// 说明：与 AES 白盒同为查表 + 编码方案，公开文献中此类方案存在代数攻击，配合加固使用、按应用生成、定期换表。
import { randomBytes } from 'crypto'

const SBOX = Buffer.from('d690e9fecce13db716b614c228fb2c052b679a762abe04c3aa441326498606999c4250f491ef987a33540b43edcfac62e4b31ca9c908e89580df94fa758f3fa64707a7fcf37317ba83593c19e6854fa8686b81b27164da8bf8eb0f4b70569d351e240e5e6358d1a225227c3b01217887d40046579fd327524c3602e7a0c4c89eeabf8ad240c738b5a3f7f2cef96115a1e0ae5da49b341a55ad933230f58cb1e31df6e22e8266ca60c02923ab0d534e6fd5db3745defd8e2f03ff6a726d6c5b518d1baf92bbddbc7f11d95c411f105ad80ac13188a5cd7bbd2d74d012b8e5b4b08969974a0c96777e65b9f109c56ec68418f07dec3adc4d2079ee5f3ed7cb3948', 'hex')
const FK = [0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc]
const CK = Array.from({ length: 32 }, (_, i) => {
  let v = 0
  for (let j = 0; j < 4; j++) v = (v << 8) | (((4 * i + j) * 7) & 255)
  return v >>> 0
})
const rotl = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0
const tau = (x) => ((SBOX[x >>> 24] << 24) | (SBOX[(x >>> 16) & 255] << 16) | (SBOX[(x >>> 8) & 255] << 8) | SBOX[x & 255]) >>> 0
const L = (b) => (b ^ rotl(b, 2) ^ rotl(b, 10) ^ rotl(b, 18) ^ rotl(b, 24)) >>> 0
const Lk = (b) => (b ^ rotl(b, 13) ^ rotl(b, 23)) >>> 0

export function roundKeys(key) {
  const K = [0, 1, 2, 3].map((i) => (key.readUInt32BE(i * 4) ^ FK[i]) >>> 0)
  const rk = []
  for (let i = 0; i < 32; i++) {
    const k = (K[i] ^ Lk(tau((K[i + 1] ^ K[i + 2] ^ K[i + 3] ^ CK[i]) >>> 0))) >>> 0
    K.push(k)
    rk.push(k)
  }
  return rk
}

function bij() {
  const a = [...Array(16).keys()]
  const r = randomBytes(16)
  for (let i = 15; i > 0; i--) {
    const j = r[i] % (i + 1)
    ;[a[i], a[j]] = [a[j], a[i]]
  }
  const inv = new Array(16)
  a.forEach((v, i) => (inv[v] = i))
  return { f: a, inv }
}
const ID = { f: [...Array(16).keys()], inv: [...Array(16).keys()] }

// 布局：'WBS1' | 32 轮 × { XT[8][6][256] u8, TT[4][256] u32 } | 输出解码 [4][8][16] u8
export const ROUND = 8 * 6 * 256 + 4 * 256 * 4
export const OUT = 4 + 32 * ROUND
export const SIZE = OUT + 4 * 8 * 16

export function generate(key) {
  if (key.length !== 16) throw new Error('SM4 白盒需要 16 字节密钥')
  const rk = roundKeys(key)
  const T = Buffer.alloc(SIZE)
  T.write('WBS1', 0)
  // 每个字的编码：8 个半字节双射（输入字为明文 → 恒等）
  const enc = [0, 1, 2, 3].map(() => Array(8).fill(ID))
  for (let r = 0; r < 32; r++) {
    const base = 4 + r * ROUND
    const [Ea, Eb, Ec, Ed] = [enc[r], enc[r + 1], enc[r + 2], enc[r + 3]]
    const Ey = Array.from({ length: 8 }, bij)
    const Ot = Array.from({ length: 4 }, () => Array.from({ length: 8 }, bij))
    const En = Array.from({ length: 8 }, bij)
    for (let n = 0; n < 8; n++) {
      const E1 = bij()
      const X1 = bij()
      const X2 = bij()
      const X3 = bij()
      const xb = base + n * 6 * 256
      for (let v = 0; v < 256; v++) {
        const h = v >> 4
        const l = v & 15
        T[xb + v] = E1.f[Eb[n].inv[h] ^ Ec[n].inv[l]] // b ^ c
        T[xb + 256 + v] = Ey[n].f[E1.inv[h] ^ Ed[n].inv[l]] // ^ d → y
        T[xb + 512 + v] = X1.f[Ot[0][n].inv[h] ^ Ot[1][n].inv[l]] // T0 ^ T1
        T[xb + 768 + v] = X2.f[Ot[2][n].inv[h] ^ Ot[3][n].inv[l]] // T2 ^ T3
        T[xb + 1024 + v] = X3.f[X1.inv[h] ^ X2.inv[l]]
        T[xb + 1280 + v] = En[n].f[X3.inv[h] ^ Ea[n].inv[l]] // ^ a → 新字
      }
    }
    const tb = base + 8 * 6 * 256
    for (let j = 0; j < 4; j++) {
      const kb = (rk[r] >>> (8 * j)) & 255
      for (let e = 0; e < 256; e++) {
        const p = (Ey[2 * j + 1].inv[e >> 4] << 4) | Ey[2 * j].inv[e & 15]
        const v = L((SBOX[p ^ kb] << (8 * j)) >>> 0)
        let o = 0
        for (let n = 0; n < 8; n++) o |= Ot[j][n].f[(v >>> (4 * n)) & 15] << (4 * n)
        T.writeUInt32LE(o >>> 0, tb + (j * 256 + e) * 4)
      }
    }
    enc.push(En)
  }
  // 输出 (X35, X34, X33, X32) 的解码表
  for (let w = 0; w < 4; w++) for (let n = 0; n < 8; n++) for (let e = 0; e < 16; e++) T[OUT + (w * 8 + n) * 16 + e] = enc[35 - w][n].inv[e]
  return T
}

/** 参考运行时 */
export function encryptBlock(T, inp) {
  const X = [0, 1, 2, 3].map((i) => inp.readUInt32BE(i * 4))
  for (let r = 0; r < 32; r++) {
    const base = 4 + r * ROUND
    const [a, b, c, d] = [X[r], X[r + 1], X[r + 2], X[r + 3]]
    let y = 0
    for (let n = 0; n < 8; n++) {
      const xb = base + n * 6 * 256
      const s = 4 * n
      const t1 = T[xb + (((b >>> s) & 15) << 4 | ((c >>> s) & 15))]
      y |= T[xb + 256 + ((t1 << 4) | ((d >>> s) & 15))] << s
    }
    const tb = base + 8 * 6 * 256
    const t = [0, 1, 2, 3].map((j) => T.readUInt32LE(tb + (j * 256 + ((y >>> (8 * j)) & 255)) * 4))
    let nw = 0
    for (let n = 0; n < 8; n++) {
      const xb = base + n * 6 * 256
      const s = 4 * n
      const p = T[xb + 512 + (((t[0] >>> s) & 15) << 4 | ((t[1] >>> s) & 15))]
      const q = T[xb + 768 + (((t[2] >>> s) & 15) << 4 | ((t[3] >>> s) & 15))]
      const u = T[xb + 1024 + ((p << 4) | q)]
      nw |= T[xb + 1280 + ((u << 4) | ((a >>> s) & 15))] << s
    }
    X.push(nw >>> 0)
  }
  const out = Buffer.alloc(16)
  for (let w = 0; w < 4; w++) {
    let v = 0
    for (let n = 0; n < 8; n++) v |= T[OUT + (w * 8 + n) * 16 + ((X[35 - w] >>> (4 * n)) & 15)] << (4 * n)
    out.writeUInt32BE(v >>> 0, w * 4)
  }
  return out
}

/** CTR：计数器块 = nonce(12) ‖ 块号(4，大端)，与标准 SM4-CTR 一致 */
export function ctr(T, nonce12, data) {
  const out = Buffer.alloc(data.length)
  const cb = Buffer.alloc(16)
  nonce12.copy(cb, 0, 0, 12)
  for (let off = 0, n = 0; off < data.length; off += 16, n++) {
    cb.writeUInt32BE(n, 12)
    const ks = encryptBlock(T, cb)
    for (let k = 0; k < 16 && off + k < data.length; k++) out[off + k] = data[off + k] ^ ks[k]
  }
  return out
}
