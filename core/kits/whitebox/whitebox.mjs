// 密钥白盒（BK-083 / BK-065）：AES-128 查表实现（Chow 方案：T 盒 + MixColumns 合并成 32 位查找表，
// 中间值全部用随机 4 位双射编码，异或通过编码后的查找表完成）。表里不出现轮密钥，内存里也不出现明文中间状态。
// 生成：generate(key) → 表（Buffer，约 370 KB）。各端运行时（Java / C / JS / ArkTS）只用表做加密，没有密钥。
// 服务端用普通 AES-128 解密（CTR 模式：客户端白盒加密计数器块得到密钥流）。
// 说明：公开文献中的 Chow 白盒存在代数攻击（BGE），本实现用于提高门槛：密钥不以任何形式出现在包和内存里，
//       配合加固（字符串加密、完整性、防调试 / 注入）使用；表按应用、按版本各自生成。
import { randomBytes } from 'crypto'

const SBOX = (() => {
  const s = new Uint8Array(256)
  let p = 1
  let q = 1
  do {
    p = p ^ ((p << 1) & 0xff) ^ (p & 0x80 ? 0x1b : 0)
    q ^= q << 1
    q ^= q << 2
    q ^= q << 4
    q &= 0xff
    if (q & 0x80) q ^= 0x09
    const x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4))
    s[p] = (x ^ 0x63) & 0xff
  } while (p !== 1)
  s[0] = 0x63
  return s
})()
const xt = (a) => ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 0xff
const mul = (a, b) => {
  let r = 0
  while (b) {
    if (b & 1) r ^= a
    a = xt(a)
    b >>= 1
  }
  return r
}
/** AES 状态按列存放：字节 i 在第 i % 4 行、第 i / 4 列；ShiftRows 后第 i 个字节来自原来的 SR[i] */
export const SR = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11]
const MC = [
  [2, 3, 1, 1],
  [1, 2, 3, 1],
  [1, 1, 2, 3],
  [3, 1, 1, 2]
]

function expandKey(key) {
  const w = Buffer.alloc(176)
  key.copy(w)
  let rc = 1
  for (let i = 16; i < 176; i += 4) {
    let t = [w[i - 4], w[i - 3], w[i - 2], w[i - 1]]
    if (i % 16 === 0) {
      t = [SBOX[t[1]] ^ rc, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]]
      rc = xt(rc)
    }
    for (let k = 0; k < 4; k++) w[i + k] = w[i - 16 + k] ^ t[k]
  }
  return Array.from({ length: 11 }, (_, r) => w.subarray(r * 16, r * 16 + 16))
}

/** 随机 4 位双射 */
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

// 表布局（全部小端）：
//   magic 'WBA1' | TT[9][16][256] u32 | XT[9][4][8][3][256] u8 | FT[16][256] u8
export const LAYOUT = { magic: 0x31414257, tt: 4, xt: 4 + 9 * 16 * 256 * 4, ft: 4 + 9 * 16 * 256 * 4 + 9 * 4 * 8 * 3 * 256 }
export const SIZE = LAYOUT.ft + 16 * 256

export function generate(key) {
  if (key.length !== 16) throw new Error('白盒只支持 AES-128（16 字节密钥）')
  const rk = expandKey(key)
  const out = Buffer.alloc(SIZE)
  out.writeUInt32LE(LAYOUT.magic, 0)
  // dec[i]：本轮输入字节 i（已按 ShiftRows 取位）的解码；第 0 轮输入为明文（不编码）
  let decIn = Array.from({ length: 16 }, () => null)
  for (let r = 0; r < 9; r++) {
    const kh = SR.map((s) => rk[r][s])
    // TT 输出编码：每个表 8 个半字节各一个双射
    const oenc = Array.from({ length: 16 }, () => Array.from({ length: 8 }, bij))
    for (let i = 0; i < 16; i++) {
      const row = i % 4
      for (let e = 0; e < 256; e++) {
        const d = decIn[i] ? (decIn[i].hi.inv[e >> 4] << 4) | decIn[i].lo.inv[e & 15] : e
        const t = SBOX[d ^ kh[i]]
        let v = 0
        for (let k = 0; k < 4; k++) v |= mul(t, MC[k][row]) << (8 * k)
        v >>>= 0
        let enc = 0
        for (let n = 0; n < 8; n++) enc |= oenc[i][n].f[(v >>> (4 * n)) & 15] << (4 * n)
        out.writeUInt32LE(enc >>> 0, LAYOUT.tt + ((r * 16 + i) * 256 + e) * 4)
      }
    }
    // 异或树：每列每半字节 (a^b) (c^d) 再合并，输出再编码
    const fenc = Array.from({ length: 16 }, () => ({ lo: null, hi: null })) // 本轮输出字节的编码
    for (let j = 0; j < 4; j++) {
      for (let n = 0; n < 8; n++) {
        const e1 = bij()
        const e2 = bij()
        const e3 = bij()
        const [A, B, C, D] = [0, 1, 2, 3].map((k) => oenc[4 * j + k][n])
        const base = LAYOUT.xt + (((r * 4 + j) * 8 + n) * 3) * 256
        for (let x = 0; x < 256; x++) {
          out[base + x] = e1.f[A.inv[x >> 4] ^ B.inv[x & 15]]
          out[base + 256 + x] = e2.f[C.inv[x >> 4] ^ D.inv[x & 15]]
          out[base + 512 + x] = e3.f[e1.inv[x >> 4] ^ e2.inv[x & 15]]
        }
        const byte = 4 * j + (n >> 1)
        fenc[byte][n & 1 ? 'hi' : 'lo'] = e3
      }
    }
    // 下一轮输入字节 i 来自本轮输出字节 SR[i]
    decIn = SR.map((s) => fenc[s])
  }
  for (let i = 0; i < 16; i++) {
    for (let e = 0; e < 256; e++) {
      const d = (decIn[i].hi.inv[e >> 4] << 4) | decIn[i].lo.inv[e & 15]
      out[LAYOUT.ft + i * 256 + e] = SBOX[d ^ rk[9][SR[i]]] ^ rk[10][i]
    }
  }
  return out
}

/** 参考运行时（各端实现与它逐字节一致） */
export function encryptBlock(T, inp) {
  let s = Uint8Array.from(inp)
  const tt = (r, i, e) => T.readUInt32LE(LAYOUT.tt + ((r * 16 + i) * 256 + e) * 4)
  for (let r = 0; r < 9; r++) {
    const x = SR.map((k) => s[k])
    const o = new Uint8Array(16)
    for (let j = 0; j < 4; j++) {
      const a = tt(r, 4 * j, x[4 * j])
      const b = tt(r, 4 * j + 1, x[4 * j + 1])
      const c = tt(r, 4 * j + 2, x[4 * j + 2])
      const d = tt(r, 4 * j + 3, x[4 * j + 3])
      for (let n = 0; n < 8; n++) {
        const base = LAYOUT.xt + (((r * 4 + j) * 8 + n) * 3) * 256
        const sh = 4 * n
        const p = T[base + ((((a >>> sh) & 15) << 4) | ((b >>> sh) & 15))]
        const q = T[base + 256 + ((((c >>> sh) & 15) << 4) | ((d >>> sh) & 15))]
        const v = T[base + 512 + ((p << 4) | q)]
        o[4 * j + (n >> 1)] |= n & 1 ? v << 4 : v
      }
    }
    s = o
  }
  const res = Buffer.alloc(16)
  for (let i = 0; i < 16; i++) res[i] = T[LAYOUT.ft + i * 256 + s[SR[i]]]
  return res
}

/** CTR：计数器块 = nonce(12) ‖ 块号(4，大端) —— 与 Node / Java 的 AES/CTR（16 字节 IV 低 4 字节从 0 递增）一致 */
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
