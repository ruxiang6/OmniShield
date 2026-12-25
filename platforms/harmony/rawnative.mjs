// 鸿蒙原生代码读取的 rawfile 加密（GM-141 / 142 / 144：团结引擎 / Cocos / 自研 C++ 引擎的脚本与资源）
//   华为规则不允许加壳；源码模式下改写编译过程是允许的：每个原生模块编译时强制包含 slb_rawfile.h，把 OH_ResourceManager_* 里带 RawFile / RawFile64
//   句柄的 17 个接口宏替换成包装函数（slb_rawfile.cpp）：
//     · 打开的是 'SLBR' 密文：整文件校验（HMAC-SHA256）后 ChaCha20 解密进内存，之后读 / 定位 / 取大小都从内存走，按文件描述符读（GetRawFileDescriptor）返回失败；
//     · 普通文件：原样转给系统实现。
//   文件格式、密钥与 ArkTS 侧的 rawfile 加密（SlbRaw）相同，同一份密文两边都能读。
//   范围：rawfile 下的 .lua / .luac / .jsc（检测到 Cocos 时加 .js）＋ harmony.nativeRaw.include（正则，匹配 rawfile 内相对路径）；
//         界面直接引用（$rawfile）、ArkTS 按文件描述符读的不加密；harmony.nativeRaw.exclude 排除；harmony.nativeRaw.enable = false 关闭。
import { createCipheriv, createHmac, randomBytes } from 'crypto'
import { existsSync, readFileSync, writeFileSync } from 'fs'
import { dirname, join } from 'path'

export const RAW_FUNCS = [
  ['OpenRawFile', 'RawFile *', '(const NativeResourceManager *mgr, const char *fileName)'],
  ['ReadRawFile', 'int', '(const RawFile *rawFile, void *buf, size_t length)'],
  ['SeekRawFile', 'int', '(const RawFile *rawFile, long offset, int whence)'],
  ['GetRawFileSize', 'long', '(RawFile *rawFile)'],
  ['GetRawFileRemainingLength', 'long', '(const RawFile *rawFile)'],
  ['CloseRawFile', 'void', '(RawFile *rawFile)'],
  ['GetRawFileOffset', 'long', '(const RawFile *rawFile)'],
  ['GetRawFileDescriptor', 'bool', '(const RawFile *rawFile, RawFileDescriptor &descriptor)'],
  ['GetRawFileDescriptorData', 'bool', '(const RawFile *rawFile, RawFileDescriptor *descriptor)'],
  ['OpenRawFile64', 'RawFile64 *', '(const NativeResourceManager *mgr, const char *fileName)'],
  ['ReadRawFile64', 'int64_t', '(const RawFile64 *rawFile, void *buf, int64_t length)'],
  ['SeekRawFile64', 'int', '(const RawFile64 *rawFile, int64_t offset, int whence)'],
  ['GetRawFileSize64', 'int64_t', '(RawFile64 *rawFile)'],
  ['GetRawFileRemainingLength64', 'int64_t', '(const RawFile64 *rawFile)'],
  ['CloseRawFile64', 'void', '(RawFile64 *rawFile)'],
  ['GetRawFileOffset64', 'int64_t', '(const RawFile64 *rawFile)'],
  ['GetRawFileDescriptor64', 'bool', '(const RawFile64 *rawFile, RawFileDescriptor64 *descriptor)']
]

/** 'SLBR' | nonce(12) | ChaCha20(ek, 计数器 0) 密文 | HMAC-SHA256(mk, nonce ‖ 密文) 前 16 字节（与 ArkTS 侧 rawfile 加密相同） */
export function sealRaw(ek, mk, plain) {
  const nonce = randomBytes(12)
  const c = createCipheriv('chacha20', ek, Buffer.concat([Buffer.alloc(4), nonce]))
  const body = Buffer.concat([nonce, c.update(plain), c.final()])
  const tag = createHmac('sha256', mk).update(body).digest().subarray(0, 16)
  return Buffer.concat([Buffer.from('SLBR'), body, tag])
}

export function rawHeader() {
  return `/* SLB-Shield：原生代码读 rawfile 的解密包装（加固时生成，编译时强制包含；见 slb_rawfile.cpp） */
#ifndef SLB_RAWFILE_H
#define SLB_RAWFILE_H
${RAW_FUNCS.map(([n]) => `#define OH_ResourceManager_${n} slb_rf_${n}`).join('\n')}
#endif
`
}

const hexArr = (b) => [...b].map((x) => `0x${x.toString(16).padStart(2, '0')}`).join(',')

export function rawImpl(ek, mk) {
  const m1 = randomBytes(32)
  const m2 = randomBytes(32)
  const e = Buffer.from(ek.map((x, i) => x ^ m1[i]))
  const k = Buffer.from(mk.map((x, i) => x ^ m2[i]))
  return `/* SLB-Shield：原生代码读 rawfile 的解密包装（加固时生成）。'SLBR' 密文整文件校验后解密进内存；其他文件转给系统实现 */
${RAW_FUNCS.map(([n]) => `#undef OH_ResourceManager_${n}`).join('\n')}
#include <rawfile/raw_file_manager.h>
#include <rawfile/raw_file.h>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <new>

namespace {
const uint8_t kE[32] = {${hexArr(e)}}, kM1[32] = {${hexArr(m1)}};
const uint8_t kK[32] = {${hexArr(k)}}, kM2[32] = {${hexArr(m2)}};
const uint32_t kMagic = 0x534c4248u;
struct H {
  uint32_t magic;
  RawFile *r;
  RawFile64 *r64;
  uint8_t *buf; // 非空 = 解密后的内容
  int64_t size, pos;
};
inline uint32_t rotl(uint32_t v, int c) { return (v << c) | (v >> (32 - c)); }
void chacha(const uint8_t key[32], const uint8_t nonce[12], uint8_t *d, size_t n) {
  uint32_t st[16], x[16];
  const uint32_t c0[4] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
  for (int i = 0; i < 4; i++) st[i] = c0[i];
  for (int i = 0; i < 8; i++) st[4 + i] = (uint32_t)key[i * 4] | ((uint32_t)key[i * 4 + 1] << 8) | ((uint32_t)key[i * 4 + 2] << 16) | ((uint32_t)key[i * 4 + 3] << 24);
  st[12] = 0;
  for (int i = 0; i < 3; i++) st[13 + i] = (uint32_t)nonce[i * 4] | ((uint32_t)nonce[i * 4 + 1] << 8) | ((uint32_t)nonce[i * 4 + 2] << 16) | ((uint32_t)nonce[i * 4 + 3] << 24);
  for (size_t off = 0; off < n; off += 64) {
    for (int i = 0; i < 16; i++) x[i] = st[i];
    for (int r = 0; r < 10; r++) {
#define QR(a, b, c, dd) x[a] += x[b]; x[dd] = rotl(x[dd] ^ x[a], 16); x[c] += x[dd]; x[b] = rotl(x[b] ^ x[c], 12); x[a] += x[b]; x[dd] = rotl(x[dd] ^ x[a], 8); x[c] += x[dd]; x[b] = rotl(x[b] ^ x[c], 7);
      QR(0, 4, 8, 12) QR(1, 5, 9, 13) QR(2, 6, 10, 14) QR(3, 7, 11, 15) QR(0, 5, 10, 15) QR(1, 6, 11, 12) QR(2, 7, 8, 13) QR(3, 4, 9, 14)
#undef QR
    }
    uint8_t ks[64];
    for (int i = 0; i < 16; i++) { uint32_t v = x[i] + st[i]; ks[i * 4] = (uint8_t)v; ks[i * 4 + 1] = (uint8_t)(v >> 8); ks[i * 4 + 2] = (uint8_t)(v >> 16); ks[i * 4 + 3] = (uint8_t)(v >> 24); }
    for (size_t i = 0; i < 64 && off + i < n; i++) d[off + i] ^= ks[i];
    st[12]++;
  }
}
const uint32_t K256[64] = {0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
struct Sha { uint32_t h[8]; uint8_t b[64]; uint64_t n; size_t l; };
inline uint32_t ror(uint32_t v, int c) { return (v >> c) | (v << (32 - c)); }
void shaBlock(Sha &s, const uint8_t *p) {
  uint32_t w[64];
  for (int i = 0; i < 16; i++) w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) | ((uint32_t)p[i * 4 + 2] << 8) | p[i * 4 + 3];
  for (int i = 16; i < 64; i++) w[i] = w[i - 16] + (ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3)) + w[i - 7] + (ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10));
  uint32_t a = s.h[0], b = s.h[1], c = s.h[2], d = s.h[3], e = s.h[4], f = s.h[5], g = s.h[6], h = s.h[7];
  for (int i = 0; i < 64; i++) {
    uint32_t t1 = h + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
    uint32_t t2 = (ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
  }
  s.h[0] += a; s.h[1] += b; s.h[2] += c; s.h[3] += d; s.h[4] += e; s.h[5] += f; s.h[6] += g; s.h[7] += h;
}
void shaInit(Sha &s) { const uint32_t iv[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19}; for (int i = 0; i < 8; i++) s.h[i] = iv[i]; s.n = 0; s.l = 0; }
void shaUpd(Sha &s, const uint8_t *p, size_t n) { s.n += n; while (n) { size_t t = 64 - s.l < n ? 64 - s.l : n; memcpy(s.b + s.l, p, t); s.l += t; p += t; n -= t; if (s.l == 64) { shaBlock(s, s.b); s.l = 0; } } }
void shaFin(Sha &s, uint8_t out[32]) {
  uint64_t bits = s.n * 8; uint8_t pad = 0x80; shaUpd(s, &pad, 1); uint8_t z = 0; while (s.l != 56) shaUpd(s, &z, 1);
  uint8_t L[8]; for (int i = 0; i < 8; i++) L[i] = (uint8_t)(bits >> (56 - 8 * i)); shaUpd(s, L, 8);
  for (int i = 0; i < 8; i++) { out[i * 4] = (uint8_t)(s.h[i] >> 24); out[i * 4 + 1] = (uint8_t)(s.h[i] >> 16); out[i * 4 + 2] = (uint8_t)(s.h[i] >> 8); out[i * 4 + 3] = (uint8_t)s.h[i]; }
}
void hmac(const uint8_t key[32], const uint8_t *p, size_t n, uint8_t out[32]) {
  uint8_t k[64] = {0}, t[32];
  memcpy(k, key, 32);
  Sha s;
  for (int i = 0; i < 64; i++) k[i] ^= 0x36;
  shaInit(s); shaUpd(s, k, 64); shaUpd(s, p, n); shaFin(s, t);
  for (int i = 0; i < 64; i++) k[i] ^= 0x36 ^ 0x5c;
  shaInit(s); shaUpd(s, k, 64); shaUpd(s, t, 32); shaFin(s, out);
}
/* 读出整个文件；是 'SLBR' 密文且校验通过就解密进 buf（返回 1），不是密文返回 0，校验失败返回 -1 */
template <class R, class Rd, class Sz, class Sk>
int unseal(R *r, Rd rd, Sz sz, Sk sk, uint8_t **out, int64_t *olen) {
  uint8_t head[4] = {0};
  if (rd(r, head, 4) != 4 || memcmp(head, "SLBR", 4) != 0) { sk(r, 0, 0); return 0; }
  int64_t total = (int64_t)sz(r);
  if (total < 4 + 12 + 16) return -1;
  uint8_t *all = (uint8_t *)malloc((size_t)total);
  if (!all) return -1;
  memcpy(all, head, 4);
  int64_t got = 4;
  while (got < total) { int64_t g = (int64_t)rd(r, all + got, (size_t)(total - got)); if (g <= 0) break; got += g; }
  uint8_t e[32], m[32], tag[32];
  for (int i = 0; i < 32; i++) { e[i] = kE[i] ^ kM1[i]; m[i] = kK[i] ^ kM2[i]; }
  int ok = got == total;
  if (ok) { hmac(m, all + 4, (size_t)(total - 4 - 16), tag); uint8_t d = 0; for (int i = 0; i < 16; i++) d |= tag[i] ^ all[total - 16 + i]; ok = !d; }
  if (!ok) { memset(e, 0, 32); memset(m, 0, 32); free(all); return -1; }
  uint8_t nonce[12];
  memcpy(nonce, all + 4, 12);
  int64_t n = total - 4 - 12 - 16;
  memmove(all, all + 16, (size_t)n);
  chacha(e, nonce, all, (size_t)n);
  memset(e, 0, 32); memset(m, 0, 32);
  *out = all; *olen = n;
  return 1;
}
int64_t seekTo(H *h, int64_t off, int whence) {
  int64_t b = whence == 1 ? h->pos : whence == 2 ? h->size : 0;
  int64_t p = b + off;
  if (p < 0 || p > h->size) return -1;
  h->pos = p;
  return 0;
}
H *hv(const void *f) { H *h = (H *)f; return h && h->magic == kMagic ? h : nullptr; }
} // namespace

extern "C" {
RawFile *slb_rf_OpenRawFile(const NativeResourceManager *mgr, const char *name) {
  RawFile *r = OH_ResourceManager_OpenRawFile(mgr, name);
  if (!r) return nullptr;
  H *h = new (std::nothrow) H{kMagic, r, nullptr, nullptr, 0, 0};
  if (!h) return r;
  int st = unseal(r, [](RawFile *x, void *b, size_t n) { return (int64_t)OH_ResourceManager_ReadRawFile(x, b, n); }, [](RawFile *x) { return (int64_t)OH_ResourceManager_GetRawFileSize(x); }, [](RawFile *x, long o, int w) { return OH_ResourceManager_SeekRawFile(x, o, w); }, &h->buf, &h->size);
  if (st < 0) { OH_ResourceManager_CloseRawFile(r); delete h; return nullptr; } /* 密文被改：当作文件不存在 */
  if (st > 0) { OH_ResourceManager_CloseRawFile(r); h->r = nullptr; }
  return (RawFile *)h;
}
int slb_rf_ReadRawFile(const RawFile *f, void *buf, size_t len) {
  H *h = hv(f);
  if (!h) return OH_ResourceManager_ReadRawFile(f, buf, len);
  if (!h->buf) return OH_ResourceManager_ReadRawFile(h->r, buf, len);
  int64_t n = h->size - h->pos < (int64_t)len ? h->size - h->pos : (int64_t)len;
  if (n <= 0) return 0;
  memcpy(buf, h->buf + h->pos, (size_t)n);
  h->pos += n;
  return (int)n;
}
int slb_rf_SeekRawFile(const RawFile *f, long off, int whence) {
  H *h = hv(f);
  if (!h) return OH_ResourceManager_SeekRawFile(f, off, whence);
  if (!h->buf) return OH_ResourceManager_SeekRawFile(h->r, off, whence);
  return (int)seekTo(h, off, whence);
}
long slb_rf_GetRawFileSize(RawFile *f) { H *h = hv(f); if (!h) return OH_ResourceManager_GetRawFileSize(f); return h->buf ? (long)h->size : OH_ResourceManager_GetRawFileSize(h->r); }
long slb_rf_GetRawFileRemainingLength(const RawFile *f) { H *h = hv(f); if (!h) return OH_ResourceManager_GetRawFileRemainingLength(f); return h->buf ? (long)(h->size - h->pos) : OH_ResourceManager_GetRawFileRemainingLength(h->r); }
long slb_rf_GetRawFileOffset(const RawFile *f) { H *h = hv(f); if (!h) return OH_ResourceManager_GetRawFileOffset(f); return h->buf ? 0 : OH_ResourceManager_GetRawFileOffset(h->r); }
void slb_rf_CloseRawFile(RawFile *f) {
  H *h = hv(f);
  if (!h) { OH_ResourceManager_CloseRawFile(f); return; }
  if (h->r) OH_ResourceManager_CloseRawFile(h->r);
  if (h->buf) { memset(h->buf, 0, (size_t)h->size); free(h->buf); }
  h->magic = 0;
  delete h;
}
bool slb_rf_GetRawFileDescriptor(const RawFile *f, RawFileDescriptor &d) { H *h = hv(f); if (!h) return OH_ResourceManager_GetRawFileDescriptor(f, d); return h->buf ? false : OH_ResourceManager_GetRawFileDescriptor(h->r, d); }
bool slb_rf_GetRawFileDescriptorData(const RawFile *f, RawFileDescriptor *d) { H *h = hv(f); if (!h) return OH_ResourceManager_GetRawFileDescriptorData(f, d); return h->buf ? false : OH_ResourceManager_GetRawFileDescriptorData(h->r, d); }

RawFile64 *slb_rf_OpenRawFile64(const NativeResourceManager *mgr, const char *name) {
  RawFile64 *r = OH_ResourceManager_OpenRawFile64(mgr, name);
  if (!r) return nullptr;
  H *h = new (std::nothrow) H{kMagic, nullptr, r, nullptr, 0, 0};
  if (!h) return r;
  int st = unseal(r, [](RawFile64 *x, void *b, size_t n) { return (int64_t)OH_ResourceManager_ReadRawFile64(x, b, (int64_t)n); }, [](RawFile64 *x) { return (int64_t)OH_ResourceManager_GetRawFileSize64(x); }, [](RawFile64 *x, long o, int w) { return OH_ResourceManager_SeekRawFile64(x, (int64_t)o, w); }, &h->buf, &h->size);
  if (st < 0) { OH_ResourceManager_CloseRawFile64(r); delete h; return nullptr; }
  if (st > 0) { OH_ResourceManager_CloseRawFile64(r); h->r64 = nullptr; }
  return (RawFile64 *)h;
}
int64_t slb_rf_ReadRawFile64(const RawFile64 *f, void *buf, int64_t len) {
  H *h = hv(f);
  if (!h) return OH_ResourceManager_ReadRawFile64(f, buf, len);
  if (!h->buf) return OH_ResourceManager_ReadRawFile64(h->r64, buf, len);
  int64_t n = h->size - h->pos < len ? h->size - h->pos : len;
  if (n <= 0) return 0;
  memcpy(buf, h->buf + h->pos, (size_t)n);
  h->pos += n;
  return n;
}
int slb_rf_SeekRawFile64(const RawFile64 *f, int64_t off, int whence) { H *h = hv(f); if (!h) return OH_ResourceManager_SeekRawFile64(f, off, whence); return h->buf ? (int)seekTo(h, off, whence) : OH_ResourceManager_SeekRawFile64(h->r64, off, whence); }
int64_t slb_rf_GetRawFileSize64(RawFile64 *f) { H *h = hv(f); if (!h) return OH_ResourceManager_GetRawFileSize64(f); return h->buf ? h->size : OH_ResourceManager_GetRawFileSize64(h->r64); }
int64_t slb_rf_GetRawFileRemainingLength64(const RawFile64 *f) { H *h = hv(f); if (!h) return OH_ResourceManager_GetRawFileRemainingLength64(f); return h->buf ? h->size - h->pos : OH_ResourceManager_GetRawFileRemainingLength64(h->r64); }
int64_t slb_rf_GetRawFileOffset64(const RawFile64 *f) { H *h = hv(f); if (!h) return OH_ResourceManager_GetRawFileOffset64(f); return h->buf ? 0 : OH_ResourceManager_GetRawFileOffset64(h->r64); }
void slb_rf_CloseRawFile64(RawFile64 *f) {
  H *h = hv(f);
  if (!h) { OH_ResourceManager_CloseRawFile64(f); return; }
  if (h->r64) OH_ResourceManager_CloseRawFile64(h->r64);
  if (h->buf) { memset(h->buf, 0, (size_t)h->size); free(h->buf); }
  h->magic = 0;
  delete h;
}
bool slb_rf_GetRawFileDescriptor64(const RawFile64 *f, RawFileDescriptor64 *d) { H *h = hv(f); if (!h) return OH_ResourceManager_GetRawFileDescriptor64(f, d); return h->buf ? false : OH_ResourceManager_GetRawFileDescriptor64(h->r64, d); }
}
`
}

/**
 * 工程接入：root 为加固副本。返回 { modules: [模块名], files: [rawfile 相对路径], libs: [库名] }
 *   ek / mk：与 ArkTS 侧 rawfile 加密同源的密钥；uiOrFd：界面直接引用 / 按文件描述符读的 rawfile（不加密）
 */
export function applyNativeRaw(root, P, ek, mk, { findFiles, uiOrFd = new Set(), skip = () => false } = {}) {
  const NR = P.nativeRaw || {}
  const out = { modules: [], files: [], libs: [], readers: [] }
  if (NR.enable === false) return out
  for (const cm of findFiles(root, (p) => /\/src\/main\/cpp\/CMakeLists\.txt$/.test(p) && !skip(p))) {
    const cpp = dirname(cm)
    const mod = cm.slice(0, cm.indexOf('/src/main/cpp/'))
    const srcs = findFiles(cpp, (p) => /\.(c|cc|cpp|cxx|h|hpp)$/.test(p) && !/slb_rawfile\./.test(p))
    const readers = srcs.filter((p) => /OH_ResourceManager_OpenRawFile/.test(readFileSync(p, 'utf8')))
    if (!readers.length) continue
    const cocos = srcs.some((p) => /cocos|CCApplication|se::ScriptEngine/i.test(readFileSync(p, 'utf8')))
    const raw = join(mod, 'src', 'main', 'resources', 'rawfile')
    const inc = (NR.include || []).map((x) => new RegExp(x))
    const exc = (NR.exclude || []).map((x) => new RegExp(x))
    const def = cocos ? /\.(lua|luac|jsc|js)$/i : /\.(lua|luac|jsc)$/i
    const files = existsSync(raw) ? findFiles(raw, () => true).map((p) => p.slice(raw.length + 1)).filter((n) => (def.test(n) || inc.some((r) => r.test(n))) && !exc.some((r) => r.test(n)) && !uiOrFd.has(n)) : []
    let n = 0
    for (const rel of files) {
      const f = join(raw, rel)
      const plain = readFileSync(f)
      if (plain.subarray(0, 4).toString() === 'SLBR') continue // ArkTS 侧已加密（同一格式），原生侧同样能读
      writeFileSync(f, sealRaw(ek, mk, plain))
      out.files.push(rel)
      n++
    }
    // 没有要加密的文件也照样接入：ArkTS 侧加密过的配置文件，原生代码也可能读
    let txt = readFileSync(cm, 'utf8')
    if (txt.includes('slb_rawfile.cpp')) continue
    const libs = [...txt.matchAll(/add_library\s*\(\s*([\w.-]+)\s+SHARED/gi)].map((m) => m[1])
    if (!libs.length) continue
    writeFileSync(join(cpp, 'slb_rawfile.h'), rawHeader())
    writeFileSync(join(cpp, 'slb_rawfile.cpp'), rawImpl(ek, mk))
    txt += `\n# SLB-Shield：原生代码读 rawfile 时自动解密（加固时生成）\n${libs.map((l) => `target_sources(${l} PRIVATE \${CMAKE_CURRENT_SOURCE_DIR}/slb_rawfile.cpp)\ntarget_compile_options(${l} PRIVATE "SHELL:-include \${CMAKE_CURRENT_SOURCE_DIR}/slb_rawfile.h")\ntarget_link_libraries(${l} PUBLIC librawfile.z.so)`).join('\n')}\n`
    writeFileSync(cm, txt)
    out.modules.push(mod.split('/').pop())
    out.libs.push(...libs)
    out.readers.push(...readers.map((p) => p.slice(cpp.length + 1)))
    if (!n && !files.length) out.empty = (out.empty || 0) + 1
  }
  return out
}
