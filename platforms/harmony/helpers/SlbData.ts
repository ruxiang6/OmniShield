/* SLB-Shield 数据保护辅助（加固时注入）：SlbPrefs 首选项透明加密、SlbRaw 证书 / 密钥文件解密。
 * 首选项透明加密（E-01，免改源码）：加固时把业务代码的 preferences.getPreferences(...) / getPreferencesSync(...)
 * 包一层 SlbPrefs.wrap(...)。包装后接口不变：键名改为 HMAC（文件里看不到原键名），值用 ChaCha20 + HMAC-SHA256 加密；
 * 密钥 = HMAC(构建内嵌秘密, 应用签名指纹 | 包名 | 每个首选项文件的随机盐)。旧版本留下的明文值第一次读取时自动转为密文。
 * 说明：观察者（on('change')）收到的是加密后的键名。 */
import bundleManager from '@ohos.bundle.bundleManager';
import cryptoFramework from '@ohos.security.cryptoFramework';

const SECRET: number[] = [__SECRET__];
const SALT_KEY: string = 'slb__salt';
const MARK: string = '\u0001';

// ── SHA-256 / HMAC ──
const K: number[] = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
function sha256(m: Uint8Array): Uint8Array {
  const h: number[] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const l = m.length;
  const n = ((l + 9 + 63) >> 6) << 6;
  const b = new Uint8Array(n);
  b.set(m);
  b[l] = 0x80;
  const bits = l * 8;
  b[n - 4] = (bits >>> 24) & 255;
  b[n - 3] = (bits >>> 16) & 255;
  b[n - 2] = (bits >>> 8) & 255;
  b[n - 1] = bits & 255;
  b[n - 5] = Math.floor(l / 0x20000000) & 255;
  const w = new Array<number>(64);
  for (let o = 0; o < n; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = (b[o + i * 4] << 24) | (b[o + i * 4 + 1] << 16) | (b[o + i * 4 + 2] << 8) | b[o + i * 4 + 3];
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15];
      const y = w[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let a = h[0], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7], bb = h[1];
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const t1 = (hh + S1 + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const t2 = (S0 + ((a & bb) ^ (a & c) ^ (bb & c))) | 0;
      hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = bb; bb = a; a = (t1 + t2) | 0;
    }
    h[0] = (h[0] + a) | 0; h[1] = (h[1] + bb) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0;
    h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0; h[6] = (h[6] + g) | 0; h[7] = (h[7] + hh) | 0;
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    out[i * 4] = h[i] >>> 24; out[i * 4 + 1] = (h[i] >>> 16) & 255; out[i * 4 + 2] = (h[i] >>> 8) & 255; out[i * 4 + 3] = h[i] & 255;
  }
  return out;
}
function hmac(key: Uint8Array, msg: Uint8Array): Uint8Array {
  const k = new Uint8Array(64);
  k.set(key.length > 64 ? sha256(key) : key);
  const ip = new Uint8Array(64 + msg.length);
  const op = new Uint8Array(96);
  for (let i = 0; i < 64; i++) {
    ip[i] = k[i] ^ 0x36;
    op[i] = k[i] ^ 0x5c;
  }
  ip.set(msg, 64);
  op.set(sha256(ip), 64);
  return sha256(op);
}

// ── ChaCha20 ──
function chacha(key: Uint8Array, nonce: Uint8Array, data: Uint8Array): Uint8Array {
  const rd = (a: Uint8Array, o: number): number => a[o] | (a[o + 1] << 8) | (a[o + 2] << 16) | (a[o + 3] << 24);
  const st: number[] = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];
  for (let i = 0; i < 8; i++) st.push(rd(key, i * 4));
  st.push(0, rd(nonce, 0), rd(nonce, 4), rd(nonce, 8));
  const out = new Uint8Array(data.length);
  const x = new Array<number>(16);
  const R = (v: number, c: number): number => (v << c) | (v >>> (32 - c));
  const Q = (a: number, b: number, c: number, d: number): void => {
    x[a] = (x[a] + x[b]) | 0; x[d] = R(x[d] ^ x[a], 16);
    x[c] = (x[c] + x[d]) | 0; x[b] = R(x[b] ^ x[c], 12);
    x[a] = (x[a] + x[b]) | 0; x[d] = R(x[d] ^ x[a], 8);
    x[c] = (x[c] + x[d]) | 0; x[b] = R(x[b] ^ x[c], 7);
  };
  for (let o = 0, ctr = 0; o < data.length; o += 64, ctr++) {
    st[12] = ctr;
    for (let i = 0; i < 16; i++) x[i] = st[i];
    for (let i = 0; i < 10; i++) {
      Q(0, 4, 8, 12); Q(1, 5, 9, 13); Q(2, 6, 10, 14); Q(3, 7, 11, 15);
      Q(0, 5, 10, 15); Q(1, 6, 11, 12); Q(2, 7, 8, 13); Q(3, 4, 9, 14);
    }
    for (let i = 0; i < 16 && o + i * 4 < data.length; i++) {
      const v = (x[i] + st[i]) | 0;
      for (let k = 0; k < 4 && o + i * 4 + k < data.length; k++) out[o + i * 4 + k] = data[o + i * 4 + k] ^ ((v >>> (8 * k)) & 255);
    }
  }
  return out;
}

// ── 编码 ──
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
function b64e(u: Uint8Array): string {
  let s = '';
  for (let i = 0; i < u.length; i += 3) {
    const v = (u[i] << 16) | ((i + 1 < u.length ? u[i + 1] : 0) << 8) | (i + 2 < u.length ? u[i + 2] : 0);
    s += B64[(v >> 18) & 63] + B64[(v >> 12) & 63] + (i + 1 < u.length ? B64[(v >> 6) & 63] : '') + (i + 2 < u.length ? B64[v & 63] : '');
  }
  return s;
}
function b64d(s: string): Uint8Array {
  const out: number[] = [];
  let acc = 0, bits = 0;
  for (let i = 0; i < s.length; i++) {
    acc = (acc << 6) | B64.indexOf(s[i]);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 255);
    }
  }
  return new Uint8Array(out);
}
function utf8(s: string): Uint8Array {
  const out: number[] = [];
  for (let i = 0; i < s.length; i++) {
    let c = s.charCodeAt(i);
    if (c >= 0xd800 && c < 0xdc00 && i + 1 < s.length) c = 0x10000 + ((c - 0xd800) << 10) + (s.charCodeAt(++i) - 0xdc00);
    if (c < 0x80) out.push(c);
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
    else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
  }
  return new Uint8Array(out);
}
function fromUtf8(u: Uint8Array): string {
  let s = '';
  for (let i = 0; i < u.length;) {
    const c = u[i++];
    let cp = c;
    if (c >= 0xf0) cp = ((c & 7) << 18) | ((u[i++] & 63) << 12) | ((u[i++] & 63) << 6) | (u[i++] & 63);
    else if (c >= 0xe0) cp = ((c & 15) << 12) | ((u[i++] & 63) << 6) | (u[i++] & 63);
    else if (c >= 0xc0) cp = ((c & 31) << 6) | (u[i++] & 63);
    if (cp >= 0x10000) {
      cp -= 0x10000;
      s += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 1023));
    } else s += String.fromCharCode(cp);
  }
  return s;
}
function rnd(n: number): Uint8Array {
  try {
    return cryptoFramework.createRandom().generateRandomSync(n).data;
  } catch (e) {
  }
  const u = new Uint8Array(n);
  for (let i = 0; i < n; i++) u[i] = Math.floor(Math.random() * 256) ^ ((Date.now() >> (i % 8)) & 255);
  return u;
}

let IDENT: string | undefined;
function ident(): string {
  if (IDENT === undefined) {
    try {
      const b = bundleManager.getBundleInfoForSelfSync(bundleManager.BundleFlag.GET_BUNDLE_INFO_WITH_SIGNATURE_INFO);
      IDENT = b.signatureInfo.fingerprint + '|' + b.name;
    } catch (e) {
      IDENT = 'na';
    }
  }
  return IDENT;
}

// 值编码：[原键名, 类型, 值]
function pack(key: string, v: any): string {
  let t = 'j';
  let val: any = v;
  if (v instanceof Uint8Array) {
    t = 'u';
    val = b64e(v);
  } else if (typeof v === 'bigint') {
    t = 'b';
    val = v.toString();
  }
  return JSON.stringify([key, t, val]);
}
function unpack(s: string): [string, any] {
  const a = JSON.parse(s);
  if (a[1] === 'u') return [a[0], b64d(a[2])];
  if (a[1] === 'b') return [a[0], BigInt(a[2])];
  return [a[0], a[2]];
}

class Box {
  raw: any;
  key: Uint8Array;

  constructor(raw: any) {
    this.raw = raw;
    let salt: any = raw.getSync(SALT_KEY, '');
    if (typeof salt !== 'string' || salt.length < 16) {
      salt = b64e(rnd(16));
      raw.putSync(SALT_KEY, salt);
    }
    this.key = hmac(new Uint8Array(SECRET.map((x: number, i: number) => (x ^ (i * 29 + 7)) & 255)), utf8(ident() + '|' + salt));
  }

  name(k: string): string {
    return 'slb_' + b64e(hmac(this.key, utf8('n|' + k))).substring(0, 27);
  }

  seal(k: string, v: any): string {
    const n = rnd(12);
    const ek = hmac(this.key, utf8('e'));
    const c = chacha(ek, n, utf8(pack(k, v)));
    const body = new Uint8Array(12 + c.length);
    body.set(n);
    body.set(c, 12);
    const tag = hmac(hmac(this.key, utf8('m')), body).subarray(0, 16);
    const all = new Uint8Array(body.length + 16);
    all.set(body);
    all.set(tag, body.length);
    return MARK + b64e(all);
  }

  open(s: any): [string, any] | undefined {
    if (typeof s !== 'string' || s[0] !== MARK) return undefined;
    const all = b64d(s.substring(1));
    if (all.length < 28) return undefined;
    const body = all.subarray(0, all.length - 16);
    const tag = hmac(hmac(this.key, utf8('m')), body).subarray(0, 16);
    let d = 0;
    for (let i = 0; i < 16; i++) d |= tag[i] ^ all[all.length - 16 + i];
    if (d !== 0) return undefined;
    return unpack(fromUtf8(chacha(hmac(this.key, utf8('e')), body.subarray(0, 12), body.subarray(12))));
  }

  // 同步读：先读加密键；没有则读明文旧键并迁移
  readSync(k: string, def: any): any {
    const r = this.open(this.raw.getSync(this.name(k), null));
    if (r !== undefined) return r[1];
    if (this.raw.hasSync(k)) {
      const v = this.raw.getSync(k, def);
      this.raw.putSync(this.name(k), this.seal(k, v));
      this.raw.deleteSync(k);
      return v;
    }
    return def;
  }

  all(m: any): any {
    const out: any = {};
    for (const k of Object.keys(m)) {
      if (k === SALT_KEY) continue;
      const r = this.open(m[k]);
      if (r !== undefined) out[r[0]] = r[1];
      else if (!k.startsWith('slb_')) out[k] = m[k];
    }
    return out;
  }
}

function cbWrap(p: Promise<any>, cb: any): any {
  if (typeof cb === 'function') {
    p.then((v: any) => cb(undefined, v)).catch((e: any) => cb(e, undefined));
    return undefined;
  }
  return p;
}

function wrapOne(raw: any): any {
  if (raw === undefined || raw === null || raw.__slb) return raw;
  const box = new Box(raw);
  const w: any = {
    __slb: true,
    get: (k: string, def: any, cb?: any): any => cbWrap(Promise.resolve().then(() => box.readSync(k, def)), cb),
    getSync: (k: string, def: any): any => box.readSync(k, def),
    put: (k: string, v: any, cb?: any): any => cbWrap(Promise.resolve().then(() => {
      raw.putSync(box.name(k), box.seal(k, v));
      if (raw.hasSync(k)) raw.deleteSync(k);
    }), cb),
    putSync: (k: string, v: any): void => {
      raw.putSync(box.name(k), box.seal(k, v));
      if (raw.hasSync(k)) raw.deleteSync(k);
    },
    has: (k: string, cb?: any): any => cbWrap(Promise.resolve().then(() => raw.hasSync(box.name(k)) || raw.hasSync(k)), cb),
    hasSync: (k: string): boolean => raw.hasSync(box.name(k)) || raw.hasSync(k),
    delete: (k: string, cb?: any): any => cbWrap(Promise.resolve().then(() => {
      raw.deleteSync(box.name(k));
      if (raw.hasSync(k)) raw.deleteSync(k);
    }), cb),
    deleteSync: (k: string): void => {
      raw.deleteSync(box.name(k));
      if (raw.hasSync(k)) raw.deleteSync(k);
    },
    getAll: (cb?: any): any => cbWrap(raw.getAll().then((m: any) => box.all(m)), cb),
    getAllSync: (): any => box.all(raw.getAllSync()),
    clear: (cb?: any): any => cbWrap(Promise.resolve().then(() => {
      const salt = raw.getSync(SALT_KEY, '');
      raw.clearSync();
      raw.putSync(SALT_KEY, salt);
    }), cb),
    clearSync: (): void => {
      const salt = raw.getSync(SALT_KEY, '');
      raw.clearSync();
      raw.putSync(SALT_KEY, salt);
    }
  };
  // 其他方法（flush / on / off / …）直接交给系统对象
  return new Proxy(w, {
    get: (t: any, p: any): any => {
      if (p in t) return t[p];
      const v = raw[p];
      return typeof v === 'function' ? v.bind(raw) : v;
    }
  });
}

export class SlbPrefs {
  /** 包装 getPreferences（Promise）或 getPreferencesSync（对象）的返回值 */
  static wrap<T>(x: T): T {
    const a: any = x;
    if (a !== null && a !== undefined && typeof a.then === 'function') return a.then((p: any) => wrapOne(p)) as T;
    return wrapOne(a) as T;
  }
}

const RAW_BOUND: boolean = __RAWBOUND__;
let RAWKEY: Uint8Array | undefined;
/** 证书 / 密钥文件加密（C-08）：加固时 rawfile 里的 .cer / .pem / .p12 等被加密（文件头 SLBR）；读取接口返回值经此解密，业务代码不变 */
export class SlbRaw {
  static dec<T>(x: T): T {
    const a: any = x;
    if (a !== null && a !== undefined && typeof a.then === 'function') return a.then((u: any) => SlbRaw.open(u)) as T;
    return SlbRaw.open(a) as T;
  }

  static open(u: any): any {
    if (!(u instanceof Uint8Array) || u.length < 36 || u[0] !== 0x53 || u[1] !== 0x4c || u[2] !== 0x42 || u[3] !== 0x52) return u;
    if (RAWKEY === undefined) {
      const sec = new Uint8Array(SECRET.map((x: number, i: number) => (x ^ (i * 29 + 7)) & 255));
      RAWKEY = hmac(sec, utf8('raw|' + (RAW_BOUND ? ident() : '')));
    }
    const body = u.subarray(4, u.length - 16);
    const tag = hmac(hmac(RAWKEY, utf8('m')), body).subarray(0, 16);
    let d = 0;
    for (let i = 0; i < 16; i++) d |= tag[i] ^ u[u.length - 16 + i];
    if (d !== 0) throw new Error('rawfile integrity');
    return chacha(hmac(RAWKEY, utf8('e')), body.subarray(0, 12), body.subarray(12));
  }
}
