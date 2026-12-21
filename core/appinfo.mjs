// 安装包信息提取（纯 JS，不依赖 Android SDK / Xcode，Linux 服务器上同样可用）：盗版仿冒监测、取证用。
//   APK：包名、版本、应用名（resources.arsc 解析，优先默认 / 中文）、图标（按密度取最清晰的 PNG，自适应图标合成前景 + 背景）、
//        权限、签名证书（v2 / v3 签名块，没有则 v1 的 PKCS#7）
//   IPA：Bundle ID、名称、版本（二进制 / XML plist）、图标（含苹果 CgBI 压缩 PNG）、签名证书与团队（Mach-O 代码签名里的 CMS、
//        embedded.mobileprovision）
//   HAP / APP：bundleName、版本、名称（能直接读到时）、图标、签名证书（HAP 签名块里的 PKCS#7）
// 图标相似度：解码成 RGBA → 白底合成 → 灰度，算 dHash（9×8 差分）与 pHash（32×32 DCT 取低频 8×8），各 64 位。
// WebP 图标：Node 没有内置解码，依次尝试 dwebp（libwebp）、sips（macOS）转 PNG；都没有时图标标为无法比对。
import { createHash, X509Certificate } from 'crypto'
import { execFileSync } from 'child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { deflateSync, inflateRawSync, inflateSync } from 'zlib'

// ───────────────────────── ZIP ─────────────────────────
export function zipEntries(buf) {
  let e = buf.length - 22
  const min = Math.max(0, buf.length - 22 - 65535)
  while (e >= min && buf.readUInt32LE(e) !== 0x06054b50) e--
  if (e < min) throw new Error('不是 ZIP 文件')
  let n = buf.readUInt16LE(e + 10)
  let cd = buf.readUInt32LE(e + 16)
  // ZIP64
  if ((cd === 0xffffffff || n === 0xffff) && e >= 20 && buf.readUInt32LE(e - 20) === 0x07064b50) {
    const z = Number(buf.readBigUInt64LE(e - 12))
    n = Number(buf.readBigUInt64LE(z + 32))
    cd = Number(buf.readBigUInt64LE(z + 48))
  }
  const out = new Map()
  let p = cd
  for (let i = 0; i < n && buf.readUInt32LE(p) === 0x02014b50; i++) {
    const method = buf.readUInt16LE(p + 10)
    let csize = buf.readUInt32LE(p + 20)
    let usize = buf.readUInt32LE(p + 24)
    const nl = buf.readUInt16LE(p + 28)
    const xl = buf.readUInt16LE(p + 30)
    const cl = buf.readUInt16LE(p + 32)
    let off = buf.readUInt32LE(p + 42)
    const name = buf.toString('utf8', p + 46, p + 46 + nl)
    // ZIP64 扩展字段
    if (csize === 0xffffffff || usize === 0xffffffff || off === 0xffffffff) {
      let x = p + 46 + nl
      const xe = x + xl
      while (x + 4 <= xe) {
        const id = buf.readUInt16LE(x)
        const sz = buf.readUInt16LE(x + 2)
        if (id === 1) {
          let q = x + 4
          if (usize === 0xffffffff) (usize = Number(buf.readBigUInt64LE(q))), (q += 8)
          if (csize === 0xffffffff) (csize = Number(buf.readBigUInt64LE(q))), (q += 8)
          if (off === 0xffffffff) off = Number(buf.readBigUInt64LE(q))
        }
        x += 4 + sz
      }
    }
    out.set(name, { name, method, csize, usize, off })
    p += 46 + nl + xl + cl
  }
  out.cdOffset = cd
  return out
}
export function zipRead(buf, ent) {
  if (!ent) return null
  const p = ent.off
  if (buf.readUInt32LE(p) !== 0x04034b50) return null
  const s = p + 30 + buf.readUInt16LE(p + 26) + buf.readUInt16LE(p + 28)
  const raw = buf.subarray(s, s + ent.csize)
  if (ent.method === 0) return Buffer.from(raw)
  if (ent.method === 8) return inflateRawSync(raw)
  return null
}

// ───────────────────────── DER / 证书 ─────────────────────────
function derAt(b, p) {
  const tag = b[p]
  let len = b[p + 1]
  let hl = 2
  if (len & 0x80) {
    const k = len & 0x7f
    len = 0
    for (let i = 0; i < k; i++) len = len * 256 + b[p + 2 + i]
    hl = 2 + k
  }
  return { tag, hl, len, start: p, body: p + hl, end: p + hl + len }
}
function derChildren(b, node) {
  const out = []
  for (let p = node.body; p < node.end; ) {
    const c = derAt(b, p)
    out.push(c)
    p = c.end
  }
  return out
}
/** PKCS#7 / CMS SignedData（DER）里的全部证书 */
export function pkcs7Certs(der) {
  try {
    const ci = derAt(der, 0)
    const [, explicit] = derChildren(der, ci)
    const sd = derChildren(der, explicit)[0]
    const certSet = derChildren(der, sd).find((c) => c.tag === 0xa0)
    if (!certSet) return []
    return derChildren(der, certSet).filter((c) => c.tag === 0x30).map((c) => Buffer.from(der.subarray(c.start, c.end)))
  } catch {
    return []
  }
}
export function certInfo(der) {
  const sha256 = createHash('sha256').update(der).digest('hex')
  let subject = ''
  let issuer = ''
  let notAfter = ''
  try {
    const x = new X509Certificate(der)
    subject = x.subject.replace(/\n/g, ', ')
    issuer = x.issuer.replace(/\n/g, ', ')
    notAfter = x.validTo
  } catch {}
  return { sha256, subject, issuer, notAfter }
}
/** 证书去重、终端证书（非 CA）排前面，保持原有先后 */
export function leafFirst(ders) {
  const seen = new Set()
  const uniq = ders.filter((d) => {
    const h = createHash('sha256').update(d).digest('hex')
    return seen.has(h) ? false : seen.add(h)
  })
  const isCa = (d) => {
    try {
      return new X509Certificate(d).ca
    } catch {
      return false
    }
  }
  return [...uniq.filter((d) => !isCa(d)), ...uniq.filter(isCa)]
}
// 在一段字节里找 PKCS#7 SignedData（OID 1.2.840.113549.1.7.2），取出证书
const P7_OID = Buffer.from('06092a864886f70d010702', 'hex')
function scanPkcs7(buf) {
  for (let i = buf.indexOf(P7_OID); i >= 0; i = buf.indexOf(P7_OID, i + 1)) {
    // 往前找包住它的 SEQUENCE 头（30 82 xx xx / 30 83 / 30 80）
    for (const back of [4, 5, 3, 2]) {
      const s = i - back
      if (s < 0 || buf[s] !== 0x30) continue
      try {
        const n = derAt(buf, s)
        if (n.body !== i || n.end > buf.length) continue
        const certs = pkcs7Certs(buf.subarray(s, n.end))
        if (certs.length) return certs
      } catch {}
    }
  }
  return []
}

// ───────────────────────── APK 签名 ─────────────────────────
const V2 = 0x7109871a
const V3 = 0xf05368c0
const V31 = 0x1b93ad61
function sigBlockPairs(buf, cd, magic = 'APK Sig Block 42') {
  if (cd < 32 || buf.toString('latin1', cd - 16, cd) !== magic) return null
  const sizeTail = Number(buf.readBigUInt64LE(cd - 24))
  const start = cd - sizeTail - 8
  if (start < 0 || Number(buf.readBigUInt64LE(start)) !== sizeTail) return null
  const pairs = new Map()
  for (let p = start + 8; p < cd - 24; ) {
    const len = Number(buf.readBigUInt64LE(p))
    pairs.set(buf.readUInt32LE(p + 8), buf.subarray(p + 12, p + 8 + len))
    p += 8 + len
  }
  return pairs
}
const lp = (b, p) => {
  const n = b.readUInt32LE(p)
  return { v: b.subarray(p + 4, p + 4 + n), next: p + 4 + n }
}
function v2Certs(val) {
  // signers(lp) → signer(lp) → signedData(lp) → digests(lp) , certificates(lp → cert(lp)...)
  const out = []
  const signers = lp(val, 0).v
  for (let p = 0; p < signers.length; ) {
    const s = lp(signers, p)
    p = s.next
    const sd = lp(s.v, 0).v
    const digests = lp(sd, 0)
    const certs = lp(sd, digests.next).v
    for (let q = 0; q < certs.length; ) {
      const c = lp(certs, q)
      out.push(Buffer.from(c.v))
      q = c.next
    }
  }
  return out
}
export function apkCerts(buf, ents = zipEntries(buf)) {
  const pairs = sigBlockPairs(buf, ents.cdOffset)
  const schemes = []
  let certs = []
  if (pairs) {
    for (const [id, nm] of [[V31, 'v3.1'], [V3, 'v3'], [V2, 'v2']]) {
      if (!pairs.has(id)) continue
      schemes.push(nm)
      if (!certs.length) {
        try {
          certs = v2Certs(pairs.get(id))
        } catch {}
      }
    }
  }
  const v1 = [...ents.keys()].find((n) => /^META-INF\/[^/]+\.(RSA|DSA|EC)$/i.test(n))
  if (v1) {
    schemes.push('v1')
    if (!certs.length) certs = pkcs7Certs(zipRead(buf, ents.get(v1)))
  }
  return { schemes: schemes.reverse(), certs: leafFirst(certs).map(certInfo) }
}

// ───────────────────────── AXML（二进制 XML） ─────────────────────────
function stringPool(b, p) {
  const count = b.readUInt32LE(p + 8)
  const flags = b.readUInt32LE(p + 16)
  const strStart = b.readUInt32LE(p + 20)
  const hs = b.readUInt16LE(p + 2)
  const utf8 = (flags & 0x100) !== 0
  const strs = new Array(count)
  const base = p + strStart
  for (let i = 0; i < count; i++) {
    let q = base + b.readUInt32LE(p + hs + i * 4)
    try {
      if (utf8) {
        q += b[q] & 0x80 ? 2 : 1
        let n = b[q]
        if (n & 0x80) n = ((n & 0x7f) << 8) | b[q + 1], q += 2
        else q += 1
        strs[i] = b.toString('utf8', q, q + n)
      } else {
        let n = b.readUInt16LE(q)
        if (n & 0x8000) n = ((n & 0x7fff) << 16) | b.readUInt16LE(q + 2), q += 4
        else q += 2
        strs[i] = b.toString('utf16le', q, q + n * 2)
      }
    } catch {
      strs[i] = ''
    }
  }
  return strs
}
const A_LABEL = 0x01010001
const A_ICON = 0x01010002
const A_NAME = 0x01010003
const A_VNAME = 0x0101021c
const A_VCODE = 0x0101021b
const A_ROUND = 0x0101052c
const A_DRAWABLE = 0x01010199
/** 解析二进制 XML，返回元素列表 [{ name, depth, attrs: [{ name, id, type, data, str }] }] */
export function parseAxml(b) {
  if (!b || b.length < 8 || b.readUInt16LE(0) !== 0x0003) return []
  let strs = []
  let ids = []
  const els = []
  let depth = 0
  for (let p = b.readUInt16LE(2); p + 8 <= b.length; ) {
    const type = b.readUInt16LE(p)
    const size = b.readUInt32LE(p + 4)
    if (size < 8) break
    if (type === 0x0001) strs = stringPool(b, p)
    else if (type === 0x0180) {
      const hs = b.readUInt16LE(p + 2)
      ids = []
      for (let q = p + hs; q < p + size; q += 4) ids.push(b.readUInt32LE(q))
    } else if (type === 0x0102) {
      const x = p + 16
      const name = strs[b.readUInt32LE(x + 4)] || ''
      const aStart = b.readUInt16LE(x + 8)
      const aSize = b.readUInt16LE(x + 10) || 20
      const aCount = b.readUInt16LE(x + 12)
      const attrs = []
      for (let i = 0; i < aCount; i++) {
        const a = x + aStart + i * aSize
        const ni = b.readUInt32LE(a + 4)
        const raw = b.readUInt32LE(a + 8)
        const dt = b[a + 15]
        const data = b.readUInt32LE(a + 16)
        attrs.push({ name: strs[ni] || '', id: ids[ni] || 0, type: dt, data, str: raw !== 0xffffffff ? strs[raw] : dt === 3 ? strs[data] : undefined })
      }
      els.push({ name, depth: depth++, attrs })
    } else if (type === 0x0103) depth--
    p += size
  }
  return els
}
const attrOf = (el, id, name) => el?.attrs.find((a) => (id && a.id === id) || (name && a.name === name))

// ───────────────────────── resources.arsc ─────────────────────────
/** 解析资源表：返回 resolve(resId) → [{ config: { lang, country, density }, type, data, str }] */
export function parseArsc(b) {
  const map = new Map()
  if (!b || b.length < 12 || b.readUInt16LE(0) !== 0x0002) return { get: () => [] }
  let gstr = []
  for (let p = b.readUInt16LE(2); p + 8 <= b.length; ) {
    const type = b.readUInt16LE(p)
    const size = b.readUInt32LE(p + 4)
    if (size < 8) break
    if (type === 0x0001) gstr = stringPool(b, p)
    else if (type === 0x0200) {
      const pid = b.readUInt32LE(p + 8)
      const hs = b.readUInt16LE(p + 2)
      for (let q = p + hs; q + 8 <= p + size; ) {
        const t = b.readUInt16LE(q)
        const sz = b.readUInt32LE(q + 4)
        if (sz < 8) break
        if (t === 0x0201) {
          const th = b.readUInt16LE(q + 2)
          const tid = b[q + 8]
          const flags = b[q + 9]
          const count = b.readUInt32LE(q + 12)
          const entriesStart = b.readUInt32LE(q + 16)
          const cfg = q + 20
          const lang = b.toString('latin1', cfg + 8, cfg + 10).replace(/\0/g, '')
          const country = b.toString('latin1', cfg + 10, cfg + 12).replace(/\0/g, '')
          const density = b.readUInt16LE(cfg + 14)
          const config = { lang, country, density }
          const sparse = flags & 0x01
          const off16 = flags & 0x02
          const add = (idx, eo) => {
            const e = q + entriesStart + eo
            if (e + 8 > q + sz) return
            const eflags = b.readUInt16LE(e + 2)
            let dt
            let data
            if (eflags & 0x08) {
              // 紧凑条目：key(u16) flags(u16，高字节为类型) data(u32)
              dt = eflags >> 8
              data = b.readUInt32LE(e + 4)
            } else {
              if (eflags & 0x01) return // 复杂条目（样式 / 数组），这里用不到
              const esz = b.readUInt16LE(e)
              const v = e + esz
              dt = b[v + 3]
              data = b.readUInt32LE(v + 4)
            }
            const rid = ((pid & 0xff) << 24) | (tid << 16) | idx
            const arr = map.get(rid >>> 0) || []
            arr.push({ config, type: dt, data, str: dt === 3 ? gstr[data] : undefined })
            map.set(rid >>> 0, arr)
          }
          if (sparse) {
            for (let i = 0; i < count; i++) {
              const r = q + th + i * 4
              add(b.readUInt16LE(r), b.readUInt16LE(r + 2) * 4)
            }
          } else if (off16) {
            for (let i = 0; i < count; i++) {
              const o = b.readUInt16LE(q + th + i * 2)
              if (o !== 0xffff) add(i, o * 4)
            }
          } else {
            for (let i = 0; i < count; i++) {
              const o = b.readUInt32LE(q + th + i * 4)
              if (o !== 0xffffffff) add(i, o)
            }
          }
        }
        q += sz
      }
    }
    p += size
  }
  return { get: (id) => map.get(id >>> 0) || [] }
}
/** 按语言偏好取字符串资源（默认 → 中文 → 英文 → 任意），跟随引用 */
function resString(arsc, id, depth = 0) {
  const vals = arsc.get(id)
  if (!vals.length || depth > 5) return ''
  const pick = vals.find((v) => !v.config.lang) || vals.find((v) => v.config.lang === 'zh') || vals.find((v) => v.config.lang === 'en') || vals[0]
  if (pick.type === 3) return pick.str || ''
  if (pick.type === 1) return resString(arsc, pick.data, depth + 1)
  return ''
}
/** 文件型资源（图标）：按密度从高到低给出候选路径 */
function resFiles(arsc, id, depth = 0) {
  const vals = arsc.get(id)
  if (depth > 5) return []
  const out = []
  for (const v of vals.slice().sort((a, b) => (b.config.density === 0xffff ? -1 : b.config.density) - (a.config.density === 0xffff ? -1 : a.config.density))) {
    if (v.type === 3 && v.str) out.push(v.str)
    else if (v.type === 1) out.push(...resFiles(arsc, v.data, depth + 1))
    else if (v.type >= 0x1c && v.type <= 0x1f) out.push({ color: v.data })
  }
  return out
}

// ───────────────────────── 图像解码 ─────────────────────────
/** PNG（含 Adam7 隔行、调色板、16 位、苹果 CgBI）→ { w, h, rgba } */
export function decodePng(b) {
  if (!b || b.length < 8 || b.readUInt32BE(0) !== 0x89504e47) return null
  let p = 8
  let w = 0, h = 0, depth = 8, ctype = 6, interlace = 0, cgbi = false
  let plte = null
  let trns = null
  const idat = []
  while (p + 8 <= b.length) {
    const len = b.readUInt32BE(p)
    const type = b.toString('latin1', p + 4, p + 8)
    const d = b.subarray(p + 8, p + 8 + len)
    if (type === 'CgBI') cgbi = true
    else if (type === 'IHDR') (w = d.readUInt32BE(0)), (h = d.readUInt32BE(4)), (depth = d[8]), (ctype = d[9]), (interlace = d[12])
    else if (type === 'PLTE') plte = d
    else if (type === 'tRNS') trns = d
    else if (type === 'IDAT') idat.push(d)
    else if (type === 'IEND') break
    p += 12 + len
  }
  if (!w || !h || w * h > 64e6) return null
  let raw
  try {
    raw = cgbi ? inflateRawSync(Buffer.concat(idat)) : inflateSync(Buffer.concat(idat))
  } catch {
    try {
      raw = inflateRawSync(Buffer.concat(idat))
    } catch {
      return null
    }
  }
  const chans = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 }[ctype]
  if (!chans) return null
  const bpp = Math.max(1, (chans * depth) >> 3)
  const rgba = Buffer.alloc(w * h * 4)
  const sample = (row, x, c) => {
    if (depth === 8) return row[x * chans + c]
    if (depth === 16) return row[(x * chans + c) * 2]
    const per = 8 / depth
    const byte = row[Math.floor(x / per)]
    const shift = 8 - depth * ((x % per) + 1)
    const v = (byte >> shift) & ((1 << depth) - 1)
    return ctype === 3 ? v : Math.round((v * 255) / ((1 << depth) - 1))
  }
  let pos = 0
  const pass = (x0, y0, dx, dy) => {
    const pw = Math.ceil((w - x0) / dx)
    const ph = Math.ceil((h - y0) / dy)
    if (pw <= 0 || ph <= 0) return
    const stride = Math.ceil((pw * chans * depth) / 8)
    let prev = Buffer.alloc(stride)
    for (let y = 0; y < ph; y++) {
      const f = raw[pos]
      const row = Buffer.from(raw.subarray(pos + 1, pos + 1 + stride))
      pos += 1 + stride
      for (let i = 0; i < stride; i++) {
        const a = i >= bpp ? row[i - bpp] : 0
        const up = prev[i]
        const c = i >= bpp ? prev[i - bpp] : 0
        let v = row[i]
        if (f === 1) v += a
        else if (f === 2) v += up
        else if (f === 3) v += (a + up) >> 1
        else if (f === 4) {
          const pp = a + up - c
          const pa = Math.abs(pp - a), pb = Math.abs(pp - up), pc = Math.abs(pp - c)
          v += pa <= pb && pa <= pc ? a : pb <= pc ? up : c
        }
        row[i] = v & 0xff
      }
      prev = row
      for (let x = 0; x < pw; x++) {
        const o = ((y0 + y * dy) * w + (x0 + x * dx)) * 4
        let r, g, bb, al = 255
        if (ctype === 3) {
          const i = sample(row, x, 0)
          r = plte?.[i * 3] ?? 0
          g = plte?.[i * 3 + 1] ?? 0
          bb = plte?.[i * 3 + 2] ?? 0
          al = trns && i < trns.length ? trns[i] : 255
        } else if (ctype === 0 || ctype === 4) {
          r = g = bb = sample(row, x, 0)
          if (ctype === 4) al = sample(row, x, 1)
        } else {
          r = sample(row, x, 0)
          g = sample(row, x, 1)
          bb = sample(row, x, 2)
          if (ctype === 6) al = sample(row, x, 3)
        }
        if (cgbi) {
          // CgBI：BGRA、预乘 alpha
          ;[r, bb] = [bb, r]
          if (al > 0 && al < 255) (r = Math.min(255, Math.round((r * 255) / al))), (g = Math.min(255, Math.round((g * 255) / al))), (bb = Math.min(255, Math.round((bb * 255) / al)))
        }
        rgba[o] = r
        rgba[o + 1] = g
        rgba[o + 2] = bb
        rgba[o + 3] = al
      }
    }
  }
  if (interlace) for (const [x0, y0, dx, dy] of [[0, 0, 8, 8], [4, 0, 8, 8], [0, 4, 4, 8], [2, 0, 4, 4], [0, 2, 2, 4], [1, 0, 2, 2], [0, 1, 1, 2]]) pass(x0, y0, dx, dy)
  else pass(0, 0, 1, 1)
  return { w, h, rgba }
}
/** 裁掉四周全透明的边（不同 SVG 渲染器画布留白不同） */
function trim(img) {
  let x0 = img.w, y0 = img.h, x1 = -1, y1 = -1
  // 背景：右下角像素（透明或渲染器铺的底色）
  const bo = (img.w * img.h - 1) * 4
  const bg = [img.rgba[bo], img.rgba[bo + 1], img.rgba[bo + 2], img.rgba[bo + 3]]
  const isBg = (o) => (bg[3] < 8 ? img.rgba[o + 3] < 8 : Math.abs(img.rgba[o] - bg[0]) + Math.abs(img.rgba[o + 1] - bg[1]) + Math.abs(img.rgba[o + 2] - bg[2]) + Math.abs(img.rgba[o + 3] - bg[3]) < 24)
  for (let y = 0; y < img.h; y++) for (let x = 0; x < img.w; x++) if (!isBg((y * img.w + x) * 4)) (x0 = Math.min(x0, x)), (y0 = Math.min(y0, y)), (x1 = Math.max(x1, x)), (y1 = Math.max(y1, y))
  if (x1 < 0) return img
  const w = x1 - x0 + 1, h = y1 - y0 + 1
  const rgba = Buffer.alloc(w * h * 4)
  for (let y = 0; y < h; y++) img.rgba.copy(rgba, y * w * 4, ((y + y0) * img.w + x0) * 4, ((y + y0) * img.w + x0 + w) * 4)
  return { w, h, rgba }
}
/** WebP / SVG 等：借助系统工具转 PNG */
function decodeViaTool(buf, ext) {
  const d = mkdtempSync(join(tmpdir(), 'slb-img-'))
  try {
    const src = join(d, `i.${ext}`)
    const dst = join(d, 'o.png')
    writeFileSync(src, buf)
    const tools =
      ext === 'svg'
        ? [['rsvg-convert', ['-w', '128', '-h', '128', '-o', dst, src], dst], ['magick', ['-background', 'none', src, '-resize', '128x128', dst], dst], ['qlmanage', ['-t', '-s', '128', '-o', d, src], join(d, 'i.svg.png')]]
        : [['dwebp', [src, '-o', dst], dst], ['sips', ['-s', 'format', 'png', src, '--out', dst], dst], ['magick', [src, dst], dst]]
    for (const [cmd, args, out] of tools) {
      try {
        execFileSync(cmd, args, { stdio: 'ignore', timeout: 20000 })
        const png = decodePng(readFileSync(out))
        if (png) return ext === 'svg' ? trim(png) : png
      } catch {}
    }
    return null
  } finally {
    rmSync(d, { recursive: true, force: true })
  }
}
export function decodeImage(buf, name = '') {
  if (!buf) return null
  if (buf.readUInt32BE(0) === 0x89504e47) return decodePng(buf)
  if (buf.toString('latin1', 0, 4) === 'RIFF' && buf.toString('latin1', 8, 12) === 'WEBP') return decodeViaTool(buf, 'webp')
  if (buf[0] === 0xff && buf[1] === 0xd8) return decodeViaTool(buf, 'jpg')
  if (/\.svg$/i.test(name) || /^\s*(<\?xml[^>]*>\s*)?<svg[\s>]/.test(buf.toString('utf8', 0, 200))) return decodeViaTool(buf, 'svg')
  return null
}
/** 合成：背景（颜色或图）+ 前景，统一缩放到 size×size，返回 RGBA */
function resize(img, size) {
  const out = new Float64Array(size * size * 4)
  for (let y = 0; y < size; y++)
    for (let x = 0; x < size; x++) {
      // 区域平均
      const x0 = Math.floor((x * img.w) / size), x1 = Math.max(x0 + 1, Math.floor(((x + 1) * img.w) / size))
      const y0 = Math.floor((y * img.h) / size), y1 = Math.max(y0 + 1, Math.floor(((y + 1) * img.h) / size))
      let r = 0, g = 0, b = 0, a = 0, n = 0
      for (let yy = y0; yy < y1; yy++)
        for (let xx = x0; xx < x1; xx++) {
          const o = (yy * img.w + xx) * 4
          const al = img.rgba[o + 3] / 255
          r += img.rgba[o] * al
          g += img.rgba[o + 1] * al
          b += img.rgba[o + 2] * al
          a += al
          n++
        }
      const o = (y * size + x) * 4
      out[o] = a ? r / a : 0
      out[o + 1] = a ? g / a : 0
      out[o + 2] = a ? b / a : 0
      out[o + 3] = (a / n) * 255
    }
  return out
}
export function compose(layers, size = 64) {
  const out = new Float64Array(size * size * 4).fill(255)
  for (const l of layers) {
    if (!l) continue
    if (l.color !== undefined) {
      const c = l.color >>> 0
      const al = (c >>> 24) / 255
      for (let i = 0; i < size * size; i++) {
        out[i * 4] = out[i * 4] * (1 - al) + ((c >> 16) & 255) * al
        out[i * 4 + 1] = out[i * 4 + 1] * (1 - al) + ((c >> 8) & 255) * al
        out[i * 4 + 2] = out[i * 4 + 2] * (1 - al) + (c & 255) * al
      }
      continue
    }
    const r = resize(l, size)
    for (let i = 0; i < size * size; i++) {
      const al = r[i * 4 + 3] / 255
      for (let c = 0; c < 3; c++) out[i * 4 + c] = out[i * 4 + c] * (1 - al) + r[i * 4 + c] * al
    }
  }
  return { size, rgba: out }
}
function gray(img) {
  const g = new Float64Array(img.size * img.size)
  for (let i = 0; i < g.length; i++) g[i] = 0.299 * img.rgba[i * 4] + 0.587 * img.rgba[i * 4 + 1] + 0.114 * img.rgba[i * 4 + 2]
  return g
}
function shrink(g, s, t) {
  const out = new Float64Array(t * t)
  for (let y = 0; y < t; y++)
    for (let x = 0; x < t; x++) {
      let v = 0, n = 0
      for (let yy = Math.floor((y * s) / t); yy < Math.max(Math.floor((y * s) / t) + 1, Math.floor(((y + 1) * s) / t)); yy++)
        for (let xx = Math.floor((x * s) / t); xx < Math.max(Math.floor((x * s) / t) + 1, Math.floor(((x + 1) * s) / t)); xx++) (v += g[yy * s + xx]), n++
      out[y * t + x] = v / n
    }
  return out
}
/** 图标感知哈希：{ d: dHash, p: pHash（各 64 位十六进制）, c: 4×4 平均颜色网格（48 字节十六进制） }
 *  相似度用 pHash（结构）与颜色网格（配色）各占一半：实测 6 个不同应用两两最高 0.69，同图标缩放重压 / 裁边 / 调亮后最低 0.85 */
export function imageHash(img) {
  const c = img.size ? img : compose([img], 64)
  const g = gray(c)
  // dHash：9×8，相邻像素比较
  const s9 = new Float64Array(72)
  {
    const t = shrink(g, c.size, 72) // 先缩到 72×72 再取 9×8
    for (let y = 0; y < 8; y++) for (let x = 0; x < 9; x++) s9[y * 9 + x] = t[Math.floor((y * 72) / 8) * 72 + Math.floor((x * 72) / 9)]
  }
  let d = 0n
  for (let y = 0; y < 8; y++) for (let x = 0; x < 8; x++) d = (d << 1n) | (s9[y * 9 + x] > s9[y * 9 + x + 1] ? 1n : 0n)
  // pHash：32×32 DCT，取左上 8×8（去掉直流分量）与中位数比较
  const N = 32
  const m = shrink(g, c.size, N)
  const cos = []
  for (let u = 0; u < 8; u++) {
    cos[u] = []
    for (let x = 0; x < N; x++) cos[u][x] = Math.cos(((2 * x + 1) * u * Math.PI) / (2 * N))
  }
  const dct = []
  for (let u = 0; u < 8; u++)
    for (let v = 0; v < 8; v++) {
      let s = 0
      for (let y = 0; y < N; y++) for (let x = 0; x < N; x++) s += m[y * N + x] * cos[u][y] * cos[v][x]
      dct.push(s)
    }
  const ac = dct.slice(1)
  const med = ac.slice().sort((a, b) => a - b)[Math.floor(ac.length / 2)]
  let ph = 0n
  for (const v of dct) ph = (ph << 1n) | (v > med ? 1n : 0n)
  // 颜色网格：64×64 合成图按 16×16 块取平均 RGB
  const grid = Buffer.alloc(48)
  for (let gy = 0; gy < 4; gy++)
    for (let gx = 0; gx < 4; gx++) {
      const sm = [0, 0, 0]
      const bs = c.size / 4
      for (let y = Math.floor(gy * bs); y < Math.floor((gy + 1) * bs); y++) for (let x = Math.floor(gx * bs); x < Math.floor((gx + 1) * bs); x++) for (let k = 0; k < 3; k++) sm[k] += c.rgba[(y * c.size + x) * 4 + k]
      const n = Math.floor(bs) * Math.floor(bs)
      for (let k = 0; k < 3; k++) grid[(gy * 4 + gx) * 3 + k] = Math.round(sm[k] / n)
    }
  return { d: d.toString(16).padStart(16, '0'), p: ph.toString(16).padStart(16, '0'), c: grid.toString('hex') }
}
/** 合成后的图标（Float RGBA）编码成 PNG：控制台缩略图、证据包用 */
export function encodePng(img) {
  const { size } = img
  const raw = Buffer.alloc(size * (size * 4 + 1))
  for (let y = 0; y < size; y++) {
    raw[y * (size * 4 + 1)] = 0
    for (let x = 0; x < size; x++) for (let c = 0; c < 4; c++) raw[y * (size * 4 + 1) + 1 + x * 4 + c] = Math.max(0, Math.min(255, Math.round(img.rgba[(y * size + x) * 4 + c])))
  }
  const crcT = []
  for (let n = 0; n < 256; n++) {
    let c = n
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
    crcT[n] = c >>> 0
  }
  const crc = (b) => {
    let c = 0xffffffff
    for (const x of b) c = crcT[(c ^ x) & 255] ^ (c >>> 8)
    return (c ^ 0xffffffff) >>> 0
  }
  const chunk = (t, d) => {
    const l = Buffer.alloc(4)
    l.writeUInt32BE(d.length)
    const td = Buffer.concat([Buffer.from(t, 'latin1'), d])
    const c = Buffer.alloc(4)
    c.writeUInt32BE(crc(td))
    return Buffer.concat([l, td, c])
  }
  const ih = Buffer.alloc(13)
  ih.writeUInt32BE(size, 0)
  ih.writeUInt32BE(size, 4)
  ih[8] = 8
  ih[9] = 6
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ih), chunk('IDAT', deflateSync(raw)), chunk('IEND', Buffer.alloc(0))])
}
const popcnt = (x) => {
  let n = 0
  while (x) (n += Number(x & 1n)), (x >>= 1n)
  return n
}
/** 两个图标的相似度 0..1：pHash 汉明相似度与颜色网格相似度各占一半（老记录没有颜色网格时退回 dHash + pHash） */
export function iconSimilarity(a, b) {
  if (!a || !b) return null
  const pp = popcnt(BigInt('0x' + a.p) ^ BigInt('0x' + b.p))
  if (a.c && b.c) {
    const x = Buffer.from(a.c, 'hex')
    const y = Buffer.from(b.c, 'hex')
    let diff = 0
    for (let i = 0; i < x.length; i++) diff += Math.abs(x[i] - y[i])
    return 0.5 * (1 - pp / 64) + 0.5 * (1 - diff / x.length / 255)
  }
  const dd = popcnt(BigInt('0x' + a.d) ^ BigInt('0x' + b.d))
  return 1 - (dd + pp) / 128
}

// ───────────────────────── 名称相似度 ─────────────────────────
export function normName(s) {
  return String(s || '')
    .normalize('NFKC')
    .toLowerCase()
    .replace(/[\s·・\-_—–.,，。:：!！?？'"“”‘’()（）[\]【】<>《》|/\\~@#$%^&*+=]/g, '')
}
function lev(a, b) {
  const A = [...a], B = [...b]
  const dp = Array.from({ length: B.length + 1 }, (_, i) => i)
  for (let i = 1; i <= A.length; i++) {
    let prev = dp[0]
    dp[0] = i
    for (let j = 1; j <= B.length; j++) {
      const t = dp[j]
      dp[j] = Math.min(dp[j] + 1, dp[j - 1] + 1, prev + (A[i - 1] === B[j - 1] ? 0 : 1))
      prev = t
    }
  }
  return dp[B.length]
}
/** 名称相似度 0..1：编辑距离比例；一方包含另一方（如「XX银行极速版」）按被包含长度占比计，不低于 0.8 */
export function nameSimilarity(a, b) {
  const x = normName(a), y = normName(b)
  if (!x || !y) return 0
  if (x === y) return 1
  const L = Math.max([...x].length, [...y].length)
  let s = 1 - lev(x, y) / L
  if ((x.includes(y) && [...y].length >= 2) || (y.includes(x) && [...x].length >= 2)) s = Math.max(s, 0.8 + 0.2 * (Math.min([...x].length, [...y].length) / L))
  return Math.max(0, s)
}

// ───────────────────────── 各平台入口 ─────────────────────────
function apkIcon(buf, ents, arsc, ref) {
  const tryFile = (path) => {
    if (typeof path !== 'string') return path && path.color !== undefined ? path : null
    const data = zipRead(buf, ents.get(path))
    if (!data) return null
    if (path.endsWith('.xml')) {
      // 自适应图标：<adaptive-icon><background android:drawable/><foreground android:drawable/>
      const els = parseAxml(data)
      const layer = (tag) => {
        const el = els.find((e) => e.name === tag)
        const a = attrOf(el, A_DRAWABLE, 'drawable')
        if (!a) return null
        if (a.type >= 0x1c && a.type <= 0x1f) return { color: a.data }
        if (a.type === 1) for (const f of resFiles(arsc, a.data)) { const r = tryFile(f); if (r) return r }
        return null
      }
      if (els.some((e) => e.name === 'adaptive-icon')) {
        const bg = layer('background')
        const fg = layer('foreground')
        if (!bg && !fg) return null
        return { layers: [bg, fg].filter(Boolean) }
      }
      // 其他 XML（vector / bitmap 包装）：取 bitmap 的 src
      const bm = els.find((e) => e.name === 'bitmap')
      const src = attrOf(bm, 0x01010119, 'src')
      if (src?.type === 1) for (const f of resFiles(arsc, src.data)) { const r = tryFile(f); if (r) return r }
      return null
    }
    const img = decodeImage(data, path)
    return img ? { ...img, path, fileSha: createHash('sha256').update(data).digest('hex') } : null
  }
  for (const f of resFiles(arsc, ref)) {
    const r = tryFile(f)
    if (!r) continue
    if (r.layers) {
      // 自适应图标画布 108dp，启动器只显示中间 72dp：合成 96×96 后裁中间 64×64，与同图案的普通图标可比
      const big = compose(r.layers.map((l) => (l.layers ? null : l)), 96)
      const img = { size: 64, rgba: new Float64Array(64 * 64 * 4) }
      for (let y = 0; y < 64; y++) for (let x = 0; x < 64; x++) for (let c = 0; c < 4; c++) img.rgba[(y * 64 + x) * 4 + c] = big.rgba[((y + 16) * 96 + x + 16) * 4 + c]
      return { path: 'adaptive', img }
    }
    if (r.color !== undefined) continue
    return { path: r.path, img: compose([r], 64), fileSha: r.fileSha }
  }
  return null
}

export function apkInfo(buf) {
  const ents = zipEntries(buf)
  const man = parseAxml(zipRead(buf, ents.get('AndroidManifest.xml')))
  const arsc = parseArsc(zipRead(buf, ents.get('resources.arsc')))
  const m = man.find((e) => e.name === 'manifest')
  const app = man.find((e) => e.name === 'application')
  const val = (a) => (!a ? '' : a.type === 3 ? a.str || '' : a.type === 1 ? resString(arsc, a.data) : a.type === 0x10 || a.type === 0x11 ? String(a.data) : a.str || '')
  const label = val(attrOf(app, A_LABEL, 'label'))
  const iconAttr = attrOf(app, A_ICON, 'icon') || attrOf(app, A_ROUND, 'roundIcon')
  const icon = iconAttr?.type === 1 ? apkIcon(buf, ents, arsc, iconAttr.data) : null
  const perms = man.filter((e) => e.name === 'uses-permission').map((e) => attrOf(e, A_NAME, 'name')?.str).filter(Boolean)
  // 本平台加固的痕迹（壳配置 / 原生核心命名规则）：被重打包的是哪个构建
  const names = [...ents.keys()]
  const shielded = names.some((n) => /^lib\/[^/]+\/lib[0-9a-f]{8}\.so$/.test(n)) || names.some((n) => /^assets\/[0-9a-f]{16,}\.(bin|dat)$/.test(n))
  return {
    platform: 'android',
    id: attrOf(m, 0, 'package')?.str || '',
    version: val(attrOf(m, A_VNAME, 'versionName')),
    versionCode: Number(attrOf(m, A_VCODE, 'versionCode')?.data || 0),
    name: label,
    perms,
    ...apkCerts(buf, ents),
    icon: icon ? { path: icon.path, hash: imageHash(icon.img), fileSha: icon.fileSha || null } : null,
    iconPng: icon ? encodePng(icon.img) : null,
    shielded,
    sha256: createHash('sha256').update(buf).digest('hex'),
    size: buf.length
  }
}

// ── plist（二进制 bplist00 / XML）──
export function parsePlist(b) {
  if (!b) return null
  if (b.toString('latin1', 0, 8) === 'bplist00') {
    const t = b.length - 32
    const osz = b[t + 6], rsz = b[t + 7]
    const num = Number(b.readBigUInt64BE(t + 8)), top = Number(b.readBigUInt64BE(t + 16)), tbl = Number(b.readBigUInt64BE(t + 24))
    const rd = (p, n) => { let v = 0; for (let i = 0; i < n; i++) v = v * 256 + b[p + i]; return v }
    const off = (i) => rd(tbl + i * osz, osz)
    const obj = (i, depth = 0) => {
      if (depth > 32) return null
      let p = off(i)
      const m = b[p], hi = m >> 4, lo = m & 15
      const cnt = () => {
        if (lo !== 15) return [lo, p + 1]
        const s = 1 << (b[p + 1] & 15)
        return [rd(p + 2, s), p + 2 + s]
      }
      if (m === 0x08) return false
      if (m === 0x09) return true
      if (hi === 1) return rd(p + 1, 1 << lo)
      if (hi === 2) return lo === 3 ? b.readDoubleBE(p + 1) : b.readFloatBE(p + 1)
      if (hi === 4) { const [n, s] = cnt(); return b.subarray(s, s + n) }
      if (hi === 5) { const [n, s] = cnt(); return b.toString('latin1', s, s + n) }
      if (hi === 6) { const [n, s] = cnt(); return b.subarray(s, s + n * 2).swap16().toString('utf16le') }
      if (hi === 10) { const [n, s] = cnt(); return Array.from({ length: n }, (_, k) => obj(rd(s + k * rsz, rsz), depth + 1)) }
      if (hi === 13) {
        const [n, s] = cnt()
        const o = {}
        for (let k = 0; k < n; k++) o[obj(rd(s + k * rsz, rsz), depth + 1)] = obj(rd(s + (n + k) * rsz, rsz), depth + 1)
        return o
      }
      return null
    }
    try {
      return num ? obj(top) : null
    } catch {
      return null
    }
  }
  // XML plist：够用的递归解析
  const s = b.toString('utf8')
  let i = s.indexOf('<plist')
  if (i < 0) return null
  const re = /<(\/?)(dict|array|key|string|integer|real|true|false|data|date)\s*(\/?)>/g
  re.lastIndex = i
  const stack = []
  let key = null
  let root = null
  let mt
  let textStart = 0
  const put = (v) => {
    const top = stack[stack.length - 1]
    if (!top) root = v
    else if (Array.isArray(top)) top.push(v)
    else if (key !== null) (top[key] = v), (key = null)
  }
  const unesc = (x) => x.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&')
  while ((mt = re.exec(s))) {
    const [, close, tag, self] = mt
    if (self) { if (tag === 'true') put(true); else if (tag === 'false') put(false); else if (tag === 'dict') put({}); else if (tag === 'array') put([]); else if (tag === 'string') put(''); continue }
    if (!close) {
      if (tag === 'dict' || tag === 'array') { const v = tag === 'dict' ? {} : []; put(v); stack.push(v) }
      else textStart = re.lastIndex
      continue
    }
    if (tag === 'dict' || tag === 'array') { stack.pop(); continue }
    const text = unesc(s.slice(textStart, mt.index))
    if (tag === 'key') key = text
    else if (tag === 'integer') put(parseInt(text, 10))
    else if (tag === 'real') put(parseFloat(text))
    else if (tag === 'data') put(Buffer.from(text.replace(/\s+/g, ''), 'base64'))
    else put(text)
  }
  return root
}
/** Mach-O 代码签名里的 CMS 证书（取胖二进制第一个架构） */
function machoCerts(b) {
  if (!b || b.length < 32) return []
  let base = 0
  const magic = b.readUInt32BE(0)
  if (magic === 0xcafebabe || magic === 0xcafebabf) {
    const is64 = magic === 0xcafebabf
    base = is64 ? Number(b.readBigUInt64BE(8 + 8)) : b.readUInt32BE(8 + 8)
  }
  const m = b.readUInt32LE(base)
  const is64 = m === 0xfeedfacf
  if (m !== 0xfeedface && m !== 0xfeedfacf) return []
  const ncmds = b.readUInt32LE(base + 16)
  let p = base + (is64 ? 32 : 28)
  for (let i = 0; i < ncmds; i++) {
    const cmd = b.readUInt32LE(p)
    const sz = b.readUInt32LE(p + 4)
    if (cmd === 0x1d) {
      const off = base + b.readUInt32LE(p + 8)
      // SuperBlob：magic 0xfade0cc0，count，[type, offset]...
      if (b.readUInt32BE(off) !== 0xfade0cc0) return []
      const n = b.readUInt32BE(off + 8)
      for (let k = 0; k < n; k++) {
        const bo = off + b.readUInt32BE(off + 12 + k * 8 + 4)
        if (b.readUInt32BE(bo) === 0xfade0b01) {
          const len = b.readUInt32BE(bo + 4)
          return pkcs7Certs(b.subarray(bo + 8, bo + len))
        }
      }
      return []
    }
    p += sz
  }
  return []
}
export function ipaInfo(buf) {
  const ents = zipEntries(buf)
  const names = [...ents.keys()]
  const appDir = (names.find((n) => /^Payload\/[^/]+\.app\/Info\.plist$/.test(n)) || '').replace(/Info\.plist$/, '')
  if (!appDir) throw new Error('IPA 里没有 Payload/*.app/Info.plist')
  const pl = parsePlist(zipRead(buf, ents.get(appDir + 'Info.plist'))) || {}
  const exe = pl.CFBundleExecutable ? zipRead(buf, ents.get(appDir + pl.CFBundleExecutable)) : null
  const certs = machoCerts(exe)
  let team = ''
  const mp = zipRead(buf, ents.get(appDir + 'embedded.mobileprovision'))
  if (mp) {
    const xml = mp.toString('latin1')
    const i = xml.indexOf('<?xml')
    const j = xml.indexOf('</plist>')
    if (i >= 0 && j > i) {
      const prov = parsePlist(Buffer.from(xml.slice(i, j + 8), 'latin1')) || {}
      team = (prov.TeamIdentifier || [])[0] || ''
      if (!certs.length) for (const c of prov.DeveloperCertificates || []) certs.push(Buffer.from(c))
    }
  }
  // 图标：CFBundleIcons → CFBundlePrimaryIcon → CFBundleIconFiles（文件名可能省略 @2x / .png），取最大的
  const iconNames = [...(pl.CFBundleIcons?.CFBundlePrimaryIcon?.CFBundleIconFiles || []), ...(pl.CFBundleIconFiles || []), pl.CFBundleIconFile].filter(Boolean)
  const cands = names.filter((n) => n.startsWith(appDir) && n.slice(appDir.length).indexOf('/') < 0 && iconNames.some((x) => n.slice(appDir.length).startsWith(x.replace(/\.png$/, '')) && n.endsWith('.png')))
  cands.sort((a, b) => (ents.get(b).usize || 0) - (ents.get(a).usize || 0))
  let icon = null
  let iconPng = null
  for (const c of cands) {
    const data = zipRead(buf, ents.get(c))
    const img = decodePng(data)
    if (img) {
      const cm = compose([img], 64)
      icon = { path: c, hash: imageHash(cm), fileSha: createHash('sha256').update(data).digest('hex') }
      iconPng = encodePng(cm)
      break
    }
  }
  const ci = leafFirst(certs).map(certInfo)
  if (!team) team = (/OU=([A-Z0-9]{10})/.exec(ci[0]?.subject || '') || [])[1] || ''
  return {
    platform: 'ios',
    id: pl.CFBundleIdentifier || '',
    version: pl.CFBundleShortVersionString || '',
    versionCode: Number(pl.CFBundleVersion) || 0,
    name: pl.CFBundleDisplayName || pl.CFBundleName || '',
    perms: Object.keys(pl).filter((k) => /UsageDescription$/.test(k)),
    schemes: certs.length ? ['cms'] : [],
    certs: ci,
    team,
    icon,
    iconPng: icon ? iconPng : null,
    shielded: names.some((n) => /\/_slb|slbshield/i.test(n)),
    sha256: createHash('sha256').update(buf).digest('hex'),
    size: buf.length
  }
}
/** 鸿蒙 resources.index（restool）：IDSS 表 → 记录 [size u32][type u32][id u32][len u16][值\0][len u16][名\0]；同一 ID 取第一个（基础配置） */
export function resIndex(b) {
  const map = new Map()
  if (!b || b.length < 140) return map
  for (let i = b.indexOf('IDSS'); i >= 0; i = b.indexOf('IDSS', i + 4)) {
    try {
      const n = b.readUInt32LE(i + 4)
      if (n > 100000) continue
      for (let k = 0; k < n; k++) {
        const id = b.readUInt32LE(i + 8 + k * 8)
        const off = b.readUInt32LE(i + 12 + k * 8)
        if (off + 14 > b.length || map.has(id)) continue
        if (b.readUInt32LE(off + 8) !== id) continue
        const vl = b.readUInt16LE(off + 12)
        map.set(id, b.toString('utf8', off + 14, off + 14 + vl).replace(/\0+$/, ''))
      }
    } catch {}
  }
  return map
}
export function hapInfo(buf) {
  const ents = zipEntries(buf)
  let mod = null
  for (const n of ['module.json', 'pack.info']) {
    try {
      const j = JSON.parse(zipRead(buf, ents.get(n))?.toString('utf8') || 'null')
      if (j) mod = mod ? { ...j, ...mod } : j
    } catch {}
  }
  if (!mod) throw new Error('HAP 里没有 module.json')
  const app = mod.app || mod.summary?.app || {}
  const m = mod.module || {}
  const bundle = app.bundleName || ''
  const ri = resIndex(zipRead(buf, ents.get('resources.index')))
  const ver = app.versionName || app.version?.name || ''
  const label = typeof app.label === 'string' && !app.label.startsWith('$') ? app.label : (app.labelId && ri.get(app.labelId)) || ''
  // 图标：iconId 在 resources.index 里对应的文件（module/resources/base/media/xxx.png|svg），没有就按 $media:xxx 找
  let icon = null
  let iconPng = null
  const iconRef = String(app.icon || m.icon || '')
  const names = [...ents.keys()]
  const byId = app.iconId && ri.get(app.iconId)
  const mm = /^\$media:(.+)$/.exec(iconRef)
  const f = (byId && names.find((n) => byId.endsWith('/' + n) || byId === n)) || (mm && names.find((n) => new RegExp(`^resources/[^/]+/media/${mm[1]}\\.(png|webp|jpg|jpeg|svg)$`).test(n)))
  const data = f ? zipRead(buf, ents.get(f)) : null
  if (data) {
    const img = decodeImage(data, f)
    const fileSha = createHash('sha256').update(data).digest('hex')
    if (img) {
      const cm = compose([img], 64)
      icon = { path: f, hash: imageHash(cm), fileSha }
      iconPng = encodePng(cm)
    } else icon = { path: f, hash: null, fileSha }
  }
  // 签名块：ZIP 中央目录前的「HAP Sig Block 42」，里面是 PKCS#7
  const cd = ents.cdOffset
  let certs = []
  const lo = Math.max(0, cd - (8 << 20))
  const region = buf.subarray(lo, cd)
  if (region.includes(Buffer.from('HAP Sig Block 42')) || region.includes(P7_OID)) certs = scanPkcs7(region)
  if (!certs.length) {
    // 新版签名块在文件尾部
    const tail = buf.subarray(Math.max(0, buf.length - (8 << 20)))
    certs = scanPkcs7(tail)
  }
  // 签名块里带着签名过的描述文件（JSON）：distribution-certificate / development-certificate 就是应用证书，另有 app-identifier
  let profile = null
  {
    const scan = buf.subarray(Math.max(0, Math.min(lo, buf.length - (8 << 20))))
    const k = scan.indexOf('"bundle-info"')
    if (k >= 0) {
      for (let st = scan.lastIndexOf('{', k); st >= 0 && k - st < 65536; st = scan.lastIndexOf('{', st - 1)) {
        let depth = 0
        let end = -1
        let inStr = false
        for (let q = st; q < Math.min(scan.length, st + 262144); q++) {
          const ch = scan[q]
          if (inStr) {
            if (ch === 0x5c) q++
            else if (ch === 0x22) inStr = false
          } else if (ch === 0x22) inStr = true
          else if (ch === 0x7b) depth++
          else if (ch === 0x7d && --depth === 0) {
            end = q + 1
            break
          }
        }
        if (end < 0) continue
        try {
          const j = JSON.parse(scan.toString('utf8', st, end))
          if (j['bundle-info']) {
            profile = j
            break
          }
        } catch {}
      }
    }
  }
  const bi = profile?.['bundle-info'] || {}
  const pem = bi['distribution-certificate'] || bi['development-certificate']
  if (pem) {
    try {
      const der = Buffer.from(pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64')
      certs = [der, ...certs.filter((c) => !c.equals(der))]
    } catch {}
  }
  return {
    platform: 'harmony',
    id: bundle,
    version: ver,
    versionCode: Number(app.versionCode || app.version?.code || 0),
    name: label,
    labelRef: label ? '' : String(app.label || ''),
    perms: (m.requestPermissions || []).map((p) => p.name).filter(Boolean),
    schemes: certs.length ? ['hap'] : [],
    certs: leafFirst(certs).map(certInfo),
    appIdentifier: bi['app-identifier'] || '',
    developer: bi['developer-id'] || '',
    profileType: profile?.type || '',
    icon,
    iconPng,
    shielded: false,
    sha256: createHash('sha256').update(buf).digest('hex'),
    size: buf.length
  }
}
/** 按内容判断类型并提取 */
export function appInfo(buf, name = '') {
  const ents = zipEntries(buf)
  if (ents.has('AndroidManifest.xml')) return apkInfo(buf)
  if ([...ents.keys()].some((n) => /^Payload\/[^/]+\.app\/Info\.plist$/.test(n))) return ipaInfo(buf)
  if (ents.has('module.json') || ents.has('pack.info')) return hapInfo(buf)
  throw new Error(`无法识别的安装包${name ? `：${name}` : ''}（不是 APK / IPA / HAP）`)
}
