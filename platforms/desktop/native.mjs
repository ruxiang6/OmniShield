// 桌面端原生核心：每次加固生成随机常量 → 编译各平台 .node → 计算各产物代码段哈希 → 生成各平台包装值 W。
// 与 platforms/desktop/native/core.c 的 derive() 严格对应：
//   D_t = HKDF(秘密, sha256(加载器), "slb-native/v1|" + Fuse前缀 + "|1|" + 0×32 + 0×32 + 代码段哈希_t + "0")
//   W_t = K ⊕ D_t（K 为本次加固的业务代码主密钥）
import { execFileSync, spawnSync } from 'child_process'
import { createDecipheriv, createHmac } from 'crypto'
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync, rmSync } from 'fs'
import { homedir, tmpdir } from 'os'
import { dirname, join } from 'path'
import { SHIELD_DIR, hkdf, log, rand, sha256Buf } from '../../core/util.mjs'
import { transformFile } from '../../core/c-obfuscate/transform.mjs'
import { which } from '../../core/cli.mjs'

const SRC = join(SHIELD_DIR, 'platforms', 'desktop', 'native', 'core.c')

const STRINGS = {
  S_PROC_EXE: '/proc/self/exe',
  S_PROC_STATUS: '/proc/self/status',
  S_TRACER: 'TracerPid:',
  S_CONTENTS: '/Contents/',
  S_CONTENTS_RES: '/Contents/Resources',
  S_RES: '/resources',
  S_UNPACKED: '/app.asar.unpacked/',
  S_ASAR: '/app.asar',
  S_FRAMEWORK: '/../Frameworks/Electron Framework.framework/Versions/A/Electron Framework',
  S_PLIST: '/../Info.plist',
  S_PLKEY: '<key>Resources/app.asar</key>',
  S_PLHASH: '<key>hash</key>',
  S_WINREC: '"alg":"SHA256","value":"',
  S_SENTINEL: 'dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX',
  S_NTDLL: 'ntdll.dll',
  S_NQIP: 'NtQueryInformationProcess',
  S_INFO: 'slb-native/v1|',
  S_N1: 'napi_create_function',
  S_N2: 'napi_set_named_property',
  S_N3: 'napi_get_cb_info',
  S_N4: 'napi_get_value_string_utf8',
  S_N5: 'napi_get_buffer_info',
  S_N6: 'napi_create_buffer_copy',
  S_N7: 'napi_get_null',
  S_N8: 'napi_create_int32',
  S_N9: 'napi_create_string_utf8',
  S_FKEY: '"%s":{',
  S_SIZE: '"size":',
  S_OFFSET: '"offset":"',
  S_STR: '<string>',
  S_BINFMT: '%s.bin',
  S_DTEXT: '.text',
  S_TSEG: '__TEXT',
  S_TSECT: '__text',
  S_NODEDLL: 'node.dll',
  S_NSIT: 'NtSetInformationThread'
}

const arr = (b) => `{${[...b].join(',')}}`

/** 生成 gen.h：秘密拆成两半掩码存放，字符串按随机密钥异或 */
export function genHeader(secret, loaderName, opts = {}) {
  const B = rand(32)
  const A = Buffer.alloc(32)
  for (let i = 0; i < 32; i++) A[i] = secret[i] ^ B[(i * 5 + 7) % 32]
  const key = rand(29)
  const all = { ...STRINGS, S_LOADER: loaderName }
  const names = Object.keys(all)
  const data = []
  const off = []
  const len = []
  names.forEach((n, i) => {
    const b = Buffer.from(all[n], 'utf8')
    if (b.length >= 160) throw new Error(`原生字符串过长：${n}`)
    off.push(data.length)
    len.push(b.length)
    for (let k = 0; k < b.length; k++) data.push(b[k] ^ key[(k * 13 + i) % key.length])
  })
  const K256 = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]
  const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
  const SIGMA = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]
  const M = rand(4).readUInt32LE(0) >>> 0
  const mask = (a) => a.map((x) => `${(x ^ M) >>> 0}u`).join(',')
  return [
    '/* 由 lib/native.mjs 每次加固自动生成，不要手改 */',
    `#define SLB_DENY_ACCESS ${opts.denyAccess === false ? 0 : 1}`,
    `static const uint32_t C_MASK = ${M}u;`,
    `static const uint32_t K256_M[64] = {${mask(K256)}};`,
    `static const uint32_t IV_M[8] = {${mask(IV)}};`,
    `static const uint32_t SIGMA_M[4] = {${mask(SIGMA)}};`,
    `static const unsigned char SECRET_A[32] = ${arr(A)};`,
    `static const unsigned char SECRET_B[32] = ${arr(B)};`,
    `static const unsigned char S_KEY[${key.length}] = ${arr(key)};`,
    `static const unsigned char S_DATA[${data.length}] = ${arr(data)};`,
    `static const int S_OFF[${names.length}] = {${off.join(',')}};`,
    `static const int S_LEN[${names.length}] = {${len.join(',')}};`,
    `#define S_COUNT ${names.length}`,
    ...names.map((n, i) => `#define ${n} ${i}`)
  ].join('\n')
}

/** 可用的编译器：mac 本机 clang（arm64 / x64）；zig（Windows / Linux 交叉编译，放在 ~/.slb-shield/toolchains 或 PATH） */
export function nativeToolchains() {
  const t = {}
  if (process.platform === 'darwin') {
    try {
      execFileSync('xcrun', ['--find', 'clang'], { stdio: 'ignore' })
      t.mac = true
    } catch {}
  }
  const dirs = [join(homedir(), '.slb-shield', 'toolchains')]
  for (const d of dirs)
    if (existsSync(d))
      for (const e of readdirSync(d))
        if (e.startsWith('zig') && existsSync(join(d, e, 'zig'))) t.zig = join(d, e, 'zig')
  if (!t.zig)
    try {
      t.zig = which('zig') || undefined
    } catch {}
  return t
}

export const NATIVE_TARGETS = [
  { key: 'darwin-arm64', tool: 'mac', args: ['-arch', 'arm64', '-mmacosx-version-min=11.0'] },
  { key: 'darwin-x64', tool: 'mac', args: ['-arch', 'x86_64', '-mmacosx-version-min=10.15'] },
  { key: 'win32-x64', tool: 'zig', target: 'x86_64-windows-gnu', extra: ['-ladvapi32'] },
  { key: 'win32-ia32', tool: 'zig', target: 'x86-windows-gnu', extra: ['-ladvapi32'] },
  { key: 'linux-x64', tool: 'zig', target: 'x86_64-linux-gnu.2.17', extra: ['-pthread'] },
  { key: 'linux-arm64', tool: 'zig', target: 'aarch64-linux-gnu.2.17', extra: ['-pthread'] }
]

function compile(t, tc, work, out) {
  const common = ['-O2', '-fvisibility=hidden', '-fno-ident', '-I', work, join(work, 'core.c')]
  if (t.tool === 'mac') {
    execFileSync('xcrun', ['clang', ...t.args, '-dynamiclib', '-fPIC', ...common, '-Wl,-x', '-Wl,-dead_strip', '-o', out], { stdio: ['ignore', 'pipe', 'pipe'] })
    execFileSync('xcrun', ['strip', '-x', out], { stdio: 'ignore' })
    execFileSync('codesign', ['--force', '--sign', '-', out], { stdio: 'ignore' })
  } else {
    execFileSync(tc.zig, ['cc', '-target', t.target, '-shared', '-fPIC', '-s', ...(t.extra || []), ...common, '-o', out], { stdio: ['ignore', 'pipe', 'pipe'], cwd: work })
  }
}

/** 与 core.c code_hash() 相同的解析：PE .text / ELF .text / Mach-O __TEXT,__text */
export function codeSectionHash(buf) {
  const p = buf
  let sec = null
  if (p[0] === 0x4d && p[1] === 0x5a) {
    const pe = p.readUInt32LE(0x3c)
    const nsec = p.readUInt16LE(pe + 6)
    const opt = p.readUInt16LE(pe + 20)
    let s = pe + 24 + opt
    for (let i = 0; i < nsec; i++, s += 40)
      if (p.toString('latin1', s, s + 5) === '.text') {
        sec = p.subarray(p.readUInt32LE(s + 20), p.readUInt32LE(s + 20) + p.readUInt32LE(s + 16))
        break
      }
  } else if (p.readUInt32BE(0) === 0x7f454c46) {
    const is64 = p[4] === 2
    const shoff = is64 ? Number(p.readBigUInt64LE(0x28)) : p.readUInt32LE(0x20)
    const shentsize = p.readUInt16LE(is64 ? 0x3a : 0x2e)
    const shnum = p.readUInt16LE(is64 ? 0x3c : 0x30)
    const shstr = p.readUInt16LE(is64 ? 0x3e : 0x32)
    const ss = shoff + shentsize * shstr
    const stroff = is64 ? Number(p.readBigUInt64LE(ss + 0x18)) : p.readUInt32LE(ss + 0x10)
    for (let i = 0; i < shnum; i++) {
      const sh = shoff + shentsize * i
      const nm = p.readUInt32LE(sh)
      if (p.toString('latin1', stroff + nm, stroff + nm + 6) === '.text\0') {
        const off = is64 ? Number(p.readBigUInt64LE(sh + 0x18)) : p.readUInt32LE(sh + 0x10)
        const sz = is64 ? Number(p.readBigUInt64LE(sh + 0x20)) : p.readUInt32LE(sh + 0x14)
        sec = p.subarray(off, off + sz)
        break
      }
    }
  } else if (p.readUInt32LE(0) === 0xfeedfacf) {
    const ncmds = p.readUInt32LE(16)
    let c = 32
    for (let i = 0; i < ncmds; i++) {
      const cmd = p.readUInt32LE(c)
      const csz = p.readUInt32LE(c + 4)
      if (cmd === 0x19 && p.toString('latin1', c + 8, c + 14) === '__TEXT') {
        const ns = p.readUInt32LE(c + 64)
        let s = c + 72
        for (let j = 0; j < ns; j++, s += 80)
          if (p.toString('latin1', s, s + 6) === '__text' && p[s + 6] === 0) sec = p.subarray(p.readUInt32LE(s + 48), p.readUInt32LE(s + 48) + Number(p.readBigUInt64LE(s + 40)))
      }
      c += csz
    }
  }
  return sec ? sha256Buf(sec) : Buffer.alloc(32, 0xee)
}

export function nativeDerive(secret, loaderHash, fusePrefix, codeHash) {
  const info = Buffer.concat([Buffer.from(`slb-native/v1|${fusePrefix}|1|`), Buffer.alloc(64), codeHash, Buffer.from('0')])
  return hkdf(secret, loaderHash, info)
}

/**
 * 编译全部可用平台。返回 { files: {key: 相对路径}, wraps: {key: base64}, missing: [key...] }
 * outDir = out/main/_shield，base = 文件名前缀（随机）
 */
export function buildNatives({ outDir, base, loaderName, loaderHash, fusePrefix, master, denyAccess }) {
  const tc = nativeToolchains()
  const work = join(tmpdir(), `shield-native-${rand(4).toString('hex')}`)
  mkdirSync(work, { recursive: true })
  const secret = rand(32)
  writeFileSync(join(work, 'gen.h'), genHeader(secret, loaderName, { denyAccess }))
  // 原生核心自身也做控制流平坦化 + 虚假控制流（每次加固随机），逆向原生代码的难度再上一层
  const tr = transformFile(readFileSync(SRC, 'utf8'), 'objc', { strings: new Set(), noCff: new Set(), noAll: new Set() }, { c: true, strings: false })
  writeFileSync(join(work, 'core.c'), tr.code)
  log.ok(`原生核心源码混淆：平坦化 ${tr.stats.cff} 段 / ${tr.stats.cffStmts} 条语句，虚假控制流 ${tr.stats.op} 处`)
  const res = { files: {}, wraps: {}, missing: [], codeHashes: {} }
  try {
    for (const t of NATIVE_TARGETS) {
      if (!tc[t.tool]) {
        res.missing.push(t.key)
        continue
      }
      const out = join(outDir, `${base}.${t.key}.node`)
      try {
        compile(t, tc, work, out)
      } catch (e) {
        throw new Error(`原生核心编译失败（${t.key}）：${String(e.stderr || e.message).slice(0, 400)}`)
      }
      // zig 编 Windows 时会顺带生成导入库 / 调试符号（core.lib、*.pdb 等），不能进安装包
      for (const f of readdirSync(outDir)) if ((f.startsWith(`${base}.${t.key}.`) && !f.endsWith('.node')) || /\.(lib|pdb|exp|ilk)$/i.test(f)) rmSync(join(outDir, f))
      const ch = codeSectionHash(readFileSync(out))
      const d = nativeDerive(secret, loaderHash, fusePrefix, ch)
      const w = Buffer.alloc(32)
      for (let i = 0; i < 32; i++) w[i] = master[i] ^ d[i]
      res.files[t.key] = `${base}.${t.key}.node`
      res.wraps[t.key] = w.toString('base64')
      res.codeHashes[t.key] = ch.toString('hex')
      log.ok(`原生核心 ${t.key}  ${(readFileSync(out).length / 1024).toFixed(0)}KB  代码段 ${ch.toString('hex').slice(0, 12)}…`)
    }
    // 原生自测：把要发布的同一份 core.c 编成测试程序，验证路径推导（含 Windows \\?\ 前缀）与各平台代码段哈希解析
    if (tc.mac) {
      writeFileSync(join(work, 'selftest.c'), readFileSync(join(dirname(SRC), 'selftest.c'), 'utf8'))
      execFileSync('xcrun', ['clang', '-O1', '-w', '-I', work, join(work, 'selftest.c'), '-o', join(work, 'selftest')], { stdio: ['ignore', 'pipe', 'pipe'] })
      const files = Object.values(res.files).map((f) => join(outDir, f))
      const r = spawnSync(join(work, 'selftest'), files, { encoding: 'utf8' })
      const fail = (r.stdout || '').split('\n').filter((l) => l.startsWith('FAIL'))
      for (const m of (r.stdout || '').matchAll(/^HASH (\S+) ([0-9a-f]{64})$/gm)) {
        const key = Object.keys(res.files).find((k) => m[1].endsWith(res.files[k]))
        if (key && res.codeHashes[key] !== m[2]) fail.push(`FAIL ${key} 代码段哈希：C=${m[2].slice(0, 12)} Node=${res.codeHashes[key].slice(0, 12)}`)
      }
      if (r.status !== 0 || fail.length) throw new Error(`原生核心自测未通过：\n${fail.join('\n') || r.stderr}`)
      const n = (r.stdout.match(/^OK /gm) || []).length
      log.ok(`原生核心自测通过：路径推导 ${n} 项（含 Windows 命名空间前缀 / UNC / 中文目录 / mac Helper），${files.length} 个平台代码段哈希 C 与 Node 一致`)
    } else log.warn('非 mac 主机：跳过原生核心自测')
    res.secret = secret.toString('base64')
  } finally {
    rmSync(work, { recursive: true, force: true })
  }
  return res
}

/**
 * 安装包级解密模拟（复检用）：按 core.c derive() 的同一算法，用安装包里真实的 exe / asar / 本平台原生核心
 * 算出密钥并真的解密每个业务密文。路径一致性由原生自测覆盖（这里按正确安装取 0）。
 * 参数：{ asarFile, fuseFile, platform: 'win32'|'linux'|'darwin', exeFile, plistFile, nodeFile, wrapB64, secretB64, payloads:[{id, blob}] }
 */
export function simulateNative(o) {
  const a = readFileSync(o.asarFile)
  const hsz = a.readUInt32LE(4)
  const sl = a.readUInt32LE(12)
  const header = a.subarray(16, 16 + sl)
  const base = 8 + hsz
  const js = header.toString('latin1')
  const entry = (name) => {
    const k = js.indexOf(`"${name}":{`)
    if (k < 0) return null
    const end = js.indexOf('}', k)
    const seg = js.slice(k, end)
    const size = /"size":(\d+)/.exec(seg)
    const off = /"offset":"(\d+)"/.exec(seg)
    return size && off ? a.subarray(base + +off[1], base + +off[1] + +size[1]) : null
  }
  const loader = entry(o.loaderName)
  if (!loader) return { ok: false, reason: '在 asar 里找不到加载器' }
  const headerHash = sha256Buf(header)
  const fb = readFileSync(o.fuseFile)
  const SEN = Buffer.from('dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX')
  let count = 0
  let first = -1
  for (let i = fb.indexOf(SEN); i >= 0; i = fb.indexOf(SEN, i + SEN.length)) (count++, first < 0 && (first = i))
  const wire = first >= 0 ? fb.toString('latin1', first + SEN.length + 2, first + SEN.length + 8) : '------'
  let record = Buffer.from(headerHash)
  if (o.platform === 'win32') {
    const tag = Buffer.from('"alg":"SHA256","value":"')
    const i = fb.indexOf(tag)
    record = i >= 0 && fb.indexOf(tag, i + 1) < 0 ? Buffer.from(fb.toString('latin1', i + tag.length, i + tag.length + 64), 'hex') : Buffer.alloc(32)
  } else if (o.platform === 'darwin') {
    const pl = readFileSync(o.plistFile, 'utf8')
    const m = /<key>Resources\/app\.asar<\/key>[\s\S]*?<key>hash<\/key>[\s\S]*?<string>([0-9a-fA-F]{64})/.exec(pl)
    record = m ? Buffer.from(m[1], 'hex') : Buffer.alloc(32)
  }
  const xr = Buffer.alloc(32)
  for (let i = 0; i < 32; i++) xr[i] = record[i] ^ headerHash[i]
  const code = codeSectionHash(readFileSync(o.nodeFile))
  const info = Buffer.concat([Buffer.from(`slb-native/v1|${wire}|${count}|`), xr, Buffer.alloc(32), code, Buffer.from('0')])
  const d = hkdf(Buffer.from(o.secretB64, 'base64'), sha256Buf(loader), info)
  const w = Buffer.from(o.wrapB64, 'base64')
  const key = Buffer.alloc(32)
  for (let i = 0; i < 32; i++) key[i] = w[i] ^ d[i]
  const ek = hkdf(key, Buffer.alloc(0), 'e')
  const mk = hkdf(key, Buffer.alloc(0), 'm')
  for (const p of o.payloads) {
    const blob = entry(`${p.id}.bin`)
    if (!blob) return { ok: false, reason: `在 asar 里找不到密文 ${p.id}` }
    const nonce = blob.subarray(0, 12)
    const ct = blob.subarray(44)
    const mac = createHmac('sha256', mk).update(Buffer.concat([Buffer.from(p.id), nonce, ct])).digest()
    if (!mac.equals(blob.subarray(12, 44))) return { ok: false, reason: `密文 ${p.id} 校验失败（Fuse=${wire} 哨兵=${count} 记录⊕头部=${xr.equals(Buffer.alloc(32)) ? 0 : '非0'}）` }
    const dc = createDecipheriv('chacha20', ek, Buffer.concat([Buffer.alloc(4), nonce]))
    const plain = Buffer.concat([dc.update(ct), dc.final()])
    if (plain.length < 16) return { ok: false, reason: `密文 ${p.id} 解出内容异常` }
  }
  return { ok: true, wire, count }
}
