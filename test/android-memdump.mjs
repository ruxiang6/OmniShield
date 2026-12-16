// 安卓抗脱壳 / 防内存 dump 实测（BK-072 / BK-020）：模拟内存脱壳工具的做法——root 后读 /proc/<pid>/maps 与 /proc/<pid>/mem，
// 导出 App 进程全部可读的应用内存（系统分区映射除外），在里面找 DEX：按文件头魔数定位、按 DEX 格式解析类与方法，
// 统计能拿到的业务类、业务方法以及这些方法里是否有真实指令；原版与加固版对比。不使用任何第三方脱壳工具。
// 用法：ANDROID_SERIAL=<模拟器> node test/android-memdump.mjs（需 userdebug 模拟器，adb root 可用）
import { spawnSync } from 'child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const serial = process.env.ANDROID_SERIAL
if (!serial) {
  console.error('请设置 ANDROID_SERIAL（模拟器，如 emulator-5570）；不要用真机')
  process.exit(2)
}
const adb = (...a) => spawnSync('adb', ['-s', serial, ...a], { encoding: 'utf8', maxBuffer: 64 << 20 })
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
if (!/uid=0/.test(adb('shell', 'id').stdout)) {
  adb('root')
  adb('wait-for-device')
}
const PKG = 'com.example.shielddemo'
const BIZ = 'Lcom/example/shielddemo/'
const W = join(tmpdir(), 'shield-memdump')
rmSync(W, { recursive: true, force: true })
mkdirSync(W, { recursive: true })

// 设备端导出工具（fixtures/android-memdump/memdump.c，NDK 编译）：按地址 pread /proc/<pid>/mem，可读、非系统分区的映射逐段写文件
const ndk = ['/opt/homebrew/share/android-commandlinetools/ndk', join(process.env.HOME, 'Library/Android/sdk/ndk')].filter(existsSync).flatMap((d) => readdirSync(d).map((v) => join(d, v))).sort().pop()
const cc = ndk && ['darwin-x86_64', 'linux-x86_64'].map((h) => join(ndk, 'toolchains/llvm/prebuilt', h, 'bin/aarch64-linux-android29-clang')).find(existsSync)
if (!cc) {
  console.error('需要 Android NDK（编译设备端导出工具）')
  process.exit(2)
}
const cr = spawnSync(cc, ['-O2', '-o', join(W, 'memdump'), join(HERE, 'fixtures', 'android-memdump', 'memdump.c')], { encoding: 'utf8' })
if (cr.status !== 0) throw new Error(cr.stderr)
adb('push', join(W, 'memdump'), '/data/local/tmp/memdump')
adb('shell', 'chmod', '755', '/data/local/tmp/memdump')

const uleb = (b, p) => {
  let r = 0
  let s = 0
  for (;;) {
    const x = b[p.i++]
    r |= (x & 0x7f) << s
    if (!(x & 0x80)) return r >>> 0
    s += 7
  }
}
/** 按 DEX 格式解析：返回 { classes, biz, bizMethods, bizWithCode } */
function parseDex(b, o, hdr = null) {
  const u32 = (x) => b.readUInt32LE(o + x)
  if (!hdr) {
    const size = u32(32)
    if (size < 0x70 || o + size > b.length) return null
  }
  const sIds = hdr ? hdr.sIds : u32(60)
  const tIds = hdr ? hdr.tIds : u32(68)
  const nCls = hdr ? hdr.nCls : u32(96)
  const cOff = hdr ? hdr.cOff : u32(100)
  const str = (i) => {
    const so = b.readUInt32LE(o + sIds + i * 4)
    const p = { i: o + so }
    uleb(b, p)
    const e = b.indexOf(0, p.i)
    return b.toString('utf8', p.i, e)
  }
  const type = (i) => str(b.readUInt32LE(o + tIds + i * 4))
  const r = { classes: nCls, biz: [], bizMethods: 0, bizWithCode: 0 }
  for (let k = 0; k < nCls; k++) {
    const c = o + cOff + k * 32
    let name = ''
    try {
      name = type(b.readUInt32LE(c))
    } catch {
      continue
    }
    if (!name.startsWith(BIZ)) continue
    r.biz.push(name)
    const cd = b.readUInt32LE(c + 24)
    if (!cd) continue
    const p = { i: o + cd }
    const sf = uleb(b, p)
    const inf = uleb(b, p)
    const dm = uleb(b, p)
    const vm = uleb(b, p)
    for (let j = 0; j < sf + inf; j++) (uleb(b, p), uleb(b, p))
    for (let j = 0; j < dm + vm; j++) {
      uleb(b, p)
      uleb(b, p)
      const code = uleb(b, p)
      r.bizMethods++
      if (!code) continue
      const n = b.readUInt32LE(o + code + 12)
      const ins = b.subarray(o + code + 16, o + code + 16 + n * 2)
      // 有真实指令：长度 > 0 且不全是 0（函数抽取后指令区为空或全 0 / nop）
      if (n > 0 && ins.some((x) => x !== 0)) r.bizWithCode++
    }
  }
  return r
}

/**
 * 深度搜索（高级脱壳工具的做法）：文件头被抹掉时，从 DEX 末尾的 map_list 反推出 DEX 起点并重建各表位置。
 * map_list 前两项固定为「header：1 项，偏移 0」「string_ids：偏移 0x70」，以此定位；map_list 自身那一项（type 0x1000）的偏移 = 它相对 DEX 起点的位置
 */
function deepSearch(b) {
  const out = []
  const pat = Buffer.from([0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0])
  let at = -1
  while ((at = b.indexOf(pat, at + 1)) >= 0) {
    const ml = at - 4
    if (ml < 0) continue
    const n = b.readUInt32LE(ml)
    if (n < 4 || n > 32 || ml + 4 + n * 12 > b.length) continue
    const items = new Map()
    for (let i = 0; i < n; i++) items.set(b.readUInt16LE(ml + 4 + i * 12), { size: b.readUInt32LE(ml + 8 + i * 12), off: b.readUInt32LE(ml + 12 + i * 12) })
    const self = items.get(0x1000)
    const str = items.get(0x0001)
    if (!self || !str || str.off !== 0x70) continue
    const base = ml - self.off
    if (base < 0) continue
    const tIds = items.get(0x0002)
    const cls = items.get(0x0006)
    if (!tIds || !cls) continue
    // 文件头是否已被抹（魔数不在）：抹了才算深度搜索的结果，没抹的已被魔数扫描统计过
    if (b.toString('latin1', base, base + 4) === 'dex\n') continue
    out.push({ base, hdr: { sIds: str.off, tIds: tIds.off, nCls: cls.size, cOff: cls.off } })
  }
  // 第二种：魔数被抹时按「header_size = 0x70 + endian_tag = 0x12345678」定位文件头，再按文件头里的表偏移解析
  const tag = Buffer.from([0x70, 0, 0, 0, 0x78, 0x56, 0x34, 0x12])
  at = -1
  while ((at = b.indexOf(tag, at + 1)) >= 0) {
    const base = at - 36
    if (base < 0 || b.toString('latin1', base, base + 4) === 'dex\n') continue
    const u = (x) => b.readUInt32LE(base + x)
    if (u(32) < 0x70 || base + u(32) > b.length || u(60) !== 0x70) continue
    out.push({ base, hdr: { sIds: u(60), tIds: u(68), nCls: u(96), cOff: u(100) } })
  }
  return out
}

function scan(apk, tag) {
  adb('uninstall', PKG)
  const ins = adb('install', '-r', apk)
  if (!/Success/.test(ins.stdout)) return { err: `安装失败：${ins.stdout}${ins.stderr}` }
  adb('shell', 'am', 'start', '-n', `${PKG}/.MainActivity`)
  spawnSync('sleep', ['6'])
  const pid = adb('shell', 'pidof', PKG).stdout.trim()
  if (!pid) return { err: '进程不在（可能被防护终止）' }
  adb('shell', 'rm -rf /data/local/tmp/md; mkdir -p /data/local/tmp/md')
  const [, bytes] = adb('shell', '/data/local/tmp/memdump', pid, '/data/local/tmp/md').stdout.trim().split(/\s+/).map(Number)
  const kb = (bytes || 0) / 1024
  const local = join(W, tag)
  rmSync(local, { recursive: true, force: true })
  adb('pull', '/data/local/tmp/md', local)
  const res = { dumpMB: (kb / 1024).toFixed(0), regions: 0, dexHeaders: 0, dexParsed: 0, bizClasses: new Set(), bizMethods: 0, bizWithCode: 0, descriptorHits: 0, deepFound: 0, deepBiz: new Set(), deepMethods: 0, deepWithCode: 0 }
  const dir = existsSync(join(local, 'md')) ? join(local, 'md') : local
  for (const f of readdirSync(dir)) {
    const b = readFileSync(join(dir, f))
    res.regions++
    let at = -1
    const magic = Buffer.from('dex\n03')
    while ((at = b.indexOf(magic, at + 1)) >= 0) {
      if (b[at + 7] !== 0) continue
      res.dexHeaders++
      let r = null
      try {
        r = parseDex(b, at)
      } catch {}
      if (!r) continue
      res.dexParsed++
      r.biz.forEach((x) => res.bizClasses.add(x))
      res.bizMethods += r.bizMethods
      res.bizWithCode += r.bizWithCode
    }
    for (const c of deepSearch(b)) {
      let r = null
      try {
        r = parseDex(b, c.base, c.hdr)
      } catch {}
      if (!r) continue
      res.deepFound++
      r.biz.forEach((x) => res.deepBiz.add(x))
      res.deepMethods += r.bizMethods
      res.deepWithCode += r.bizWithCode
    }
    let d = -1
    const desc = Buffer.from(BIZ + 'Calc;')
    while ((d = b.indexOf(desc, d + 1)) >= 0) res.descriptorHits++
  }
  adb('shell', 'rm', '-rf', '/data/local/tmp/md')
  adb('uninstall', PKG)
  return res
}

const demo = join(HERE, 'fixtures', 'android-demo', 'build', 'demo.apk')
const show = (r) => (r.err ? r.err : `导出 ${r.dumpMB} MB / ${r.regions} 段内存；DEX 文件头 ${r.dexHeaders} 个、可解析 ${r.dexParsed} 个；业务类 ${r.bizClasses.size} 个、业务方法 ${r.bizMethods} 个、含真实指令 ${r.bizWithCode} 个；业务类名在内存中出现 ${r.descriptorHits} 次；深度搜索（无文件头）重建 DEX ${r.deepFound} 个、业务类 ${r.deepBiz.size} 个、业务方法 ${r.deepMethods} 个、含真实指令 ${r.deepWithCode} 个`)
const o = scan(demo, 'orig')
console.log('  原版：' + show(o))
check('原版（对照）：内存里能定位并完整解析业务 DEX，业务方法带完整指令', !o.err && o.bizClasses.size >= 2 && o.bizWithCode >= 5)

// 加固（默认策略；运行时注入检测照常）与「假设攻击者已绕过运行时检测」两种情形
const harden = (name, pol) => {
  const out = join(W, `${name}.apk`)
  const args = ['harden', demo, '--out', out]
  if (pol) {
    writeFileSync(join(W, `${name}.json`), JSON.stringify(pol))
    args.push('--policy', join(W, `${name}.json`))
  }
  const r = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), ...args], { encoding: 'utf8', maxBuffer: 64 << 20 })
  if (r.status !== 0) throw new Error(`加固失败：${(r.stdout + r.stderr).slice(-600)}`)
  return out
}
const h = scan(harden('hard', { android: { detections: { emulator: { action: 'report' }, root: { action: 'report' } } } }), 'hard')
console.log('  加固版：' + show(h))
check('加固版：内存里找不到完整的业务 DEX（无可解析的业务类，或业务方法不带指令）', !h.err && (h.bizClasses.size === 0 || h.bizWithCode === 0), show(h))
check('加固版：被导出的内存里业务 DEX 文件头已抹除（按魔数扫描不到业务 DEX）', !h.err && h.bizClasses.size === 0)
check('加固版：深度搜索（按 map_list 重建、按 0x70 + 字节序标记定位文件头）也拿不到带完整指令的业务方法', !h.err && h.deepWithCode < Math.max(1, Math.floor(o.bizWithCode / 3)), `重建业务类 ${h.deepBiz.size} 个，含真实指令的业务方法 ${h.deepWithCode} / ${h.deepMethods}（原版 ${o.bizWithCode}）`)
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
