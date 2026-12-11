// 安卓原生核心构建（不依赖 NDK）：Xcode 自带 clang 交叉编译 + SDK build-tools 里的 lld 链接；
// 不链接任何系统库（系统调用用内联汇编），JNI 头文件用 JDK 自带的 jni.h + 本地生成的 jni_md.h。
// 每次加固：随机内嵌秘密 / 常量掩码 / 字符串密钥，C 模式平坦化 + 虚假控制流，输出各 ABI 的 .so 与其代码段哈希。
import { execFileSync } from 'child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'fs'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'
import { createHash, randomBytes } from 'crypto'
import { transformFile } from '../../core/c-obfuscate/transform.mjs'
import { OPS, makePerm } from './vmp.mjs'
import { ABIS, sdk, nativeAvailable } from '../../core/toolchain.mjs'
import { which } from '../../core/cli.mjs'

export { ABIS, sdk, nativeAvailable }

const HERE = dirname(fileURLToPath(import.meta.url))
const K256 = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]
const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
const INJ = ['frida', 'gum-js', 'gadget', 'linjector', 'substrate', 'xposed', 'lspd', 'lsposed', 'edxp', 'riru', 'dobby', 'sandhook']
const THR = ['gum-js-loop', 'gmain', 'gdbus', 'pool-frida', 'linjector']
const FNS = ['open', 'openat', 'read', 'fopen', 'strstr', 'strcmp', 'ptrace', 'kill', 'connect', 'access', 'stat', '__system_property_get', 'pthread_create', 'fgets', 'clock_gettime', 'gettimeofday']

function genHeader({ ns, nx, mask, skey, strings, perm }) {
  const arr = (a) => a.join(',')
  const data = []
  const off = []
  const len = []
  strings.forEach(([, v], i) => {
    const b = Buffer.from(v, 'utf8')
    off.push(data.length)
    len.push(b.length)
    for (let j = 0; j < b.length; j++) data.push(b[j] ^ skey[(j * 13 + i) % skey.length])
  })
  const idx = strings.map(([k], i) => `#define ${k} ${i}`).join('\n')
  return `/* 自动生成 */
#define S_COUNT ${strings.length}
${idx}
static const unsigned char S_DATA[] = {${arr(data)}};
static const unsigned char S_KEY[] = {${arr([...skey])}};
static const int S_OFF[] = {${arr(off)}};
static const int S_LEN[] = {${arr(len)}};
static const uint32_t C_MASK = ${mask}u;
static const uint32_t K256_M[64] = {${K256.map((k) => `${(k ^ mask) >>> 0}u`).join(',')}};
static const uint32_t IV_M[8] = {${IV.map((k) => `${(k ^ mask) >>> 0}u`).join(',')}};
static const uint32_t SIGMA_M[4] = {${[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574].map((k) => `${(k ^ mask) >>> 0}u`).join(',')}};
static const unsigned char NS_M[32] = {${arr([...ns].map((b, i) => b ^ nx[i]))}};
static const unsigned char NS_X[32] = {${arr([...nx])}};
${OPS.map((o, i) => `#define OP_${o} ${i}`).join('\n')}
static const uint16_t VM_DEC[1024] = {${(() => { const d = new Array(1024).fill(0xffff); perm.forEach((v, i) => { d[v] = i }); return d.join(',') })()}};
`
}

/** ELF 文件里可执行 PT_LOAD 段的 SHA-256（与运行时在内存里按程序头算出来的一致） */
export function elfTextHash(buf) {
  const is64 = buf[4] === 2
  const h = createHash('sha256')
  const phoff = is64 ? Number(buf.readBigUInt64LE(32)) : buf.readUInt32LE(28)
  const phentsize = buf.readUInt16LE(is64 ? 54 : 42)
  const phnum = buf.readUInt16LE(is64 ? 56 : 44)
  for (let i = 0; i < phnum; i++) {
    const p = phoff + i * phentsize
    const type = buf.readUInt32LE(p)
    const flags = is64 ? buf.readUInt32LE(p + 4) : buf.readUInt32LE(p + 24)
    if (type !== 1 || !(flags & 1)) continue
    const off = is64 ? Number(buf.readBigUInt64LE(p + 8)) : buf.readUInt32LE(p + 4)
    const filesz = is64 ? Number(buf.readBigUInt64LE(p + 32)) : buf.readUInt32LE(p + 16)
    h.update(buf.subarray(off, off + filesz))
  }
  return h.digest()
}

/**
 * 构建：abis = ['arm64-v8a', …]；cls = JNI 类内部名（如 a1b2c3/d4e5/N）
 * 返回 { ns: Buffer(32), libs: { abi: { file, text: Buffer(32) } } }
 */
export function buildAndroidNative({ abis, cls, work, libName, perm = makePerm(), j2c = '' }) {
  const { lld, jni } = sdk()
  const dir = join(work, 'native')
  mkdirSync(join(dir, 'inc'), { recursive: true })
  writeFileSync(join(dir, 'inc', 'jni.h'), readFileSync(jni))
  writeFileSync(join(dir, 'inc', 'jni_md.h'), '#define JNIEXPORT __attribute__((visibility("default")))\n#define JNIIMPORT\n#define JNICALL\ntypedef int jint;\ntypedef long long jlong;\ntypedef signed char jbyte;\n')
  writeFileSync(join(dir, 'inc', 'stdio.h'), '/* 独立环境：jni.h 只需要它存在 */\n')
  writeFileSync(join(dir, 'inc', 'stdlib.h'), '/* 独立环境：不使用 libc */\n')
  const ns = randomBytes(32)
  const nx = randomBytes(32)
  const mask = randomBytes(4).readUInt32LE(0) || 0x5a5a5a5a
  const skey = randomBytes(23)
  const base = [['SI_TRACER', 'TracerPid:'], ['SI_STATUS', '/proc/self/status'], ['SI_MAPS', '/proc/self/maps'], ['SI_TASK', '/proc/self/task'], ['SI_LIBC', '/libc.so'], ['SI_INFO', 'slb-android/v2'], ['SI_CLASS', cls], ['SI_MK', 'k'], ['SI_SK', '([B[B[BI)[B'], ['SI_ME', 'e'], ['SI_SE', '()I'], ['SI_MA', 'a'], ['SI_SA', '()Ljava/lang/String;'], ['SI_MD', 'd'], ['SI_MDK', 'dk'], ['SI_SDK', '()[B'], ['SI_SD', '([BLjava/lang/String;Ljava/lang/String;)I'], ['SI_SQLITE', '/libsqlite.so'], ['SI_VFSFIND', 'sqlite3_vfs_find'], ['SI_VFSREG', 'sqlite3_vfs_register'], ['SI_VFSNAME', 'slbvfs'], ['SI_MW', 'w'], ['SI_SW', '([I)I'], ['SI_MX', 'x'], ['SI_SX', '([B)I'], ['SI_MY', 'y'], ['SI_SY', '([B)I'], ['SI_MR', 'r'], ['SI_SR', '(Ljava/lang/Class;)I'], ['SI_MT', 't'], ['SI_ST', '([B)I'], ['SI_MC', 'c'], ['SI_SC', '([J)I'], ['SI_CGT', 'clock_gettime'], ['SI_MI', 'i'], ['SI_SI', '(ILjava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;'], ['SI_LIBART', '/libart.so'], ['SI_PROCMEM', '/proc/self/mem'], ['SI_BVSYM', '_ZN3art14OatFileManager25RunBackgroundVerification'], ['SI_LMSYM', '_ZN3art11ClassLinker10LoadMethodERKNS_7DexFileERKNS_13ClassAccessor6Method']]
  const group = (prefix, list) => list.map((v, i) => [i === 0 ? `${prefix}0` : i === list.length - 1 ? `${prefix}_LAST` : `${prefix}_${i}`, v])
  // 保证组内连续编号（core.c 用 SI_X0 … SI_X_LAST 遍历）
  const strs = [...base, ['SI_ABI', ''], ...group('SI_INJ', INJ), ...group('SI_THR', THR), ...group('SI_FN', FNS)]
  // 核心源码：C 模式平坦化 + 虚假控制流（每次随机）
  const tr = transformFile(readFileSync(join(HERE, 'native', 'core.c'), 'utf8'), 'objc', { strings: new Set(), noCff: new Set(), noAll: new Set() }, { c: true, strings: false })
  writeFileSync(join(dir, 'core.c'), tr.code)
  // 解释器不做平坦化（热路径），单独包含
  writeFileSync(join(dir, 'vm.inc'), readFileSync(join(HERE, 'native', 'vm.inc')))
  // Java2C：构建时生成的方法源码（未启用时为空文件）
  writeFileSync(join(dir, 'j2c.inc'), j2c || '/* Java2C 未启用 */\n')
  const libs = {}
  for (const abi of abis) {
    const A = ABIS[abi]
    if (!A) continue
    const s2 = strs.map(([k, v]) => [k, k === 'SI_ABI' ? abi : v])
    writeFileSync(join(dir, 'gen.h'), genHeader({ ns, nx, mask, skey, strings: s2, perm }))
    const obj = join(dir, `${abi}.o`)
    const so = join(dir, `${abi}-${libName}`)
    execFileSync('clang', ['-target', A.triple, ...A.flags, '-std=c11', '-O2', '-fPIC', '-ffreestanding', '-fno-stack-protector', '-fvisibility=hidden', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-fomit-frame-pointer', '-w', '-nostdinc', '-isystem', join(dir, 'inc'), '-isystem', execFileSync('clang', ['-print-resource-dir'], { encoding: 'utf8' }).trim() + '/include', '-I', dir, '-c', join(dir, 'core.c'), '-o', obj], { stdio: 'pipe' })
    execFileSync(lld, ['-flavor', 'gnu', '-shared', '-soname', libName, '--hash-style=both', '-z', 'noexecstack', '-z', 'relro', '-z', 'now', '-z', 'max-page-size=16384', '--build-id=none', ...(process.env.SHIELD_NATIVE_SYMBOLS ? [] : ['-s']), '-o', so, obj], { stdio: 'pipe' })
    const und = which('nm') ? execFileSync('nm', ['-D', '-u', so], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim() : ''
    if (und) throw new Error(`原生核心（${abi}）存在未解析符号：${und.split('\n').slice(0, 5).join(' ')}`)
    const buf = readFileSync(so)
    libs[abi] = { file: so, text: elfTextHash(buf), size: buf.length }
  }
  return { ns, libs, cff: tr.stats, perm }
}
