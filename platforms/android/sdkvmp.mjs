// 安卓 SDK（AAR）代码虚拟化 / Java2C（BK-035）：SDK 没有壳，直接在 class 字节码层做
//   1. 选方法：android.sdk.vmp.include / java2c.include 用原始类名#方法名（名称混淆后按 mapping 换算），auto 按敏感方法名自动挑选
//   2. sdktool/J.java 把 JVM 栈式字节码翻译成寄存器式 smali 文本 → 复用安装包 VMP 的同一套编码器（vmp.mjs）编成本次随机操作码的虚拟指令
//   3. 原方法体换成调用桩：参数装箱 → V.i(编号, this, 参数) → 拆箱返回
//   4. 随 SDK 发布：随机包名下的 N（原生核心入口）/ V（解释器入口，静态初始化时载入库、解密指令数据、注册 i），
//      原生核心（含解释器，Java2C 方法直接编成机器码）放进 AAR 的 jni/<ABI>/，宿主 App 打包时自动带上
//   5. consumer 规则：保留 N / V 与虚拟指令里引用到的 SDK 类成员，宿主开 R8 时不会被改名或删掉
import { execFileSync } from 'child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync, copyFileSync, appendFileSync } from 'fs'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'
import { createHash, randomBytes } from 'crypto'
import zlib from 'zlib'
import { SHIELD_DIR, CACHE_DIR, ensureDir } from '../../core/util.mjs'
import { Pool, encodeMethod, serialize, makePerm, java2cSource } from './vmp.mjs'
import { ABIS, buildAndroidNative, nativeAvailable } from './native.mjs'
import { zipAdd } from '../../core/cli.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const CP = ['asm-9.5.jar', 'asm-tree-9.5.jar', 'asm-analysis-9.5.jar'].map((f) => join(SHIELD_DIR, 'vendor', f)).join(':')
const AUTO = /(encrypt|decrypt|crypt|sign|verify|token|secret|passw|pwd|license|licence|auth|hash|digest|cipher|checksum|key)/i

function jtool(t) {
  const src = join(HERE, 'sdktool', 'J.java')
  const h = createHash('sha256').update(readFileSync(src)).digest('hex').slice(0, 12)
  const dir = join(CACHE_DIR, `sdkj-${h}`)
  if (!existsSync(join(dir, 'J.class'))) {
    ensureDir(dir)
    execFileSync(t.javac, ['-nowarn', '-Xlint:-options', '-encoding', 'UTF-8', '-cp', CP, '-d', dir, src], { stdio: 'pipe' })
  }
  return (args) => execFileSync(t.java, ['-cp', `${CP}:${dir}`, 'J', ...args], { encoding: 'utf8', maxBuffer: 512 << 20 })
}

const glob = (p) => new RegExp('^' + p.replace(/[.$]/g, (c) => '\\' + c).replace(/\*/g, '.*') + '$')
function matcher(list) {
  const res = list.map((p) => {
    const [c, m = '*'] = String(p).split('#')
    return [glob(c), glob(m)]
  })
  return (cls, name) => res.some(([c, m]) => c.test(cls) && m.test(name))
}

/** 描述符 → mapping.txt 里的 Java 写法：(I[BLjava/lang/String;)V → { args: 'int,byte[],java.lang.String', ret: 'void' } */
function javaSig(desc) {
  const P = { I: 'int', J: 'long', Z: 'boolean', B: 'byte', C: 'char', S: 'short', F: 'float', D: 'double', V: 'void' }
  const one = (s, i) => {
    let dim = 0
    while (s[i] === '[') dim++, i++
    let t
    if (s[i] === 'L') {
      const e = s.indexOf(';', i)
      t = s.slice(i + 1, e).replace(/\//g, '.')
      i = e + 1
    } else t = P[s[i++]]
    return [t + '[]'.repeat(dim), i]
  }
  const args = []
  let i = 1
  while (desc[i] !== ')') {
    const [t, j] = one(desc, i)
    args.push(t)
    i = j
  }
  return { args: args.join(','), ret: one(desc, i + 1)[0] }
}

/** 原描述符里的类名按 mapping 换成新类名 */
function mapDesc(desc, cls) {
  return desc.replace(/L([^;]+);/g, (w, c) => `L${(cls.get(c.replace(/\//g, '.')) || c.replace(/\//g, '.')).replace(/\./g, '/')};`)
}

/** mapping.txt → { cls: 原名→新名, m: 原类名 → ('原方法名(参数)返回' → 新方法名) } */
function readMapping(file) {
  const cls = new Map()
  const m = new Map()
  if (!file || !existsSync(file)) return { cls, m }
  let cur = null
  for (const l of readFileSync(file, 'utf8').split('\n')) {
    let x
    if ((x = /^(\S+) -> (\S+):$/.exec(l))) {
      cur = x[1]
      cls.set(x[1], x[2])
      m.set(x[1], new Map())
    } else if (cur && (x = /^\s+(?:\d+:\d+:)?(\S+) ([^\s(]+)\(([^)]*)\)(?::\d+(?::\d+)?)? -> (\S+)$/.exec(l))) m.get(cur).set(`${x[2]}(${x[3]})${x[1]}`, x[4])
  }
  return { cls, m }
}

/**
 * jar：已做过改名 / 字符串加密的 classes.jar（就地改写）；origJar：改名前的原 jar（按原名选方法）
 * 返回 { n, j2c, insns, skipped[], abis[], lib, keep }；没有可虚拟化的方法时 n = 0、不改任何文件
 */
export function virtualizeSdkJar({ t, jar, origJar, mapping, pkg, aarDir, work, P }) {
  if (!nativeAvailable()) throw new Error('代码虚拟化需要 clang 与 Android SDK 的 lld（原生核心要现场编译）')
  const J = jtool(t)
  const V = P.vmp || {}
  const C = P.java2c || {}
  const pick = matcher(V.include || [])
  const pickC = matcher(C.include || [])
  const map = readMapping(mapping)
  // 1. 按原名选方法，换算成改名后的精确名
  const exact = new Map() // 新 "a.b.C#m" → { j2c, orig }
  for (const l of J(['--list', origJar]).split('\n').filter(Boolean)) {
    const [c, name, desc] = l.split(' ')
    if (name.startsWith('<')) continue
    const dotted = c.replace(/\//g, '.')
    const j2c = pickC(dotted, name) || (C.auto && AUTO.test(name))
    const vm = j2c || pick(dotted, name) || (V.auto && AUTO.test(name))
    if (!vm) continue
    const nc = map.cls.get(dotted) || dotted
    const js = javaSig(desc)
    const nn = map.m.get(dotted)?.get(`${name}(${js.args})${js.ret}`) || name
    exact.set(`${nc}#${nn}#${mapDesc(desc, map.cls)}`, { j2c: !!j2c, orig: `${dotted}#${name}` })
  }
  if (!exact.size) return { n: 0, skipped: [] }
  const max = V.maxMethods || 300
  const dumped = J(['--dump', jar, [...new Set([...exact.keys()].map((k) => '=' + k.split('#').slice(0, 2).join('#')))].join(',')]).split('\n').filter(Boolean).map((l) => JSON.parse(l))
  // 2. 编码
  const perm = makePerm()
  const pool = new Pool()
  const methods = []
  const skipped = []
  const vCls = `${pkg}/V`
  const list = []
  for (const d of dumped) {
    const key = `${d.cls.replace(/\//g, '.')}#${d.name}#${d.desc}`
    const sel = exact.get(key)
    if (!sel) continue
    if (d.cls.startsWith(pkg + '/')) continue
    if (d.skip) {
      skipped.push(`${sel.orig}: ${d.skip}`)
      continue
    }
    if (methods.length >= max) break
    const r = encodeMethod({ decl: '', body: d.smali, cls: `L${d.cls};`, name: d.name, sig: d.desc, isStatic: d.static }, pool, perm)
    if (!r.code) {
      skipped.push(`${sel.orig}: ${r.reason}`)
      continue
    }
    const id = methods.length
    methods.push({ ...r, isStatic: d.static, cls: `L${d.cls};`, sigFull: d.desc, name: d.name, j2c: sel.j2c })
    list.push(`${d.cls} ${d.name} ${d.desc} ${id}`)
  }
  if (!methods.length) return { n: 0, skipped }
  // 调试：SHIELD_VMP_DEBUG=目录 时保留虚拟化前的 jar 与每个方法翻译出的 smali
  if (process.env.SHIELD_VMP_DEBUG) {
    ensureDir(process.env.SHIELD_VMP_DEBUG)
    copyFileSync(jar, join(process.env.SHIELD_VMP_DEBUG, 'pre-vmp.jar'))
    writeFileSync(join(process.env.SHIELD_VMP_DEBUG, 'methods.smali'), dumped.map((d) => `# ${d.cls} ${d.name} ${d.desc}\n${d.smali || d.skip}`).join('\n'))
  }
  // 3. 方法体换成桩
  const listFile = join(work, 'vmp-list.txt')
  writeFileSync(listFile, list.join('\n') + '\n')
  const stubbed = join(work, 'vmp-stub.jar')
  const sr = JSON.parse(J(['--stub', jar, stubbed, vCls, listFile]).trim().split('\n').pop())
  if (sr.stubbed !== methods.length) throw new Error(`调用桩数量不符（${sr.stubbed} / ${methods.length}）`)
  // 4. 指令数据：压缩 + 加密，切成常量字符串放进 V（不依赖资源合并，宿主怎么打包都在）
  const blob = zlib.deflateRawSync(serialize(methods, pool), { level: 9 })
  const key = randomBytes(32)
  const enc = Buffer.alloc(blob.length)
  for (let off = 0, ctr = 0; off < blob.length; off += 32, ctr++) {
    const c = Buffer.alloc(4)
    c.writeUInt32BE(ctr)
    const ks = createHash('sha256').update(key).update(c).digest()
    for (let i = 0; i < 32 && off + i < blob.length; i++) enc[off + i] = blob[off + i] ^ ks[i]
  }
  const chunks = []
  for (let i = 0; i < enc.length; i += 16000) chunks.push(enc.subarray(i, i + 16000).toString('latin1'))
  // javac 先处理 \\u 转义再分词（\\u0022 会提前结束字符串），所以用八进制转义
  const jlit = (s) => '"' + [...s].map((ch) => { const c = ch.charCodeAt(0); return c >= 0x20 && c < 0x7f && ch !== '"' && ch !== '\\' ? ch : `\\${c.toString(8).padStart(3, '0')}` }).join('') + '"'
  const libName = `${String.fromCharCode(97 + (randomBytes(1)[0] % 26))}${randomBytes(4).toString('hex')}`
  const kb = [...key].map((b) => (b > 127 ? b - 256 : b)).join(',')
  const dotPkg = pkg.replace(/\//g, '.')
  const src = join(work, 'vsrc', pkg)
  mkdirSync(src, { recursive: true })
  writeFileSync(join(src, 'N.java'), `package ${dotPkg};

/** SLB-Shield 原生核心入口（方法由 JNI_OnLoad 注册） */
final class N {
    static native byte[] k(byte[] a, byte[] b, byte[] c, int m);
    static native int e();
    static native String a();
    static native int d(byte[] k, String p, String d);
    static native int w(int[] c);
    static native int x(byte[] t);
    static native int y(byte[] b);
    static native int r(Class<?> c);
    static native int t(byte[] s);
    static native int c(long[] o);
    static byte[] dk() { return null; }
}
`)
  writeFileSync(join(src, 'V.java'), `package ${dotPkg};

/** SLB-Shield SDK 代码虚拟化入口：被虚拟化的方法体换成对 i 的调用，由原生库里的解释器执行 */
public final class V {
    private V() {}
    private static final String[] D = {${chunks.map(jlit).join(',\n        ')}};

    static {
        System.loadLibrary("${libName}");
        try {
            int n = 0;
            for (String s : D) n += s.length();
            byte[] e = new byte[n];
            int o = 0;
            for (String s : D) { for (int i = 0; i < s.length(); i++) e[o + i] = (byte) s.charAt(i); o += s.length(); }
            byte[] k = {${kb}};
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            for (int off = 0, c = 0; off < n; off += 32, c++) {
                md.update(k);
                md.update(new byte[] {(byte) (c >>> 24), (byte) (c >>> 16), (byte) (c >>> 8), (byte) c});
                byte[] ks = md.digest();
                for (int i = 0; i < 32 && off + i < n; i++) e[off + i] ^= ks[i];
            }
            java.util.zip.Inflater inf = new java.util.zip.Inflater(true);
            inf.setInput(e);
            java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream(n * 4);
            byte[] buf = new byte[16384];
            while (!inf.finished()) {
                int r = inf.inflate(buf);
                if (r == 0 && (inf.needsInput() || inf.needsDictionary())) break;
                bo.write(buf, 0, r);
            }
            inf.end();
            byte[] b = bo.toByteArray();
            if (N.y(b) <= 0 || N.r(V.class) != 0) throw new IllegalStateException("vm");
            java.util.Arrays.fill(b, (byte) 0);
        } catch (RuntimeException x) {
            throw x;
        } catch (Exception x) {
            throw new IllegalStateException(x);
        }
    }

    public static native Object i(int id, Object self, Object[] args);
}
`)
  const cls = ensureDir(join(work, 'vcls'))
  execFileSync(t.javac, ['-nowarn', '-Xlint:-options', '-source', '8', '-target', '8', '-encoding', 'UTF-8', '-bootclasspath', t.androidJar, '-d', cls, join(src, 'N.java'), join(src, 'V.java')], { stdio: 'pipe' })
  copyFileSync(stubbed, jar)
  zipAdd(jar, cls, [`${pkg}/N.class`, `${pkg}/V.class`])
  // 5. 原生核心：AAR 已有 jni/<ABI> 时只编这些 ABI（与 SDK 自带 SO 保持一致），否则编全部主流 ABI
  const jni = join(aarDir, 'jni')
  let abis = existsSync(jni) ? readdirSync(jni).filter((a) => ABIS[a] && statSync(join(jni, a)).isDirectory()) : []
  if (!abis.length) abis = ['arm64-v8a', 'armeabi-v7a', 'x86_64', 'x86']
  const jm = methods.map((m, id) => ({ id, insns: m.insns, j2c: m.j2c })).filter((m) => m.j2c)
  const j2c = jm.length ? java2cSource(readFileSync(join(HERE, 'native', 'vm.inc'), 'utf8'), jm) : ''
  const b = buildAndroidNative({ abis, cls: `${pkg}/N`, work: ensureDir(join(work, 'vnative')), libName: `lib${libName}.so`, perm, j2c })
  for (const abi of abis) {
    if (!b.libs[abi]) continue
    ensureDir(join(jni, abi))
    copyFileSync(b.libs[abi].file, join(jni, abi, `lib${libName}.so`))
  }
  // 6. consumer 规则：宿主开 R8 时保留入口类与虚拟指令引用到的 SDK 成员
  const own = new Set(J(['--list', jar]).split('\n').filter(Boolean).map((l) => l.split(' ')[0]))
  const refd = new Set()
  const add = (c) => {
    const n = c.replace(/^\[+/, '').replace(/^L(.*);$/, '$1')
    if (own.has(n)) refd.add(n.replace(/\//g, '.'))
  }
  for (const c of pool.classes) add(c)
  for (const f of pool.fields) add(f.cls)
  for (const m of pool.methods) add(m.cls)
  for (const m of methods) add(m.cls)
  const keep = [`# SLB-Shield 代码虚拟化：入口类与虚拟指令里按名字引用的 SDK 类成员`, `-keep class ${dotPkg}.N { *; }`, `-keep class ${dotPkg}.V { *; }`, ...[...refd].sort().map((c) => `-keep class ${c} { *; }`)].join('\n') + '\n'
  const pg = join(aarDir, 'proguard.txt')
  if (existsSync(pg)) appendFileSync(pg, '\n' + keep)
  else writeFileSync(pg, keep)
  return { n: methods.length, j2c: jm.length, insns: methods.filter((m) => !m.j2c).reduce((a, m) => a + m.n, 0), skipped, abis, lib: `lib${libName}.so`, keepClasses: refd.size }
}
