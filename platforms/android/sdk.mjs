// 安卓 SDK 加固（AAR / JAR，BK-038）：SDK 没有自己的 Application，不能套壳，在字节码层做
//   1. R8 名称混淆：公开 API（public / protected）原样保留，内部实现改名；继承链上有依赖库类的，方法名保留（防止重写被改名）
//   2. 字符串加密：每条字符串常量 → 密文 + 解密调用（随机包名的解密类随 SDK 一起发布）；非公开 static final 常量改到 <clinit> 赋值
//   3. 日志删除：Log.v/d/i/w/e/wtf、printStackTrace、System.out/err 打印
//   4. 复检：公开 API 清单前后逐条比对（宿主 App 照常编译）+ d8 转 DEX（宿主 App 照常打包）
//   产出 mapping.txt（还原 SDK 崩溃堆栈用），存进构建记录。
import { r8DictionaryRules } from './r8dict.mjs'
import { writeMaybeSealed } from '../../core/secure-store.mjs'
import { execFileSync } from 'child_process'
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync, copyFileSync } from 'fs'
import { tmpdir } from 'os'
import { basename, dirname, join, resolve } from 'path'
import { fileURLToPath } from 'url'
import { createHash, randomBytes } from 'crypto'
import { SHIELD_DIR, CACHE_DIR, ensureDir, log } from '../../core/util.mjs'
import { buildDir, saveBuild, newBuildId } from '../../core/build-record.mjs'
import { writeReport } from '../../core/report.mjs'
import { androidTools } from './apk.mjs'
import { unzipTo, zipAdd, zipDir } from '../../core/cli.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))

/** android.sdk.soVmp.include = ['libxx.so#函数名通配' | '函数名通配'] → (so 文件名) → 函数名判定 / null */
export function soVmpFor(P) {
  const pats = (P.soVmp && P.soVmp.enabled !== false ? P.soVmp.include || [] : []).map((x) => {
    const [lib, fn] = String(x).includes('#') ? String(x).split('#') : ['*', String(x)]
    const g = (p) => new RegExp('^' + p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$')
    return [g(lib), g(fn)]
  })
  return (so) => {
    const ps = pats.filter(([l]) => l.test(so))
    return ps.length ? (fn) => ps.some(([, f]) => f.test(fn)) : null
  }
}
const ASM = join(SHIELD_DIR, 'vendor', 'asm-9.5.jar')

/** 编译字节码工具（按源码哈希缓存） */
function tool(t) {
  const src = join(HERE, 'sdktool', 'T.java')
  const h = createHash('sha256').update(readFileSync(src)).digest('hex').slice(0, 12)
  const dir = join(CACHE_DIR, `sdktool-${h}`)
  if (!existsSync(join(dir, 'T.class'))) {
    ensureDir(dir)
    execFileSync(t.javac, ['-nowarn', '-Xlint:-options', '-encoding', 'UTF-8', '-cp', ASM, '-d', dir, src], { stdio: 'pipe' })
  }
  return (args, opt = {}) => execFileSync(t.java, ['-cp', `${ASM}:${dir}`, 'T', ...args], { encoding: 'utf8', maxBuffer: 256 << 20, ...opt })
}

function decoderJava(pkg, key) {
  const chars = []
  for (let i = 0; i < key.length; i += 2) chars.push((key[i] << 8) | key[i + 1])
  return `package ${pkg};

public final class S {
    private static final char[] K = {${chars.map((c) => `(char) ${c}`).join(', ')}};
    private static final java.util.concurrent.ConcurrentHashMap<String, String> C = new java.util.concurrent.ConcurrentHashMap<String, String>();

    public static String d(String s) {
        String v = C.get(s);
        if (v != null) return v;
        char[] c = s.toCharArray();
        for (int i = 0; i < c.length; i++) c[i] ^= K[(i * 7 + c.length) % K.length];
        v = new String(c).intern();
        C.put(s, v);
        return v;
    }
}
`
}

export async function hardenSdk(input, policy, opts = {}) {
  const t0 = Date.now()
  const t = androidTools()
  const P = policy.android?.sdk || {}
  input = resolve(input)
  const isAar = /\.aar$/i.test(input)
  const out = resolve(opts.out || input.replace(/\.(aar|jar)$/i, '-shield.$1'))
  const work = mkdtempSync(join(tmpdir(), 'shield-sdk-'))
  const buildId = newBuildId(randomBytes(2).toString('hex'))
  const findings = []
  const add = (level, id, msg) => findings.push({ level, id, msg })
  try {
    log.step(`安卓 SDK 加固 ${basename(input)}  build=${buildId}`)
    const T = tool(t)
    // 1. 解包
    let jar = input
    let aarDir = null
    const deps = (opts.classpath || []).map((x) => resolve(x))
    if (isAar) {
      aarDir = join(work, 'aar')
      unzipTo(input, aarDir)
      jar = join(aarDir, 'classes.jar')
      if (!existsSync(jar)) throw new Error('AAR 里没有 classes.jar')
      if (existsSync(join(aarDir, 'libs'))) for (const f of readdirSync(join(aarDir, 'libs'))) if (f.endsWith('.jar')) deps.push(join(aarDir, 'libs', f))
    }
    const apiBefore = T(['--api', jar])
    const nApi = apiBefore.split('\n').filter(Boolean).length
    log.ok(`公开 API ${nApi} 项（类 / 字段 / 方法），加固后必须逐条一致`)

    // 2. R8 名称混淆（只出 class 文件）
    let cur = jar
    if (P.rename !== false) {
      const unresolved = T(['--scan', jar, t.androidJar, ...deps]).split('\n').filter(Boolean)
      const consumer = isAar && existsSync(join(aarDir, 'proguard.txt')) ? readFileSync(join(aarDir, 'proguard.txt'), 'utf8') : ''
      const rules = [
        '-keep,includedescriptorclasses public class * { public protected *; }', // 公开签名里出现的类型（哪怕是非公开类）也保留原名，否则宿主字节码里的描述符对不上
        '-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod,Exceptions,SourceFile,LineNumberTable,MethodParameters,AnnotationDefault,RuntimeVisible*Annotations,RuntimeVisibleParameterAnnotations',
        '-renamesourcefileattribute SourceFile',
        '-keepparameternames',
        '-dontshrink',
        '-dontoptimize',
        '-keepclasseswithmembernames,includedescriptorclasses class * { native <methods>; }',
        '-keepclassmembers enum * { public static **[] values(); public static ** valueOf(java.lang.String); }',
        '-keepclassmembers class * implements java.io.Serializable { static final long serialVersionUID; private static final java.io.ObjectStreamField[] serialPersistentFields; private void writeObject(java.io.ObjectOutputStream); private void readObject(java.io.ObjectInputStream); java.lang.Object writeReplace(); java.lang.Object readResolve(); }',
        '-keepclassmembers class * extends android.os.Parcelable { public static final ** CREATOR; }',
        '-keepclassmembers class * { @android.webkit.JavascriptInterface <methods>; }',
        ...unresolved.map((c) => `-keepclassmembernames class ${c} { <methods>; }`),
        consumer,
        ...(P.keep || []),
        '-dontwarn **',
        '-ignorewarnings',
        ...r8DictionaryRules(work) // 动态混淆：每次随机字典，改名结果每次不同
      ].join('\n')
      writeFileSync(join(work, 'rules.pro'), rules)
      const r8 = join(work, 'r8.jar')
      const map = join(work, 'mapping.txt')
      try {
        execFileSync(t.java, ['-cp', t.d8jar, 'com.android.tools.r8.R8', '--classfile', '--release', '--lib', t.androidJar, ...deps.flatMap((d) => ['--classpath', d]), '--pg-conf', join(work, 'rules.pro'), '--pg-map-output', map, '--output', r8, jar], { stdio: 'pipe', maxBuffer: 256 << 20 })
        cur = r8
        const renamed = readFileSync(map, 'utf8').split('\n').filter((l) => /^\S.* -> \S+:$/.test(l) && !/^(\S+) -> \1:$/.test(l)).length
        add('ok', 'rename', `名称混淆：内部类 / 成员改名（${renamed} 个类名改变），公开 API 不变${unresolved.length ? `；${unresolved.length} 个类继承依赖库，方法名保留` : ''}`)
        writeMaybeSealed(join(buildDir(buildId), 'mapping.txt'), readFileSync(map)) // 服务器部署时用主密钥加密存放
      } catch (e) {
        add('warn', 'rename', `名称混淆跳过：${String(e.stderr || e.message).split('\n').find(Boolean)?.slice(0, 160)}（其余加固照常进行）`)
      }
    }

    // 3. 字符串加密 + 日志删除
    let key
    do key = randomBytes(32)
    while ([...Array(16).keys()].some((i) => ((key[i * 2] << 8) | key[i * 2 + 1]) === 0))
    const pkg = `${String.fromCharCode(97 + (randomBytes(1)[0] % 26))}${randomBytes(3).toString('hex')}`
    const tj = join(work, 't.jar')
    const transform = (src) => JSON.parse(T([src, tj, `${pkg}/S`, key.toString('hex'), (P.exclude || []).map((x) => x.replace(/\./g, '/')).join(','), P.stripLogs === false ? '0' : '1', jar]).trim().split('\n').pop())
    const own = new RegExp(`^[CMF] ${pkg}/[SBNV][ .]`)
    const apiOf = (j) => T(['--api', j]).split('\n').filter((l) => !own.test(l)).join('\n')
    let st = transform(cur)
    if (cur !== jar && apiOf(tj) !== apiBefore) {
      // 改名后公开 API 对不上（极少见）：放弃改名，只做字符串加密与日志删除
      const i = findings.findIndex((x) => x.id === 'rename')
      findings[i] = { level: 'warn', id: 'rename', msg: '名称混淆后公开 API 有差异，已自动放弃改名（字符串加密与日志删除照常）' }
      rmSync(join(buildDir(buildId), 'mapping.txt'), { force: true })
      cur = jar
      st = transform(cur)
    }
    const sd = join(work, 'sdec')
    ensureDir(join(sd, 'src', pkg))
    writeFileSync(join(sd, 'src', pkg, 'S.java'), decoderJava(pkg, key))
    ensureDir(join(sd, 'cls'))
    execFileSync(t.javac, ['-nowarn', '-Xlint:-options', '-source', '8', '-target', '8', '-encoding', 'UTF-8', '-d', join(sd, 'cls'), join(sd, 'src', pkg, 'S.java')], { stdio: 'pipe' })
    zipAdd(tj, join(sd, 'cls'), [`${pkg}/S.class`])
    add('ok', 'strings', `字符串加密 ${st.strings} 处（${st.classes} 个类），解密类 ${pkg}.S 随 SDK 发布`)
    // SDK 防第三方调用（BK-037）：android.sdk.allowedPackages = 授权的宿主包名；allowedCerts = 授权宿主的签名证书 SHA-256（可选）
    const allowed = (P.allowedPackages || []).map(String).filter(Boolean)
    if (allowed.length) {
      const certs = (P.allowedCerts || []).map((x) => String(x).toLowerCase().replace(/[^0-9a-f]/g, '')).filter(Boolean)
      const mk = randomBytes(1)[0] | 1
      const encs = (v) => [...Buffer.from(v)].map((b, i) => { const x = b ^ ((mk + i * 31) & 255); return x > 127 ? x - 256 : x }).join(',')
      writeFileSync(join(sd, 'src', pkg, 'B.java'), `package ${pkg};

/** SLB-Shield SDK 授权检查：宿主 App 包名${certs.length ? ' + 签名证书' : ''}不在授权名单里时拒绝使用 */
public final class B {
    private static volatile int st;
    private static final byte[][] P = {${allowed.map((p) => `{${encs(p)}}`).join(', ')}};
    private static final byte[][] C = {${certs.map((p) => `{${encs(p)}}`).join(', ')}};

    private static String d(byte[] e) {
        byte[] o = new byte[e.length];
        for (int i = 0; i < e.length; i++) o[i] = (byte) (e[i] ^ ((${mk} + i * 31) & 255));
        return new String(o);
    }

    public static void c() {
        if (st == 1) return;
        if (st == 2) throw new SecurityException("SDK not licensed for this app");
        android.app.Application app = null;
        try {
            app = (android.app.Application) Class.forName("android.app.ActivityThread").getMethod("currentApplication").invoke(null);
        } catch (Throwable ignored) {
        }
        if (app == null) return; // 进程初始化早期还拿不到宿主信息：先放行，下次再查
        String pkg = app.getPackageName();
        boolean ok = false;
        for (byte[] p : P) if (d(p).equals(pkg)) ok = true;
        if (ok && C.length > 0) {
            ok = false;
            try {
                android.content.pm.PackageInfo pi = app.getPackageManager().getPackageInfo(pkg, android.content.pm.PackageManager.GET_SIGNATURES);
                byte[] h = java.security.MessageDigest.getInstance("SHA-256").digest(pi.signatures[0].toByteArray());
                StringBuilder sb = new StringBuilder();
                for (byte b : h) sb.append(String.format("%02x", b));
                for (byte[] c : C) if (d(c).equals(sb.toString())) ok = true;
            } catch (Throwable ignored) {
            }
        }
        st = ok ? 1 : 2;
        if (!ok) throw new SecurityException("SDK not licensed for this app");
    }
}
`)
      execFileSync(t.javac, ['-nowarn', '-Xlint:-options', '-source', '8', '-target', '8', '-encoding', 'UTF-8', '-bootclasspath', t.androidJar, '-d', join(sd, 'cls'), join(sd, 'src', pkg, 'B.java')], { stdio: 'pipe' })
      const tb = join(work, 'tb.jar')
      const r = JSON.parse(T(['--bind', tj, tb, `${pkg}/B`, (P.exclude || []).map((x) => x.replace(/\./g, '/')).join(',')]).trim().split('\n').pop())
      copyFileSync(tb, tj)
      zipAdd(tj, join(sd, 'cls'), [`${pkg}/B.class`])
      add('ok', 'bind', `SDK 防第三方调用：${r.bound} 个公开类在静态初始化时核对宿主包名${certs.length ? ' + 签名证书' : ''}（授权 ${allowed.length} 个包），不在名单里即拒绝使用`)
    }
    // SDK 代码虚拟化 / Java2C（BK-035）：只对 AAR（原生核心要随 jni/ 发布）
    let vmLib = null
    const vmOn = (P.vmp && P.vmp.enabled !== false && ((P.vmp.include || []).length || P.vmp.auto)) || (P.java2c && P.java2c.enabled !== false && ((P.java2c.include || []).length || P.java2c.auto))
    if (vmOn && !isAar) add('warn', 'vmp', 'JAR 格式 SDK 无法携带原生库，代码虚拟化 / Java2C 未执行（请用 AAR 或 ZIP 包内的 AAR）')
    else if (vmOn) {
      const { virtualizeSdkJar } = await import('./sdkvmp.mjs')
      const r = (vmLib = virtualizeSdkJar({ t, jar: tj, origJar: jar, mapping: cur !== jar ? join(work, 'mapping.txt') : null, pkg, aarDir, work, P }))
      if (r.n - r.j2c > 0) add('ok', 'vmp', `SDK 代码虚拟化：${r.n - r.j2c} 个方法（${r.insns} 条指令）转成本次加固随机编码的虚拟指令，class 里只剩调用桩；指令数据加密存放，由随 AAR 发布的原生解释器执行（${r.abis.join(' / ')}）`)
      if (r.j2c) add('ok', 'java2c', `SDK Java2C：${r.j2c} 个方法转成 C 代码编进随 AAR 发布的原生库（${r.abis.join(' / ')}），class 里不再有这些方法的字节码`)
      if (r.n) add('ok', 'vmp-keep', `consumer 规则已追加：保留虚拟化入口与被虚拟指令引用的 ${r.keepClasses} 个 SDK 类（宿主开 R8 也不受影响）`)
      if (!r.n) add('warn', 'vmp', '代码虚拟化：没有选中可虚拟化的方法')
      for (const x of r.skipped.slice(0, 10)) add('warn', 'vmp', `未虚拟化 ${x}`)
    }
    if (st.indyConcat) add('ok', 'indy', `Java 9+ 字符串拼接 ${st.indyConcat} 处改写为加密拼接（模板里的常量片段不再明文）`)
    if (P.stripLogs !== false) add('ok', 'logs', `日志删除 ${st.logs} 处（Log.*、printStackTrace、System.out/err）`)

    // 4. 复检
    const same = apiOf(tj) === apiBefore
    add(same ? 'ok' : 'error', 'api', same ? `公开 API ${nApi} 项逐条一致，宿主 App 不用改代码` : '公开 API 与加固前不一致')
    try {
      const dx = ensureDir(join(work, 'd8'))
      execFileSync(t.java, ['-cp', t.d8jar, 'com.android.tools.r8.D8', '--release', '--min-api', '21', '--lib', t.androidJar, ...deps.flatMap((d) => ['--classpath', d]), '--output', dx, tj], { stdio: 'pipe', maxBuffer: 256 << 20 })
      add('ok', 'd8', '转 DEX 通过（宿主 App 可正常打包）')
    } catch (e) {
      add('error', 'd8', `转 DEX 失败：${String(e.stderr || e.message).slice(0, 200)}`)
    }

    // 5. 输出
    rmSync(out, { force: true })
    // AAR 内 SO 加壳（BK-036）：jni/<ABI>/*.so 的 .text / .rodata 加密 + 加载桩；授权给唯一宿主时同时绑定包名（拷到别的应用即终止）
    if (isAar && P.soPack !== false && existsSync(join(aarDir, 'jni'))) {
      const { packSo } = await import('../../core/elf/sopack.mjs')
      const bindPkg = (P.allowedPackages || []).length === 1 ? String(P.allowedPackages[0]) : null
      let n = 0
      let vmFns = 0
      const vmFor = soVmpFor(P)
      const skipped = []
      for (const abi of readdirSync(join(aarDir, 'jni'))) {
        const dir = join(aarDir, 'jni', abi)
        if (!statSync(dir).isDirectory()) continue
        for (const f of readdirSync(dir).filter((x) => x.endsWith('.so') && x !== vmLib?.lib)) {
          const r = packSo(readFileSync(join(dir, f)), bindPkg, { vmp: vmFor(f), vmpMax: P.soVmp?.maxFunctions })
          if (r.vm?.funcs.length) vmFns += r.vm.funcs.length
          if (r.skip) {
            skipped.push(`${abi}/${f}：${r.skip}`)
            continue
          }
          writeFileSync(join(dir, f), r.buf)
          n++
        }
      }
      if (n) add('ok', 'sopack', `AAR 内 SO 加壳：${n} 个 .so 的代码与常量已加密，加载时才解密${bindPkg ? `；绑定宿主包名 ${bindPkg}（拷到别的应用里加载即终止）` : '（未绑定宿主：如需防盗用，sdk.allowedPackages 只填一个宿主包名）'}`)
      if (vmFns) add('ok', 'sovmp', `AAR 内 SO 虚拟化：${vmFns} 个 arm64 函数翻译成随机编码的虚拟指令，原机器码已抹掉`)
      for (const x of skipped) add('warn', 'sopack', `未加壳 ${x}`)
    }
    if (isAar) {
      copyFileSync(tj, jar)
      zipDir(aarDir, out)
    } else copyFileSync(tj, out)
    const errors = findings.filter((x) => x.level === 'error').length
    const rec = { buildId, platform: 'android-sdk', createdAt: new Date().toISOString(), app: { name: basename(input), version: '' }, output: out, decoder: `${pkg}.S`, expect: {}, secrets: {}, platforms: {} }
    saveBuild(rec)
    for (const x of findings) log[x.level === 'error' ? 'bad' : x.level === 'warn' ? 'warn' : 'ok'](x.msg)
    log.info(`报告：${writeReport({ kind: 'android-sdk', version: '1.0.0', buildId, createdAt: rec.createdAt, target: basename(input), ok: !errors, errors, warns: findings.filter((x) => x.level === 'warn').length, ms: Date.now() - t0, sizeDelta: statSync(out).size - statSync(input).size, findings })}`)
    if (errors) throw new Error(`SDK 加固复检发现 ${errors} 个错误`)
    log.ok(`输出 ${out}，用时 ${((Date.now() - t0) / 1000).toFixed(1)}s${existsSync(join(buildDir(buildId), 'mapping.txt')) ? `；mapping：${join(buildDir(buildId), 'mapping.txt')}` : ''}`)
    return rec
  } finally {
    if (!opts.keepWork) rmSync(work, { recursive: true, force: true })
  }
}

/**
 * ZIP 格式 SDK（BK-036）：解开后逐个加固——.jar / .aar 走 SDK 加固，独立的 .so 走代码加壳（授权唯一宿主时绑定包名），
 * 其他文件（文档、头文件、示例）原样保留，再按原目录结构打回 ZIP
 */
export async function hardenSdkZip(input, policy, opts = {}) {
  const work = mkdtempSync(join(tmpdir(), 'shield-sdkzip-'))
  const out = opts.out || input.replace(/\.zip$/i, '-shield.zip')
  try {
    const dir = join(work, 'x')
    unzipTo(input, dir)
    const walk = (d, acc = []) => {
      for (const e of readdirSync(d)) {
        const p = join(d, e)
        if (statSync(p).isDirectory()) walk(p, acc)
        else acc.push(p)
      }
      return acc
    }
    const P = policy.android?.sdk || {}
    const bindPkg = (P.allowedPackages || []).length === 1 ? String(P.allowedPackages[0]) : null
    const { packSo } = await import('../../core/elf/sopack.mjs')
    let libs = 0
    let sos = 0
    for (const f of walk(dir)) {
      if (/\.(jar|aar)$/i.test(f)) {
        const tmp = f + '.shield'
        await hardenSdk(f, policy, { out: tmp, classpath: opts.classpath || [] })
        copyFileSync(tmp, f)
        rmSync(tmp, { force: true })
        libs++
      } else if (/\.so$/i.test(f) && P.soPack !== false) {
        const r = packSo(readFileSync(f), bindPkg, { vmp: soVmpFor(P)(basename(f)), vmpMax: P.soVmp?.maxFunctions })
        if (r.vm?.funcs.length) log.ok(`${f.slice(dir.length + 1)}：SO 虚拟化 ${r.vm.funcs.length} 个函数`)
        if (r.skip) log.warn(`${f.slice(dir.length + 1)} 未加壳：${r.skip}`)
        else {
          writeFileSync(f, r.buf)
          sos++
        }
      }
    }
    rmSync(out, { force: true })
    zipDir(dir, out)
    log.ok(`ZIP 格式 SDK：${libs} 个 JAR / AAR 已加固，${sos} 个独立 .so 已代码加壳${bindPkg ? `（绑定宿主 ${bindPkg}）` : ''} → ${out}`)
    return { out, libs, sos }
  } finally {
    rmSync(work, { recursive: true, force: true })
  }
}
