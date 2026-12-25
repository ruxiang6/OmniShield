// 安卓 DEX 字符串加密（BK-006 / A-04）：业务代码的每条 const-string 改为「密文 + 解密调用」，
// 即使有人从内存里 dump 出解密后的 DEX，字符串仍是密文。第三方库（AndroidX / Kotlin / Google / OkHttp 等）不动（K-02 原则）。
// 同一遍里做日志删除（BK-028）：业务代码的 android.util.Log 调用、System.out / System.err 打印、printStackTrace 从 DEX 中去掉。
import { execFileSync } from 'child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from 'fs'
import { dirname, join, relative } from 'path'
import { fileURLToPath } from 'url'
import { randomBytes } from 'crypto'
import { ensureDir, log } from '../../core/util.mjs'
import { Pool, serialize, virtualizeSmali, vmpMatcher } from './vmp.mjs'
import { flattenSmali } from './cff.mjs'
import { unzipTo } from '../../core/cli.mjs'
import { patchRnLoaders } from './rn.mjs'
import { patchUnityLoads } from './unity.mjs'
import { gradeAssets, dotted as dottedCls, LIB_EXCLUDE as ASSET_LIB_EXCLUDE } from './assets.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const CONTEXT_ROOTS = new Set(['Landroid/content/Context;', 'Landroid/content/ContextWrapper;', 'Landroid/view/ContextThemeWrapper;', 'Landroid/app/Activity;', 'Landroid/app/Application;', 'Landroid/app/Service;', 'Landroid/app/IntentService;', 'Landroid/app/ListActivity;', 'Landroid/app/NativeActivity;', 'Landroid/preference/PreferenceActivity;', 'Landroid/accounts/AccountAuthenticatorActivity;', 'Landroid/app/job/JobService;', 'Landroid/inputmethodservice/InputMethodService;', 'Landroid/service/notification/NotificationListenerService;', 'Landroid/accessibilityservice/AccessibilityService;', 'Landroid/app/backup/BackupAgent;', 'Landroid/app/backup/BackupAgentHelper;'])

export const THIRD_PARTY = ['androidx/', 'android/support/', 'android/', 'kotlin/', 'kotlinx/', 'com/google/', 'okhttp3/', 'okio/', 'retrofit2/', 'io/reactivex/', 'rx/', 'org/intellij/', 'org/jetbrains/', 'com/squareup/', 'com/bumptech/', 'dagger/', 'javax/', 'j$/', 'org/json/', 'org/apache/', 'com/facebook/', 'com/tencent/', 'com/alibaba/', 'com/umeng/', 'org/slf4j/', 'org/greenrobot/', 'io/netty/', 'com/fasterxml/', 'org/reactivestreams/', 'coil/', 'io/coil/', 'leakcanary/', 'org/mozilla/', 'org/chromium/', 'com/github/']

/** smali 字符串字面量反转义 → 真实内容 */
function smaliUnescape(s) {
  return s.replace(/\\(u[0-9a-fA-F]{4}|.)/g, (m, e) => (e[0] === 'u' && e.length === 5 ? String.fromCharCode(parseInt(e.slice(1), 16)) : { n: '\n', t: '\t', r: '\r', b: '\b', f: '\f', '"': '"', "'": "'", '\\': '\\', 0: '\0' }[e] ?? e))
}

function walk(dir, out = []) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name)
    if (e.isDirectory()) walk(p, out)
    else if (e.name.endsWith('.smali')) out.push(p)
  }
  return out
}

const LOG_LEVELS = ['v', 'd', 'i', 'w', 'e', 'wtf']
/** 删除日志调用：Log.x(...) 返回 int，若后面接 move-result 则改成赋 0；print / printStackTrace 返回 void，直接删 */
export function stripLogCalls(src, levels = LOG_LEVELS) {
  let n = 0
  const lv = levels.filter((x) => LOG_LEVELS.includes(x) || x === 'println')
  let out = src
  if (lv.length) {
    const re = new RegExp(`^([ \\t]*)invoke-static(?:/range)? \\{[^}\\n]*\\}, Landroid/util/Log;->(?:${lv.join('|')})\\([^)\\n]*\\)I\\n((?:[ \\t]*\\n|[ \\t]*\\.line \\d+\\n)*)?(?:([ \\t]*)move-result ([vp]\\d+)\\n)?`, 'gm')
    out = out.replace(re, (m, ind, gap = '', ind2, reg) => (n++, reg ? `${gap}${ind2}const/16 ${reg}, 0x0\n` : gap))
  }
  if (levels.includes('stdout')) {
    out = out.replace(/^[ \t]*invoke-virtual(?:\/range)? \{[^}\n]*\}, Ljava\/io\/PrintStream;->(?:println|print|printf|format)\([^)\n]*\)(V|Ljava\/io\/PrintStream;)\n(?:(?:[ \t]*\n)*[ \t]*move-result-object [vp]\d+\n)?/gm, (m, ret) => (ret === 'V' || !/move-result/.test(m) ? (n++, '') : m))
    out = out.replace(/^[ \t]*invoke-static(?:\/range)? \{[^}\n]*\}, Lkotlin\/io\/ConsoleKt;->(?:println|print)\([^)\n]*\)V\n/gm, () => (n++, ''))
    out = out.replace(/^[ \t]*invoke-virtual(?:\/range)? \{[^}\n]*\}, Ljava\/lang\/(?:Throwable|Exception|RuntimeException|Error);->printStackTrace\(\)V\n/gm, () => (n++, ''))
  }
  return { out, n }
}

/** 生成解密类 S（Java）：Base64 → 异或 → UTF-8 → intern，带缓存 */
function decoderJava(pkg, key) {
  return `package ${pkg};

import java.util.concurrent.ConcurrentHashMap;

public final class S {
    private static final byte[] K = {${[...key].map((b) => (b > 127 ? b - 256 : b)).join(',')}};
    private static final ConcurrentHashMap<String, String> C = new ConcurrentHashMap<String, String>();

    public static String d(String s) {
        String v = C.get(s);
        if (v != null) return v;
        byte[] b = android.util.Base64.decode(s, android.util.Base64.NO_WRAP);
        for (int i = 0; i < b.length; i++) b[i] ^= K[(i * 7 + b.length) % K.length];
        try {
            v = new String(b, "UTF-8").intern();
        } catch (Exception e) {
            v = "";
        }
        C.put(s, v);
        return v;
    }
}
`
}

function encrypt(str, key) {
  const b = Buffer.from(str, 'utf8')
  for (let i = 0; i < b.length; i++) b[i] ^= key[(i * 7 + b.length) % key.length]
  return b.toString('base64')
}

/**
 * 返回 { dexes: Buffer[], stats }：改写后的业务 DEX + 解密类 DEX
 */
export function encryptDexStrings(t, input, work, opts = {}) {
  const sm = join(work, 'smali')
  execFileSync(t.apktool, ['d', '-r', '-f', '-o', sm, input], { stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 256 << 20 })
  const key = randomBytes(29)
  const pkg = `${String.fromCharCode(97 + (randomBytes(1)[0] % 26))}${randomBytes(3).toString('hex')}`
  const cls = `L${pkg}/S;`
  const skip = [...THIRD_PARTY, ...(opts.exclude || [])]
  const stats = { files: 0, strings: 0, skippedFiles: 0, logs: 0, sp: 0, loc: 0 }
  const locCls = `L${pkg}/M;`
  const spCls = `L${pkg}/E;`
  // 类继承表（含第三方库）：判断 getSharedPreferences 的调用对象是不是 Context 子类，只改写能确定的调用（否则校验器报错）
  const supers = new Map()
  if (opts.spEncrypt) {
    for (const d of readdirSync(sm).filter((x) => /^smali(_classes\d+)?$/.test(x)))
      for (const f of walk(join(sm, d))) {
        const head = readFileSync(f, 'utf8').slice(0, 2000)
        const c = (/^\.class[^\n]*? (L[^;\s]+;)/m.exec(head) || [])[1]
        const su = (/^\.super (L[^;\s]+;)/m.exec(head) || [])[1]
        if (c && su) supers.set(c, su)
      }
  }
  const isContext = (c) => {
    for (let i = 0; c && i < 30; i++) {
      if (CONTEXT_ROOTS.has(c)) return true
      c = supers.get(c)
    }
    return false
  }
  // 默认配置文件加密（F2）：本应用自己的 Context 子类（每条继承链最上层的那个）注入 getSharedPreferences 覆盖
  const isApp = (c) => !skip.some((p) => c.slice(1).startsWith(p))
  // Unity PlayerPrefs（spUnity）：libunity 经 JNI 在 getApplicationContext() 上直接打开 <包名>.v2.playerprefs，没有可改写的调用点，同样靠覆盖兜住
  const spOverride = !!(opts.spDefault || opts.spUnity)
  const ctxApp = new Set(spOverride ? [...supers.keys()].filter((c) => isApp(c) && isContext(c)) : [])
  const doStrings = opts.encrypt !== false
  const logLevels = opts.stripLogs === true ? [...LOG_LEVELS, 'stdout'] : Array.isArray(opts.stripLogs) ? opts.stripLogs : []
  const dirs = readdirSync(sm).filter((d) => /^smali(_classes\d+)?$/.test(d))
  const cff = opts.cff ? { match: (opts.cff.include || []).length ? vmpMatcher(opts.cff.include) : null, budget: { left: opts.cff.maxMethods || 5000 }, minChunk: opts.cff.minChunk || 3, maxChunks: opts.cff.maxChunks || 16 } : null
  const vm = opts.vmp ? { pool: new Pool(), perm: opts.vmp.perm, methods: [], vCls: `L${pkg}/V;`, match: vmpMatcher(opts.vmp.include || []), auto: !!opts.vmp.auto, max: opts.vmp.maxMethods || 300, reasons: [], j2cMatch: opts.vmp.java2c ? vmpMatcher(opts.vmp.java2c.include || []) : null, j2cAuto: !!opts.vmp.java2c?.auto } : null
  // 应用完整性令牌：业务引用了 com.slbshield.Integrity（客户编译用的占位类）→ 删掉占位，辅助 DEX 里放真实实现（反射调用壳）
  for (const d of dirs) {
    const stub = join(sm, d, 'com', 'slbshield', 'Integrity.smali')
    if (existsSync(stub)) {
      rmSync(stub)
      stats.integrity = true
    }
  }
  if (!stats.integrity)
    for (const d of dirs) {
      for (const f of walk(join(sm, d))) if (readFileSync(f, 'utf8').includes('Lcom/slbshield/Integrity;')) { stats.integrity = true; break }
      if (stats.integrity) break
    }
  // 资产识别（按代码行为分级）：report 只出清单；apply 时核心方法并入代码虚拟化（或 Java2C）、重要方法并入控制流平坦化
  if (opts.assets) {
    const classes = []
    for (const d of dirs)
      for (const f of walk(join(sm, d))) {
        const rel = relative(join(sm, d), f).replace(/\\/g, '/')
        if (!skip.some((p) => rel.startsWith(p)) && ![...ASSET_LIB_EXCLUDE, ...(opts.assets.exclude || []).map((x) => String(x).replace(/\./g, '/'))].some((p) => rel.startsWith(p))) classes.push({ rel, src: readFileSync(f, 'utf8') })
      }
    const g = gradeAssets(classes)
    stats.assets = g
    if (opts.assets.mode === 'apply') {
      const key = (x) => `${dottedCls(x.cls)}#${x.name}`
      const real = (x) => !/^<(cl)?init>$/.test(x.name) && x.insns >= 2
      // 依据越多越优先（同分时小方法优先，虚拟化开销小）
      const core = new Set(g.byGrade.core.filter(real).sort((a, b) => b.core.length - a.core.length || a.insns - b.insns).slice(0, opts.assets.maxCore || 60).map(key))
      const imp = new Set(g.byGrade.important.filter(real).map(key))
      if (vm) {
        if (opts.assets.core === 'java2c') {
          const j0 = vm.j2cMatch
          vm.j2cMatch = (c, n) => (j0 && j0(c, n)) || core.has(`${c}#${n}`)
        } else {
          const m0 = vm.match
          vm.match = (c, n) => m0(c, n) || core.has(`${c}#${n}`)
        }
      }
      // 没有原生核心（不能虚拟化）：核心方法也做平坦化
      const flat = vm ? imp : new Set([...imp, ...core])
      if (cff && (opts.assets.cffOnly || cff.match)) {
        const c0 = opts.assets.cffOnly ? null : cff.match
        cff.match = (c, n) => (c0 && c0(c, n)) || flat.has(`${c}#${n}`)
      }
      stats.assetsApplied = { core: core.size, important: imp.size, vm: !!vm, java2c: opts.assets.core === 'java2c' }
    }
  }
  for (const d of dirs) {
    for (const f of walk(join(sm, d))) {
      const rel = relative(join(sm, d), f).replace(/\\/g, '/')
      // React Native 包加密：RN 读包的 JNI 调用前插入壳调用（RN 属第三方库，其余改写不做）
      // 脚本 / 资源加密：应用里所有 System.loadLibrary / System.load 之后插壳调用（新加载的库立即接管 AAsset 读取）
      if (opts.ae && !(opts.unityPkgs || ['com/unity3d/']).some((x) => rel.startsWith(x))) {
        const r = patchUnityLoads(readFileSync(f, 'utf8'), opts.ae)
        if (r.n) {
          writeFileSync(f, r.out)
          stats.ae = (stats.ae || 0) + r.n
        }
      }
      if (opts.unity && (opts.unityPkgs || ['com/unity3d/']).some((x) => rel.startsWith(x))) {
        const r = patchUnityLoads(readFileSync(f, 'utf8'), opts.unity)
        if (r.n) {
          writeFileSync(f, r.out)
          stats.unity = (stats.unity || 0) + r.n
        }
      }
      if (opts.rn) {
        const r = patchRnLoaders(readFileSync(f, 'utf8'), opts.rn)
        if (r.n) {
          writeFileSync(f, r.out)
          stats.rn = (stats.rn || 0) + r.n
        }
      }
      if (skip.some((p) => rel.startsWith(p))) {
        stats.skippedFiles++
        continue
      }
      let src = readFileSync(f, 'utf8')
      let n = 0
      if (logLevels.length) {
        const r = stripLogCalls(src, logLevels)
        if (r.n) {
          src = r.out
          stats.logs += r.n
          n += 0.5 // 有改动但不计字符串数（下面取整）
        }
      }
      if (spOverride) {
        const c = (/^\.class([^\n]*?) (L[^;\s]+;)\s*$/m.exec(src) || [])
        const su = (/^\.super (L[^;\s]+;)/m.exec(src) || [])[1]
        if (c[2] && ctxApp.has(c[2]) && !/\binterface\b/.test(c[1]) && !ctxApp.has(su) && !/^\.method [^\n]*getSharedPreferences\(Ljava\/lang\/String;I\)Landroid\/content\/SharedPreferences;/m.test(src)) {
          src += `\n.method public getSharedPreferences(Ljava/lang/String;I)Landroid/content/SharedPreferences;\n    .registers 4\n    invoke-super {p0, p1, p2}, ${su}->getSharedPreferences(Ljava/lang/String;I)Landroid/content/SharedPreferences;\n    move-result-object v0\n    invoke-static {p0, p1, v0}, ${spCls}->wrap(Landroid/content/Context;Ljava/lang/String;Landroid/content/SharedPreferences;)Landroid/content/SharedPreferences;\n    move-result-object v0\n    return-object v0\n.end method\n`
          stats.spDef = (stats.spDef || 0) + 1
          n += 0.5
        }
      }
      if (opts.spEncrypt) {
        // 本地数据加密（BK-030）：Context.getSharedPreferences → E.sp（返回加密包装，接口不变）
        src = src.replace(/^([ \t]*)invoke-virtual(\/range)? \{([^}\n]*)\}, (L[^;\s]+;)->getSharedPreferences\(Ljava\/lang\/String;I\)Landroid\/content\/SharedPreferences;$/gm, (m, ind, range = '', regs, owner) => {
          if (!isContext(owner)) return m
          stats.sp++
          n += 0.5
          return `${ind}invoke-static${range} {${regs}}, ${spCls}->sp(Landroid/content/Context;Ljava/lang/String;I)Landroid/content/SharedPreferences;`
        })
      }
      if (opts.mockLocation && opts.stub) {
        // 虚拟定位（BK-060）：Location.getLatitude / getLongitude → M.la / M.lo（先检查是否模拟位置，再返回原值）
        src = src.replace(/^([ \t]*)invoke-virtual(\/range)? \{([^}\n]*)\}, Landroid\/location\/Location;->get(Latitude|Longitude)\(\)D$/gm, (m, ind, range = '', regs, which) => {
          stats.loc++
          n += 0.5
          return `${ind}invoke-static${range} {${regs}}, ${locCls}->${which === 'Latitude' ? 'la' : 'lo'}(Landroid/location/Location;)D`
        })
        // 地图 SDK（F6）：高德 AMapLocation 是 Location 子类，直接按 Location 检查；百度 / 腾讯的定位对象不是，改走系统定位来源检查
        src = src.replace(/^([ \t]*)invoke-virtual(\/range)? \{([^}\n]*)\}, Lcom\/amap\/api\/location\/AMapLocation;->get(Latitude|Longitude)\(\)D$/gm, (m, ind, range = '', regs, which) => {
          stats.loc++
          n += 0.5
          return `${ind}invoke-static${range} {${regs}}, ${locCls}->${which === 'Latitude' ? 'la' : 'lo'}(Landroid/location/Location;)D`
        })
        src = src.replace(/^([ \t]*)invoke-(virtual|interface)(\/range)? \{([^}\n]*)\}, L(com\/baidu\/location\/BDLocation|com\/tencent\/map\/geolocation\/TencentLocation|com\/tencent\/tencentmap\/lbssdk\/[\w$\/]+);->get(Latitude|Longitude)\(\)D$/gm, (m, ind, kind, range = '', regs, cls, which) => {
          stats.loc++
          n += 0.5
          return `${ind}invoke-static${range} {${regs}}, ${locCls}->${which === 'Latitude' ? 'ola' : 'olo'}(Ljava/lang/Object;)D`
        })
      }
      if (!doStrings) {
        if (cff) {
          const fr = flattenSmali(src, cff)
          if (fr.methods) {
            src = fr.src
            n += 0.5
            stats.cff = (stats.cff || 0) + fr.methods
            stats.cffBlocks = (stats.cffBlocks || 0) + fr.blocks
          }
        }
        if (vm) {
          const v = virtualizeSmali(src, vm)
          if (v.n) src = v.src, n += 0.5
        }
        if (n) writeFileSync(f, src), stats.files++
        continue
      }
      const out = src.replace(/^([ \t]*)const-string(?:\/jumbo)? ([vp]\d+), "((?:[^"\\]|\\.)*)"$/gm, (m, ind, reg, body) => {
        const val = smaliUnescape(body)
        if (!val.length) return m
        // 含单独代理字符等无法按 UTF-8 无损往返的（如已被 SDK 加固过的密文）：保留原样
        if (Buffer.from(val, 'utf8').toString('utf8') !== val) return m
        n++
        return `${ind}const-string ${reg}, "${encrypt(val, key)}"\n${ind}invoke-static/range {${reg} .. ${reg}}, ${cls}->d(Ljava/lang/String;)Ljava/lang/String;\n${ind}move-result-object ${reg}`
      })
      // static final String 常量的值存在字段初始值里（不走 const-string）：去掉初始值，改在 <clinit> 里解密后赋值
      const clsName = (/^\.class[^\n]*? (L[^;\s]+;)\s*$/m.exec(out) || [])[1]
      const consts = []
      let out2 = out.replace(/^(\.field [^\n]*?\bstatic\b[^\n]*? ([\w$]+):Ljava\/lang\/String;) = "((?:[^"\\]|\\.)*)"$/gm, (m, decl, name, body) => {
        const val = smaliUnescape(body)
        if (!val.length || !clsName || Buffer.from(val, 'utf8').toString('utf8') !== val) return m
        consts.push({ name, enc: encrypt(val, key) })
        return decl
      })
      if (consts.length) {
        const code = consts.map((c) => `    const-string v0, "${c.enc}"\n    invoke-static/range {v0 .. v0}, ${cls}->d(Ljava/lang/String;)Ljava/lang/String;\n    move-result-object v0\n    sput-object v0, ${clsName}->${c.name}:Ljava/lang/String;`).join('\n')
        const ci = /^\.method static constructor <clinit>\(\)V\n\s*\.(locals|registers) (\d+)\n/m.exec(out2)
        if (ci && ci[1] === 'locals') {
          const locals = Math.max(1, +ci[2])
          out2 = out2.slice(0, ci.index) + `.method static constructor <clinit>()V\n    .locals ${locals}\n\n${code}\n` + out2.slice(ci.index + ci[0].length)
        } else if (!ci) {
          out2 += `\n.method static constructor <clinit>()V\n    .locals 1\n\n${code}\n\n    return-void\n.end method\n`
        } else {
          out2 = out // .registers 形式的 <clinit>（少见）不改，保留原样
          consts.length = 0
        }
        n += consts.length
      }
      // 控制流平坦化（BK-007）：在字符串加密之后、代码虚拟化之前
      if (cff) {
        const fr = flattenSmali(out2, cff)
        if (fr.methods) {
          out2 = fr.src
          n += 0.5
          stats.cff = (stats.cff || 0) + fr.methods
          stats.cffBlocks = (stats.cffBlocks || 0) + fr.blocks
        }
      }
      // 代码虚拟化（BK-004）放在最后：字符串解密调用等一并进入虚拟化字节码
      if (vm) {
        const v = virtualizeSmali(out2, vm)
        if (v.n) out2 = v.src, n += 0.5
      }
      if (n) {
        // 删掉调用后 try 区间可能变空（如 try 里只有一句 Log）：空区间的异常表项 ART 校验直接拒绝整个类
        out2 = dropEmptyTries(out2)
        writeFileSync(f, out2)
        stats.files++
        stats.strings += Math.floor(n)
      }
    }
  }
  // 单个 DEX 的方法 / 字段引用上限 65536：加固插入的解密、检测调用可能让接近上限的 DEX 溢出，超了就拆出新的 classesN
  const moved = splitOversizedDex(sm, +process.env.SHIELD_DEX_LIMIT || 64000)
  if (moved) log.ok(`DEX 拆分：加固后引用数超过单个 DEX 上限，${moved} 个类移到新的 DEX（壳加载全部 DEX，不受主 DEX 限制）`)
  // 重新汇编：资源保持原样（-r 解包时未解码），只取 DEX
  const rebuilt = join(work, 'smali.apk')
  try {
    execFileSync(t.apktool, ['b', sm, '-o', rebuilt], { stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 256 << 20 })
  } catch (e) {
    // smali 汇编失败：把出错文件与行号带出来（定位是哪一步改写产生的问题）
    const msg = String(e.stderr || e.stdout || e.message).split('\n').filter((l) => /\.smali|error|Exception/i.test(l)).slice(0, 6).join(' | ')
    throw new Error(`smali 汇编失败：${msg.slice(0, 600)}`)
  }
  const dx = join(work, 'smali-dex')
  ensureDir(dx)
  unzipTo(rebuilt, dx, ['classes*.dex'])
  const dexes = readdirSync(dx)
    .filter((f) => /^classes\d*\.dex$/.test(f))
    .sort((a, b) => (+a.replace(/\D/g, '') || 1) - (+b.replace(/\D/g, '') || 1))
    .map((f) => readFileSync(join(dx, f)))
  if (stats.sp) log.ok(`本地数据加密：${stats.sp} 处 getSharedPreferences 调用改为加密存储`)
  if (spOverride) {
    stats.spDef = stats.spDef || 0
    // 没有自定义 Application：补一个带覆盖的 Application（由壳创建），让 getApplicationContext() 打开的默认配置文件 / Unity PlayerPrefs 也经过包装
    if (!opts.origApp) stats.spApp = true
    if (opts.spUnity) stats.spUnity = true
    log.ok(`${opts.spDefault ? '默认配置文件加密（F2）' : 'Unity PlayerPrefs 加密'}：${stats.spDef} 个 Context 子类注入 getSharedPreferences 覆盖${stats.spApp ? '，补充 Application 子类' : ''}`)
  }
  if (stats.loc) log.ok(`虚拟定位检测：${stats.loc} 处读取经纬度的调用接入检测`)
  if (cff && stats.cff) log.ok(`控制流平坦化：${stats.cff} 个方法切成 ${stats.cffBlocks} 个代码块，打乱顺序后经状态分发跳转`)
  if (vm) {
    stats.vmp = vm.methods.length
    const nj = vm.methods.filter((m) => m.j2c).length
    stats.java2c = nj
    if (vm.methods.length - nj) log.ok(`代码虚拟化：${vm.methods.length - nj} 个方法转成本次加固专用的虚拟指令（${vm.methods.filter((m) => !m.j2c).reduce((a, m) => a + m.n, 0)} 条），由原生解释器执行`)
    if (nj) log.ok(`Java2C：${nj} 个方法（${vm.methods.filter((m) => m.j2c).reduce((a, m) => a + m.n, 0)} 条指令）转成 C 代码编进原生库，DEX 里只剩调用桩`)
    if (vm.reasons.length) log.warn(`代码虚拟化跳过 ${vm.reasons.length} 个指定方法：${vm.reasons.slice(0, 8).join('；')}`)
  }
  const vmBlob = vm && vm.methods.length ? serialize(vm.methods, vm.pool) : null
  if (!doStrings && !stats.sp && !stats.spDef && !stats.spApp && !stats.loc && !vmBlob && !stats.integrity) {
    log.ok(`日志删除：${stats.logs} 处（${stats.files} 个类）`)
    return { dexes, stats, vm: null }
  }
  // 运行时辅助类（字符串解密 S、数据加密 E）：Java 编译成单独的 DEX，与业务 DEX 一起进壳
  const jd = join(work, 'sdec')
  const srcDir = join(jd, 'src', pkg)
  mkdirSync(srcDir, { recursive: true })
  const srcs = []
  if (doStrings) writeFileSync(join(srcDir, 'S.java'), decoderJava(pkg, key)), srcs.push('S')
  if (stats.sp || stats.spDef || stats.spApp) {
    const k0 = randomBytes(32)
    writeFileSync(
      join(srcDir, 'E.java'),
      readFileSync(join(HERE, 'helpers', 'E.java'), 'utf8')
        .replace('__PKG__', pkg)
        .replace('__K__', [...k0].map((b) => (b > 127 ? b - 256 : b)).join(','))
        .replace('__SKIP__', (opts.spSkip || []).map((x) => JSON.stringify(String(x))).join(', '))
        .replace('__DEF__', opts.spDefault ? 'true' : 'false')
        .replace('__UPP__', opts.spUnity ? 'true' : 'false')
    )
    srcs.push('E')
    if (stats.spApp) {
      writeFileSync(join(srcDir, 'P.java'), `package ${pkg};\n\n/** 默认配置文件加密（F2）：应用没有自定义 Application 时由壳创建本类 */\npublic class P extends android.app.Application {\n    @Override\n    public android.content.SharedPreferences getSharedPreferences(String name, int mode) {\n        return E.wrap(this, name, super.getSharedPreferences(name, mode));\n    }\n}\n`)
      srcs.push('P')
    }
  }
  if (stats.loc) {
    writeFileSync(join(srcDir, 'M.java'), readFileSync(join(HERE, 'helpers', 'M.java'), 'utf8').replace('__PKG__', pkg).replace('__STUB__', opts.stub))
    srcs.push('M')
  }
  if (vmBlob) {
    writeFileSync(join(srcDir, 'V.java'), readFileSync(join(HERE, 'helpers', 'V.java'), 'utf8').replace('__PKG__', pkg))
    srcs.push('V')
  }
  const extraSrc = []
  if (stats.integrity) {
    mkdirSync(join(jd, 'src', 'com', 'slbshield'), { recursive: true })
    writeFileSync(join(jd, 'src', 'com', 'slbshield', 'Integrity.java'), readFileSync(join(HERE, 'helpers', 'I.java'), 'utf8').replace('__STUB__', opts.stub))
    extraSrc.push(join(jd, 'src', 'com', 'slbshield', 'Integrity.java'))
  }
  ensureDir(join(jd, 'classes'))
  execFileSync(t.javac, ['-nowarn', '-Xlint:-options', '-source', '8', '-target', '8', '-encoding', 'UTF-8', '-bootclasspath', t.androidJar, '-d', join(jd, 'classes'), ...srcs.map((x) => join(srcDir, `${x}.java`)), ...extraSrc], { stdio: 'pipe' })
  ensureDir(join(jd, 'dex'))
  const classes = [...(existsSync(join(jd, 'classes', pkg)) ? readdirSync(join(jd, 'classes', pkg)).map((x) => join(jd, 'classes', pkg, x)) : []), ...(stats.integrity ? readdirSync(join(jd, 'classes', 'com', 'slbshield')).map((x) => join(jd, 'classes', 'com', 'slbshield', x)) : [])]
  execFileSync(t.java, ['-cp', t.d8jar, 'com.android.tools.r8.D8', '--release', '--min-api', '21', '--lib', t.androidJar, '--output', join(jd, 'dex'), ...classes], { stdio: 'pipe' })
  dexes.push(readFileSync(join(jd, 'dex', 'classes.dex')))
  log.ok(`DEX 字符串加密：${stats.files} 个类、${stats.strings} 处字符串（第三方库 ${stats.skippedFiles} 个类未处理）${logLevels.length ? `；日志删除 ${stats.logs} 处` : ''}`)
  return { dexes, stats, app: stats.spApp ? `${pkg}.P` : null, vm: vmBlob ? { blob: vmBlob, cls: `${pkg}.V`, reasons: vm.reasons, j2c: vm.methods.map((m, id) => ({ id, insns: m.insns, j2c: m.j2c })).filter((m) => m.j2c) } : null }
}

export { existsSync }

/** 一个 smali 文件引用到的方法 / 字段（含自己定义的） */
function refsOf(text) {
  const cls = (/^\.class[^\n]*? (L[^;\s]+;)\s*$/m.exec(text) || [])[1] || ''
  const m = new Set()
  const f = new Set()
  for (const x of text.matchAll(/(L[^;\s]+;|\[[^\s-]+)->([^(\s:]+)(\([^)\s]*\)\S+)/g)) m.add(x[1] + '->' + x[2] + x[3])
  for (const x of text.matchAll(/(L[^;\s]+;)->([^(\s:]+):(\S+)/g)) f.add(x[1] + '->' + x[2] + ':' + x[3])
  for (const x of text.matchAll(/^\.method [^\n]*?(\S+\([^)]*\)\S+)\s*$/gm)) m.add(cls + '->' + x[1])
  for (const x of text.matchAll(/^\.field [^\n]*?([^\s:]+:[^\s=]+)/gm)) f.add(cls + '->' + x[1])
  return { m, f }
}

/** 超过引用上限的 smali 目录：按路径顺序贪心分组，溢出部分移到新的 smali_classesN；返回移动的类数 */
export function splitOversizedDex(sm, LIMIT = 64000) {
  const dirs = readdirSync(sm).filter((d) => /^smali(_classes\d+)?$/.test(d))
  let next = Math.max(1, ...dirs.map((d) => +((/\d+$/.exec(d) || ['1'])[0]))) + 1
  let moved = 0
  const walk = (d, acc = []) => {
    for (const e of readdirSync(d)) {
      const p = join(d, e)
      if (statSync(p).isDirectory()) walk(p, acc)
      else if (e.endsWith('.smali')) acc.push(p)
    }
    return acc
  }
  for (const d of dirs) {
    const root = join(sm, d)
    const files = walk(root).sort()
    const per = files.map((f) => refsOf(readFileSync(f, 'utf8')))
    const allM = new Set()
    const allF = new Set()
    for (const p of per) {
      for (const x of p.m) allM.add(x)
      for (const x of p.f) allF.add(x)
    }
    if (allM.size <= LIMIT && allF.size <= LIMIT) continue
    let curM = new Set()
    let curF = new Set()
    let target = d
    per.forEach((p, i) => {
      let am = 0
      let af = 0
      for (const x of p.m) if (!curM.has(x)) am++
      for (const x of p.f) if (!curF.has(x)) af++
      if (curM.size + am > LIMIT || curF.size + af > LIMIT) {
        target = `smali_classes${next++}`
        curM = new Set()
        curF = new Set()
      }
      for (const x of p.m) curM.add(x)
      for (const x of p.f) curF.add(x)
      if (target !== d) {
        const dst = join(sm, target, relative(root, files[i]))
        mkdirSync(dirname(dst), { recursive: true })
        renameSync(files[i], dst)
        moved++
      }
    })
  }
  return moved
}

/** 去掉 smali 里起止之间没有指令的 .catch / .catchall（区间为空的异常表项在 ART 上是校验错误） */
export function dropEmptyTries(src) {
  if (!src.includes('.catch')) return src
  return src.replace(/^(\.method [^\n]*\n)([\s\S]*?)^\.end method$/gm, (whole, head, body) => {
    if (!body.includes('.catch')) return whole
    const lines = body.split('\n')
    const pos = new Map()
    let n = 0
    for (const l of lines) {
      const t = l.trim()
      if (!t || t.startsWith('#')) continue
      if (t.startsWith(':')) pos.set(t, n)
      else if (!t.startsWith('.')) n++
      else if (/^\.(packed-switch|sparse-switch|array-data)/.test(t)) n++ // 数据块也占位置（不会出现在 try 里，计数只需单调）
    }
    let changed = false
    const kept = lines.filter((l) => {
      const m = /^\s*\.catch(?:all)?\b[^{]*\{(\S+) \.\. (\S+)\}/.exec(l)
      if (!m) return true
      const a = pos.get(m[1])
      const b = pos.get(m[2])
      if (a !== undefined && b !== undefined && a >= b) {
        changed = true
        return false
      }
      return true
    })
    if (!changed) return whole
    // 不再被任何 .catch 引用的处理入口：move-exception 只能出现在处理入口，换成 0（这段代码已不可达，只为通过校验）
    const used = new Set(kept.map((l) => (/^\s*\.catch(?:all)?\b.*\}\s+(\S+)\s*$/.exec(l) || [])[1]).filter(Boolean))
    for (let i = 0; i < kept.length; i++) {
      const m = /^(\s*)move-exception (\S+)/.exec(kept[i])
      if (!m) continue
      let j = i - 1
      const labs = []
      while (j >= 0 && (/^\s*:/.test(kept[j]) || /^\s*(\.line|#|$)/.test(kept[j]))) {
        if (/^\s*:/.test(kept[j])) labs.push(kept[j].trim())
        j--
      }
      if (!labs.some((x) => used.has(x))) kept[i] = `${m[1]}const/16 ${m[2]}, 0x0`
    }
    return head + kept.join('\n') + '.end method'
  })
}
