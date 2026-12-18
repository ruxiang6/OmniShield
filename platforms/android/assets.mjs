// 资产识别（安卓，按代码行为分级，不靠名字猜）：逐个业务方法看它实际做了什么——
//   · 核心：调用加解密 / 消息认证 / 签名 / 摘要 / 密钥库接口（Cipher、Mac、Signature、MessageDigest、SecretKeySpec、KeyStore…），
//          或方法里有像密钥的常量（长十六进制 / Base64 / PEM）
//   · 重要：支付 / 订单 / 金额、登录口令、风控与环境检测（root / 模拟器 / 注入特征）、请求签名参数（timestamp / nonce / sign）；
//          以及与核心方法同类的其他方法（攻击者顺着类找）
//   · 基础：其余业务代码
// 每个方法附依据（命中了哪些接口 / 常量），报告里列出；策略 assets.mode：report（默认，只列清单与建议）/ apply（核心→代码虚拟化或 Java2C，重要→控制流平坦化）
const CRYPTO_API = [
  ['Ljavax/crypto/Cipher;', '加解密 Cipher'],
  ['Ljavax/crypto/Mac;', '消息认证 Mac'],
  ['Ljava/security/Signature;', '数字签名 Signature'],
  ['Ljava/security/MessageDigest;', '摘要 MessageDigest'],
  ['Ljavax/crypto/spec/SecretKeySpec;', '对称密钥 SecretKeySpec'],
  ['Ljavax/crypto/spec/IvParameterSpec;', '初始向量 IvParameterSpec'],
  ['Ljavax/crypto/spec/GCMParameterSpec;', 'GCM 参数'],
  ['Ljava/security/KeyStore;', '密钥库 KeyStore'],
  ['Ljava/security/KeyFactory;', '密钥工厂 KeyFactory'],
  ['Ljava/security/KeyPairGenerator;', '密钥对生成'],
  ['Ljavax/crypto/KeyGenerator;', '密钥生成 KeyGenerator'],
  ['Ljavax/crypto/SecretKeyFactory;', '口令派生 SecretKeyFactory'],
  ['Ljavax/crypto/KeyAgreement;', '密钥协商 KeyAgreement'],
  ['Landroid/security/keystore/KeyGenParameterSpec', '安卓密钥库参数'],
  ['Lorg/bouncycastle/', 'BouncyCastle 密码库']
]
// 像密钥的常量：PEM；十六进制长度正好是 128 / 192 / 256 位密钥；Base64 解码后正好是 16 / 24 / 32 / 48 / 64 字节（协议参数、长哈希表不算）
const KEY_BYTES = new Set([16, 24, 32, 48, 64])
export const KEYLIKE = [
  [/^-----BEGIN [A-Z ]*(PRIVATE|PUBLIC) KEY-----/, 'PEM 密钥'],
  [{ test: (v) => /^[0-9a-fA-F]+$/.test(v) && [32, 48, 64].includes(v.length) }, '十六进制密钥长度的常量（疑似密钥）'],
  [{ test: (v) => /^(?=[A-Za-z0-9+/]*[0-9])(?=[A-Za-z0-9+/]*[A-Z])(?=[A-Za-z0-9+/]*[a-z])[A-Za-z0-9+/]{22,}={0,2}$/.test(v) && v.length % 4 === 0 && KEY_BYTES.has(Buffer.from(v, 'base64').length) }, 'Base64 密钥长度的常量（疑似密钥）']
]
// 密码学 / JWT 等通用库本身不是本应用的资产（第三方库总表 THIRD_PARTY 之外再排除这些）
export const LIB_EXCLUDE = ['org/bouncycastle/', 'org/spongycastle/', 'org/conscrypt/', 'com/goterl/', 'org/libsodium/', 'net/i2p/crypto/', 'com/nimbusds/', 'io/jsonwebtoken/', 'com/auth0/jwt/', 'org/jose4j/', 'com/google/crypto/tink/', 'org/whispersystems/curve25519/', 'org/signal/libsignal/', 'net/sqlcipher/', 'net/zetetic/', 'org/apache/commons/codec/', 'kotlin/', 'kotlinx/', 'org/acra/', 'io/sentry/', 'com/getkeepsafe/']
export const IMPORTANT_STR = [
  [/^(\/system\/(x?bin|sbin)\/su|\/sbin\/su|su)$|magisk|supersu|frida|xposed|substrate|test-keys|goldfish|ranchu|genymotion|nox|bluestacks/i, '风控 / 环境检测特征'],
  [/(^|[^a-z])(amount|order_?no|orderid|trade_?no|currency|pay_?type|merchant|收款|金额|订单)/i, '支付 / 订单字段'],
  [/(^|[^a-z])(password|passwd|pwd|pin_?code|otp|sms_?code|验证码|口令|密码)/i, '口令 / 验证码字段'],
  [/(^|[^a-z&?])(timestamp|nonce|signature|sign_?type|x-sign|x-signature|authorization|access_?token|refresh_?token)(=|$)/i, '请求签名 / 令牌参数']
]
const IMPORTANT_API = [
  [/Landroid\/os\/Build;->(TAGS|FINGERPRINT|HARDWARE|PRODUCT|MODEL)/, '读取设备特征（环境检测）'],
  [/Landroid\/os\/Debug;->isDebuggerConnected/, '调试器检测'],
  [/Landroid\/content\/pm\/PackageManager;->getPackageInfo.*GET_SIGNATURES|Landroid\/content\/pm\/Signature;->toByteArray/, '签名校验'],
  [/Landroid\/hardware\/biometrics\/|Landroidx\/biometric\//, '生物识别']
]

const unesc = (s) => s.replace(/\\(u[0-9a-fA-F]{4}|.)/g, (m, e) => (e[0] === 'u' && e.length === 5 ? String.fromCharCode(parseInt(e.slice(1), 16)) : { n: '\n', t: '\t', r: '\r' }[e] ?? e))

/** 分析一个 smali 类文件：返回 [{ cls, name, sig, insns, signals: [..], grade }]（只含方法体，抽象 / native 方法跳过） */
export function analyzeSmaliClass(src) {
  const cm = /^\.class[^\n]*? (L[^;\s]+;)\s*$/m.exec(src)
  if (!cm) return { methods: [], keyFields: [] }
  const cls = cm[1]
  // 编译器 / 框架生成的类（Room / Dagger 的 _Impl、BuildConfig、合成 lambda）不是业务资产（资源类 R 只有常量字段，本来就不会被分上去；业务类也可能叫 R，不能按名字排除）
  if (/(_Impl|_Factory|_MembersInjector|\/BuildConfig|\$\$ExternalSynthetic[^;]*);$/.test(cls)) return { methods: [], keyFields: [] }
  const out = []
  const re = /^\.method ([^\n]*)\n([\s\S]*?)^\.end method$/gm
  let m
  while ((m = re.exec(src))) {
    const mods = m[1]
    const body = m[2]
    if (/\b(abstract|native)\b/.test(mods)) continue
    const mm = /(\S+?)(\([^)]*\)\S+)$/.exec(mods)
    if (!mm) continue
    const [, name, sig] = mm
    const insns = body.split('\n').filter((l) => /^\s+[a-z][a-z0-9/-]*(\s|$)/.test(l) && !/^\s+\.(line|locals|registers|param|end|local|prologue|catch)/.test(l)).length
    const core = new Set()
    const imp = new Set()
    // 只看真正的调用 / 实例化 / 类引用（字段类型、参数类型里出现的不算：数据类访问器不是资产）
    const uses = body.split('\n').filter((l) => /^\s+(invoke-|new-instance|const-class|sget-object)/.test(l)).join('\n')
    for (const [p, n] of CRYPTO_API) if (uses.includes(p)) core.add(n)
    for (const s of body.matchAll(/const-string(?:\/jumbo)? [vp]\d+, "((?:[^"\\]|\\.)*)"/g)) {
      const v = unesc(s[1])
      for (const [r, n] of KEYLIKE) if (r.test(v)) core.add(n)
      for (const [r, n] of IMPORTANT_STR) if (r.test(v)) imp.add(n)
    }
    for (const [r, n] of IMPORTANT_API) if (r.test(uses)) imp.add(n)
    out.push({ cls, name, sig, insns, mods, core: [...core], imp: [...imp] })
  }
  // 静态常量字段（.field static final K:Ljava/lang/String; = "…"）里像密钥的值：引用它的方法记为核心依据
  const keyFields = []
  for (const f of src.matchAll(/^\.field [^\n]*? (\S+):Ljava\/lang\/String; = "((?:[^"\\]|\\.)*)"/gm)) {
    const v = unesc(f[2])
    if (KEYLIKE.some(([r]) => r.test(v))) keyFields.push(`${cls}->${f[1]}:Ljava/lang/String;`)
  }
  return { cls, methods: out, keyFields }
}

/**
 * 全部业务类分级。classes = [{ rel, src }]（已排除第三方库）；返回 { methods: [...分级后], byGrade, keyFields }
 * 规则：核心 = 有密码学接口 / 密钥常量（含读密钥常量字段）；重要 = 有重要依据，或与核心方法同类；基础 = 其余
 */
export function gradeAssets(classes) {
  const all = []
  const keyFields = new Set()
  const bodies = new Map()
  for (const { src } of classes) {
    const r = analyzeSmaliClass(src)
    for (const k of r.keyFields) keyFields.add(k)
    for (const x of r.methods) all.push(x)
    bodies.set(r.cls, src)
  }
  // 读取密钥常量字段的方法（跨类）
  if (keyFields.size)
    for (const x of all) {
      const src = bodies.get(x.cls)
      const body = methodBody(src, x.name, x.sig)
      for (const k of keyFields) if (body && body.includes(k)) x.core.push('读取密钥常量字段')
    }
  const coreCls = new Set(all.filter((x) => x.core.length).map((x) => x.cls))
  for (const x of all) {
    x.grade = x.core.length ? 'core' : x.imp.length ? 'important' : coreCls.has(x.cls) && x.insns >= 3 && !/^<(cl)?init>$/.test(x.name) ? 'important' : 'basic'
    if (x.grade === 'important' && !x.imp.length) x.imp.push('与核心方法同类')
    x.signals = [...new Set([...x.core, ...x.imp])]
  }
  const byGrade = { core: all.filter((x) => x.grade === 'core'), important: all.filter((x) => x.grade === 'important'), basic: all.filter((x) => x.grade === 'basic') }
  return { methods: all, byGrade, keyFields: [...keyFields] }
}

function methodBody(src, name, sig) {
  const i = src.indexOf(` ${name}${sig}\n`)
  if (i < 0) return ''
  const j = src.indexOf('\n.end method', i)
  return src.slice(i, j < 0 ? undefined : j)
}

export const dotted = (cls) => cls.slice(1, -1).replace(/\//g, '.')

/** 报告用的一行摘要 + 明细（按级别列出类 / 方法 / 依据） */
export function assetsSummary(g, limit = 12) {
  const line = (x) => `${dotted(x.cls)}#${x.name}（${x.signals.join('、')}）`
  return {
    counts: { core: g.byGrade.core.length, important: g.byGrade.important.length, basic: g.byGrade.basic.length },
    core: g.byGrade.core.slice(0, limit).map(line),
    important: g.byGrade.important.slice(0, limit).map(line)
  }
}

/** 加固前预分析（shield assets）：apktool 只反汇编 DEX（不解资源），按与加固相同的规则分级 */
export async function analyzeApk(input, { exclude = [] } = {}) {
  const { execFileSync } = await import('child_process')
  const { mkdtempSync, readdirSync, readFileSync, rmSync } = await import('fs')
  const { tmpdir } = await import('os')
  const { join, relative } = await import('path')
  const { androidTools } = await import('./apk.mjs')
  const { THIRD_PARTY } = await import('./strings.mjs')
  const t = androidTools()
  const w = mkdtempSync(join(tmpdir(), 'shield-assets-'))
  try {
    execFileSync(t.apktool, ['d', '-r', '-f', '-o', join(w, 'sm'), input], { stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 256 << 20 })
    const skip = [...THIRD_PARTY, ...LIB_EXCLUDE, ...exclude.map((x) => String(x).replace(/\./g, '/'))]
    const classes = []
    for (const d of readdirSync(join(w, 'sm')).filter((x) => /^smali(_classes\d+)?$/.test(x))) {
      const walk = (p) => {
        for (const e of readdirSync(p, { withFileTypes: true })) {
          const q = join(p, e.name)
          if (e.isDirectory()) walk(q)
          else if (q.endsWith('.smali')) {
            const rel = relative(join(w, 'sm', d), q).replace(/\\/g, '/')
            if (!skip.some((s) => rel.startsWith(s))) classes.push({ rel, src: readFileSync(q, 'utf8') })
          }
        }
      }
      walk(join(w, 'sm', d))
    }
    return gradeAssets(classes)
  } finally {
    rmSync(w, { recursive: true, force: true })
  }
}
