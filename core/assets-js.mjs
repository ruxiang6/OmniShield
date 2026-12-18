// 资产识别（H5 / 小程序 JS、鸿蒙 ArkTS，按代码行为分级，不靠名字猜）：
//   逐个函数看它调用了什么、带了什么常量——
//   · 核心：WebCrypto（crypto.subtle）、CryptoJS、JSEncrypt、国密 sm-crypto、node-forge、jsrsasign、Node crypto；
//          鸿蒙 cryptoFramework（加解密 / MAC / 签名 / 摘要 / 密钥生成 / 密钥协商）、HUKS；以及像密钥的常量（PEM、密钥长度的十六进制 / Base64）
//   · 重要：小程序支付接口、支付 / 订单 / 口令 / 验证码 / 签名参数字段、H5 环境检测（webdriver / 无头浏览器特征）；与核心函数同在一个类 / 对象里的方法
//   · 基础：其余
// 第三方库（vendor / node_modules / *.min.js / crypto-js 本身等）不参与
import { createRequire } from 'module'
import { join } from 'path'
import { PROJECT_ROOT } from './util.mjs'
import { KEYLIKE, IMPORTANT_STR } from '../platforms/android/assets.mjs'

const req = createRequire(join(PROJECT_ROOT, 'package.json'))
const CORE_API = [
  [/crypto\.subtle\.(encrypt|decrypt|sign|verify|importKey|deriveKey|deriveBits|digest|generateKey|wrapKey|unwrapKey)/, 'WebCrypto'],
  [/CryptoJS\.(AES|DES|TripleDES|Rabbit|RC4|Hmac\w+|SHA\d+|MD5|PBKDF2|enc\.)/, 'CryptoJS'],
  [/new\s+JSEncrypt\b|JSEncrypt\(/, 'JSEncrypt（RSA）'],
  [/\bsm[234]\.(doEncrypt|doDecrypt|doSignature|doVerifySignature|encrypt|decrypt|getPublicKeyFromPrivateKey)|\bsm3\(/, '国密 sm-crypto'],
  [/\bforge\.(cipher|md|hmac|pki|pkcs5|random)\b/, 'node-forge'],
  [/\bKJUR\.|\bKEYUTIL\./, 'jsrsasign'],
  [/\.(createHmac|createCipheriv|createDecipheriv|createSign|createVerify|publicEncrypt|privateDecrypt)\(/, 'Node crypto'],
  [/cryptoFramework\.create(Cipher|Mac|Sign|Verify|Md|SymKeyGenerator|AsyKeyGenerator|KeyAgreement|Kdf)/, '鸿蒙 cryptoFramework'],
  [/\bhuks\.(generateKeyItem|importKeyItem|initSession|finishSession|exportKeyItem)/, '鸿蒙 HUKS 密钥']
]
const IMPORTANT_API = [
  [/\b(wx|my|tt|swan|uni|qq|jd)\.(requestPayment|tradePay|pay|requestPolymerPayment)\b/, '小程序支付'],
  [/navigator\.webdriver|callPhantom|_phantom|__nightmare|domAutomation|HeadlessChrome/, 'H5 环境检测']
]
export const JS_LIB = /(^|\/)(node_modules|miniprogram_npm|oh_modules|vendor|vendors|lib|libs|third[-_]?party|plugins)(\/|$)|\.min\.js$|(^|\/)(crypto-js|jsencrypt|sm-crypto|forge|jsrsasign|chunk-vendors|jquery|vue(\.runtime)?|react(-dom)?|lodash|echarts|axios|moment)[.\-/]/i

/** 一段函数源码的依据 */
export function jsSignals(text) {
  const core = new Set()
  const imp = new Set()
  for (const [r, n] of CORE_API) if (r.test(text)) core.add(n)
  for (const [r, n] of IMPORTANT_API) if (r.test(text)) imp.add(n)
  for (const m of text.matchAll(/(['"`])((?:\\.|(?!\1)[^\\\n])*)\1/g)) {
    const v = m[2]
    for (const [r, n] of KEYLIKE) if (r.test(v)) core.add(n)
    for (const [r, n] of IMPORTANT_STR) if (r.test(v)) imp.add(n)
  }
  return { core: [...core], imp: [...imp] }
}

/** JS 文件里的函数（acorn）：[{ name, container, start, end }]（container = 所在 class 名、对象字面量所赋的变量名、X.prototype 的 X） */
export function jsFunctions(code) {
  const acorn = req('acorn')
  let ast = null
  for (const sourceType of ['script', 'module']) {
    try {
      ast = acorn.parse(code, { ecmaVersion: 'latest', sourceType, allowHashBang: true })
      break
    } catch {}
  }
  if (!ast) return []
  const out = []
  const visit = (n, parent, container) => {
    if (!n || typeof n !== 'object') return
    if (Array.isArray(n)) return n.forEach((x) => visit(x, parent, container))
    if (n.type === 'ClassDeclaration' || n.type === 'ClassExpression') {
      const cn = n.id?.name || (parent?.type === 'VariableDeclarator' && parent.id.type === 'Identifier' ? parent.id.name : container)
      return visit(n.body, n, cn)
    }
    if (n.type === 'ObjectExpression' && parent?.type === 'VariableDeclarator' && parent.id.type === 'Identifier') container = parent.id.name
    if (n.type === 'ObjectExpression' && parent?.type === 'AssignmentExpression' && parent.left.type === 'MemberExpression') container = parent.left.object.name || (parent.left.object.object && parent.left.object.object.name) || container
    if (n.type === 'FunctionDeclaration' || n.type === 'FunctionExpression' || n.type === 'ArrowFunctionExpression') {
      let name = n.id ? n.id.name : ''
      let cont = container
      if (!name && parent) {
        if (parent.type === 'VariableDeclarator' && parent.id.type === 'Identifier') name = parent.id.name
        else if (parent.type === 'AssignmentExpression' && parent.left.type === 'MemberExpression' && !parent.left.computed) {
          name = parent.left.property.name
          const o = parent.left.object
          cont = o.type === 'MemberExpression' && o.property.name === 'prototype' ? o.object.name : o.name || cont
        } else if (parent.type === 'AssignmentExpression' && parent.left.type === 'Identifier') name = parent.left.name
        else if ((parent.type === 'Property' || parent.type === 'MethodDefinition') && !parent.computed) name = parent.key.name || String(parent.key.value)
      }
      if (name) out.push({ name, container: cont || '', start: n.start, end: n.end })
      visit(n.body, n, cont)
      return
    }
    for (const k in n) if (k !== 'type' && k !== 'start' && k !== 'end' && n[k] && typeof n[k] === 'object') visit(n[k], n, container)
  }
  visit(ast.body, ast, '')
  return out
}

/** ArkTS / TS 文件里的函数（DevEco 自带的 TypeScript 编译器）：函数、方法、构造之外的箭头函数（赋给变量 / 属性的） */
export function tsFunctions(ts, src, path) {
  const sf = ts.createSourceFile(path, src, ts.ScriptTarget.Latest, true, path.endsWith('.ets') ? (ts.ScriptKind.ETS ?? ts.ScriptKind.TS) : ts.ScriptKind.TS)
  const out = []
  const visit = (n, container) => {
    if (ts.isClassDeclaration(n) || (ts.isStructDeclaration && ts.isStructDeclaration(n))) {
      const cn = n.name ? n.name.text : container
      ts.forEachChild(n, (c) => visit(c, cn))
      return
    }
    let name = ''
    if (ts.isFunctionDeclaration(n) && n.name) name = n.name.text
    else if (ts.isMethodDeclaration(n) && n.name && ts.isIdentifier(n.name)) name = n.name.text
    else if ((ts.isArrowFunction(n) || ts.isFunctionExpression(n)) && n.parent && (ts.isVariableDeclaration(n.parent) || ts.isPropertyDeclaration(n.parent)) && ts.isIdentifier(n.parent.name)) name = n.parent.name.text
    if (name && n.body) {
      out.push({ name, container: container || '', start: n.getStart(sf), end: n.end })
    }
    ts.forEachChild(n, (c) => visit(c, container))
  }
  visit(sf, '')
  return out
}

/** 分级。files = [{ rel, code, funcs }]（funcs 由 jsFunctions / tsFunctions 得到）；返回 { methods, byGrade } */
export function gradeJs(files) {
  const all = []
  for (const f of files) {
    if (JS_LIB.test(f.rel)) continue
    // 只取最内层：外层函数的依据里会带上内层函数的调用，按区间去掉被嵌套函数覆盖的部分后再判
    const fs = [...f.funcs].sort((a, b) => a.start - b.start)
    for (const fn of fs) {
      let text = f.code.slice(fn.start, fn.end)
      for (const inner of fs) if (inner !== fn && inner.start > fn.start && inner.end <= fn.end) text = text.replace(f.code.slice(inner.start, inner.end), '')
      const s = jsSignals(text)
      all.push({ file: f.rel, name: fn.name, cls: fn.container ? `${f.rel}#${fn.container}` : '', container: fn.container, core: s.core, imp: s.imp })
    }
  }
  const coreCls = new Set(all.filter((x) => x.core.length && x.cls).map((x) => x.cls))
  for (const x of all) {
    x.grade = x.core.length ? 'core' : x.imp.length ? 'important' : x.cls && coreCls.has(x.cls) ? 'important' : 'basic'
    if (x.grade === 'important' && !x.imp.length) x.imp.push('与核心函数同类')
    x.signals = [...new Set([...x.core, ...x.imp])]
    x.label = `${x.file}:${x.container ? x.container + '.' : ''}${x.name}`
  }
  return { methods: all, byGrade: { core: all.filter((x) => x.grade === 'core'), important: all.filter((x) => x.grade === 'important'), basic: all.filter((x) => x.grade === 'basic') } }
}
