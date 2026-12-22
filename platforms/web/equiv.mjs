// H5 / 小程序 JS 指令等效转换（BK-070）：运算改写成语义相同的形式，每处按概率随机改写（多态）。只改操作数是变量 / 常量 / this 的位置
// （重复求值与求值顺序都不影响结果）：
//   位运算（对 32 位整数与 BigInt 都严格成立，每处随机挑一种）：a^b → (a|b)-(a&b) / (a&~b)|(~a&b) / ~(~a^b)；a|b → (a^b)+(a&b) / ~(~a&~b)；a&b → (a|b)-(a^b) / ~(~a|~b)
//   比较：a<b → b>a；a<=b → b>=a；a>b → b<a；a>=b → b<=a；a===b → !(a!==b)；a!==b → !(a===b)；a==b → !(a!=b)；a!=b → !(a==b)
//   逻辑非：!a → (a?false:true)；if 语句：翻转条件并交换两个分支
import { randomBytes } from 'crypto'
import { createRequire } from 'module'
import { join } from 'path'
import { PROJECT_ROOT } from '../../core/util.mjs'

const req = createRequire(join(PROJECT_ROOT, 'package.json'))
const pure = (n) => n && (n.type === 'Identifier' || n.type === 'ThisExpression' || (n.type === 'Literal' && !n.regex))
const coin = (p) => randomBytes(1)[0] < p * 256
const pick = (a) => a[randomBytes(1)[0] % a.length]

function walk(n, f) {
  if (!n || typeof n !== 'object') return
  if (Array.isArray(n)) return n.forEach((x) => walk(x, f))
  if (typeof n.type === 'string') f(n)
  for (const k in n) if (k !== 'type' && k !== 'start' && k !== 'end' && n[k] && typeof n[k] === 'object') walk(n[k], f)
}

function apply(code, edits) {
  let out = code
  for (const [s, e, t] of edits.sort((a, b) => b[0] - a[0])) out = out.slice(0, s) + t + out.slice(e)
  return out
}

/** 返回 { code, n: 改写处数 } */
export function equivalentTransform(code, { module = false, ratio = 0.5 } = {}) {
  const acorn = req('acorn')
  const parse = (c) => acorn.parse(c, { ecmaVersion: 'latest', sourceType: module ? 'module' : 'script', allowHashBang: true })
  let ast
  try {
    ast = parse(code)
  } catch {
    return { code, n: 0 }
  }
  const src = (n) => code.slice(n.start, n.end)
  const flip = { '<': '>', '<=': '>=', '>': '<', '>=': '<=' }
  const neg = { '===': '!==', '!==': '===', '==': '!=', '!=': '==' }
  // 第一遍：操作数都是叶子的运算（彼此不会嵌套）
  const e1 = []
  walk(ast, (n) => {
    if (n.type === 'BinaryExpression' && pure(n.left) && pure(n.right) && coin(ratio)) {
      const a = src(n.left)
      const b = src(n.right)
      const o = n.operator
      // 每处在多种严格等价的写法里随机挑一种（全部改写时两次产物也不同）
      const forms = {
        '^': [`((${a} | ${b}) - (${a} & ${b}))`, `((${a} & ~${b}) | (~${a} & ${b}))`, `(~(~${a} ^ ${b}))`, `((${b} | ${a}) - (${b} & ${a}))`],
        '|': [`((${a} ^ ${b}) + (${a} & ${b}))`, `(~(~${a} & ~${b}))`, `((${b} ^ ${a}) + (${b} & ${a}))`],
        '&': [`((${a} | ${b}) - (${a} ^ ${b}))`, `(~(~${a} | ~${b}))`, `((${b} | ${a}) - (${b} ^ ${a}))`]
      }[o]
      if (forms) e1.push([n.start, n.end, pick(forms)])
      else if (flip[o]) e1.push([n.start, n.end, `(${b} ${flip[o]} ${a})`]) // 比较不能按真假取反（NaN 时不等价），只换向
      else if (neg[o]) e1.push([n.start, n.end, pick([`!(${a} ${neg[o]} ${b})`, `(${b} ${o} ${a})`, `!(${b} ${neg[o]} ${a})`])])
    } else if (n.type === 'UnaryExpression' && n.operator === '!' && pure(n.argument) && coin(ratio)) e1.push([n.start, n.end, pick([`(${src(n.argument)} ? false : true)`, `(${src(n.argument)} ? !1 : !0)`, `(!${src(n.argument)} ? true : false)`])])
  })
  let out = apply(code, e1)
  // 第二遍：if / else 翻转（只取不相互嵌套的）
  let n2 = 0
  try {
    const a2 = parse(out)
    const e2 = []
    const taken = []
    walk(a2, (n) => {
      if (n.type !== 'IfStatement' || !n.alternate || n.alternate.type === 'IfStatement' || !coin(ratio)) return
      if (taken.some(([s, e]) => n.start >= s && n.end <= e)) return
      taken.push([n.start, n.end])
      const t = out.slice(n.test.start, n.test.end)
      const A = out.slice(n.consequent.start, n.consequent.end)
      const B = out.slice(n.alternate.start, n.alternate.end)
      e2.push([n.start, n.end, `if (!(${t})) ${B.trim().startsWith('{') ? B : `{ ${B} }`} else ${A.trim().startsWith('{') ? A : `{ ${A} }`}`])
    })
    n2 = e2.length
    out = apply(out, e2)
    parse(out)
  } catch {
    out = apply(code, e1)
    n2 = 0
  }
  return { code: out, n: e1.length + n2 }
}

/**
 * 加壳（只用于 H5 经典脚本）：整段代码加密，运行时解密后用间接 eval 在全局作用域执行。
 * 不适用（返回 null）：ES 模块、严格模式脚本（eval 里的 var 不再是全局）、顶层有 let / const / class（eval 里不与其他脚本共享）
 */
export function shellScript(code) {
  const acorn = req('acorn')
  let ast
  try {
    ast = acorn.parse(code, { ecmaVersion: 'latest', sourceType: 'script' })
  } catch {
    return null
  }
  if (ast.body.some((s) => s.directive === 'use strict')) return null
  if (ast.body.some((s) => (s.type === 'VariableDeclaration' && s.kind !== 'var') || s.type === 'ClassDeclaration')) return null
  const key = [...randomBytes(16)]
  const raw = Buffer.from(code, 'utf8')
  let x = 0
  for (let i = 0; i < raw.length; i++) {
    x = (x * 131 + key[i % 16] + i) & 255
    raw[i] ^= x
  }
  return `(function(){var s=${JSON.stringify(raw.toString('base64'))},k=${JSON.stringify(key)},A='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/',o=[],q=0,b=0,i,v,x=0,n=0;for(i=0;i<s.length;i++){v=A.indexOf(s.charAt(i));if(v<0)continue;q=(q<<6)|v;b+=6;if(b>=8){b-=8;x=(x*131+k[n%16]+n)&255;o.push(String.fromCharCode(((q>>b)&255)^x));n++;}}(0,eval)(decodeURIComponent(escape(o.join(''))));})();\n`
}
