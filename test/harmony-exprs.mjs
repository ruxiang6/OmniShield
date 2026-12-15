// 鸿蒙 ArkTS 变换的语义一致性（不需要设备，几秒跑完）：
//   1. 加减乘 / 位运算改写的每一种形式，在 ±0、NaN、±Infinity、极值、小数、超 32 位整数的全组合上与原运算 Object.is 一致
//   2. 样例程序（数值陷阱、字符串拼接、遮蔽、-0、中文 / emoji / 控制字符字符串）经全部变换随机加固 N 次，运行输出与原版逐字一致；
//      覆盖字符串加密的全部算法组合（xorshift / 线性同余 / mulberry × 异或 / 加）
// 用法：node test/harmony-exprs.mjs [次数，默认 60]
import { readFileSync } from 'fs'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const { transformArkTS, arkts } = await import(join(HERE, '..', 'platforms', 'harmony', 'transform.mjs'))
const ts = arkts()
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))

const vals = [0, -0, 1, -1, 2.5, -2.5, 0.1, 0.2, 1e308, -1e308, 5e-324, -5e-324, Infinity, -Infinity, NaN, 3, 7, 2 ** 53, -(2 ** 53), 1 / 3, 255, -256, 0x7fffffff, -0x80000000, 0xffffffff, 2 ** 32 + 5]
const forms = {
  '+': [(a, b) => a - -b, (a, b) => -(-a) - -b, (a, b) => a - -(-(-b))],
  '-': [(a, b) => a + -b, (a, b) => -(-a) + -b, (a, b) => a + -(-(-b))],
  '*': [(a, b) => -(a * -b), (a, b) => -(-a * b), (a, b) => -a * -b],
  '^': [(a, b) => (a | b) - (a & b)],
  '|': [(a, b) => (a ^ b) + (a & b)],
  '&': [(a, b) => (a | b) - (a ^ b)]
}
const ref = { '+': (a, b) => a + b, '-': (a, b) => a - b, '*': (a, b) => a * b, '^': (a, b) => a ^ b, '|': (a, b) => a | b, '&': (a, b) => a & b }
for (const [op, fs] of Object.entries(forms)) {
  let bad = 0
  for (const f of fs) for (const a of vals) for (const b of vals) if (!Object.is(f(a, b), ref[op](a, b))) bad++
  check(`改写形式 ${op}（${fs.length} 种）在 ${vals.length ** 2} 组特殊值上与原运算完全一致（含 ±0）`, bad === 0, bad ? `${bad} 处不一致` : '')
}

const src = readFileSync(join(HERE, 'fixtures', 'harmony-exprs', 'sample.ts'), 'utf8')
const run = (code) => {
  const js = ts.transpile(code, { target: ts.ScriptTarget.ES2020 })
  const logs = []
  new Function('console', js)({ log: (x) => logs.push(x) })
  return logs.join('\n')
}
const want = run(src)
const N = +(process.argv[2] || 60)
let bad = 0
let leak = 0
const algos = new Set()
for (let i = 0; i < N; i++) {
  const r = transformArkTS(src, 'sample.ts', { strings: new Set(), noCff: new Set(), noAll: new Set() }, { strings: true, cff: true, op: true, rename: true, numbers: true, expressions: true, weave: 0, minRun: 2 })
  algos.add((/x \^= x << 13/.test(r.code) ? 'xorshift' : /1664525/.test(r.code) ? 'lcg' : 'mulberry') + (/\+ k\) & 0xffff/.test(r.code) ? '+加' : '+异或'))
  if (run(r.code) !== want) bad++
  if (/'中文字符串'|'shadow'/.test(r.code)) leak++
}
check(`全部变换随机加固 ${N} 次，运行输出与原版逐字一致`, bad === 0, bad ? `${bad} 次不一致` : '')
check('加固后代码里没有明文字符串', leak === 0)
check('覆盖字符串加密的全部 6 种算法组合', algos.size === 6, [...algos].sort().join('、'))
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
