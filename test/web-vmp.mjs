// H5 JS 代码虚拟化（JSVMP，BK-070）语义回归：原版与虚拟化版在各自的沙箱里运行，逐项比对结果
//   1. 语法特性集（test/fixtures/web-vmp/features.js）：全部函数虚拟化
//   2. lodash 全库（约 1.7 万行 ES5）：全部函数虚拟化后跑一批 API 调用
//   3. esprima 全库（JS 解析器）：全部函数虚拟化后解析多段源码，比对语法树
//   4. 多态（两次加固产物不同）；运行时不用 eval / new Function（小程序可用）
// 用法：node test/web-vmp.mjs
import vm from 'vm'
import { readFileSync } from 'fs'
import { createRequire } from 'module'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'
import { virtualizeJs } from '../platforms/web/jsvmp.mjs'
import { equivalentTransform } from '../platforms/web/equiv.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const { PROJECT_ROOT: ROOT } = await import('../core/util.mjs') // 开发仓库（上两级的工程）与独立 / 开源目录结构都适用
const req = createRequire(join(ROOT, 'package.json'))
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const ser = (v) => {
  const seen = new WeakSet()
  return JSON.stringify(v, (k, x) => {
    if (typeof x === 'bigint') return 'BIGINT:' + x
    if (typeof x === 'function') return 'FN:' + x.name + '/' + x.length
    if (x === undefined) return 'UNDEF'
    if (typeof x === 'number' && !Number.isFinite(x)) return 'NUM:' + x
    if (x && typeof x === 'object') {
      if (seen.has(x)) return 'CYCLE'
      seen.add(x)
      if (x instanceof Error) return 'ERR:' + x.name
      if (x instanceof RegExp) return 'RE:' + x
      if (x instanceof Map) return { MAP: [...x] }
      if (x instanceof Set) return { SET: [...x] }
    }
    return x
  })
}
const sandbox = () => vm.createContext({ console: { log() {} }, setTimeout, clearTimeout })
const runIn = (code, after) => {
  const ctx = sandbox()
  vm.runInContext(code, ctx, { timeout: 60000 })
  return vm.runInContext(after, ctx, { timeout: 60000 })
}

// 1. 语法特性集
{
  const src = readFileSync(join(HERE, 'fixtures', 'web-vmp', 'features.js'), 'utf8')
  const r = virtualizeJs(src, { all: true })
  const names = Object.keys(runIn(src, 'T'))
  const call = (code) => runIn(code, `(function(){ var o = {}; Object.keys(T).forEach(function (k) { try { o[k] = T[k](); } catch (e) { o[k] = 'THROW:' + e.name + ':' + e.message; } }); return o; })()`)
  const a = call(src)
  const b = call(r.code)
  const bad = names.filter((k) => ser(a[k]) !== ser(b[k]))
  check(`语法特性集：${r.protos} 个函数虚拟化（含嵌套）、${r.skipped.length} 个含不支持结构保持原样，${names.length} 组结果逐项一致`, !bad.length && r.funcs.length >= 15, bad.map((k) => `${k}: ${ser(a[k])} ≠ ${ser(b[k])}`).join(' | ').slice(0, 600))
  check('语法特性集：不支持的结构（生成器 / 循环闭包捕获 let / 解构）正确跳过', r.skipped.some((x) => /生成器/.test(x.reason)) && r.skipped.some((x) => /let/.test(x.reason)) && r.skipped.some((x) => /解构/.test(x.reason)), JSON.stringify(r.skipped).slice(0, 300))
}

// 2. lodash 全库（测试用的大样本，不在运行依赖里：找不到就跳过）
let lodashPath = null
try {
  lodashPath = req.resolve('lodash/lodash.js')
} catch {
  console.log('- 跳过 lodash 全库测试（没有安装 lodash：npm i -D lodash）')
}
if (lodashPath) {
  const src = readFileSync(lodashPath, 'utf8')
  const t0 = Date.now()
  const r = virtualizeJs(src, { all: true })
  const ms = Date.now() - t0
  const calls = `(function (_) { var out = [];
    out.push(_.chunk([1,2,3,4,5], 2), _.compact([0,1,false,2,'',3]), _.difference([2,1],[2,3]), _.flattenDeep([1,[2,[3,[4]],5]]), _.uniq([2,1,2,3,1]), _.zip(['a','b'],[1,2],[true,false]));
    out.push(_.groupBy([6.1,4.2,6.3], Math.floor), _.keyBy([{id:'a',n:1},{id:'b',n:2}], 'id'), _.sortBy([{u:'fred',a:48},{u:'barney',a:36},{u:'fred',a:40}], ['u','a']), _.orderBy([{a:2},{a:1},{a:3}], ['a'], ['desc']));
    out.push(_.map({a:4,b:8}, function(n){ return n*n; }), _.filter([1,2,3,4], function(n){ return n % 2; }), _.reduce([1,2,3], function(s,n){ return s+n; }, 0), _.partition([1,2,3,4], function(n){ return n > 2; }));
    out.push(_.get({a:[{b:{c:3}}]}, 'a[0].b.c'), _.set({}, 'x.y[1].z', 5), _.has({a:{b:2}}, 'a.b'), _.pick({a:1,b:2,c:3}, ['a','c']), _.omit({a:1,b:2,c:3}, ['b']), _.merge({a:[{b:2}]}, {a:[{c:3}]}));
    out.push(_.cloneDeep({a:[1,{b:new Date(0)}], c:/x/g}), _.isEqual({a:[1,2,{b:3}]}, {a:[1,2,{b:3}]}), _.isEqual([1,2],[1,3]), _.isPlainObject({}), _.isPlainObject([]), _.isEmpty({}), _.isEmpty([1]));
    out.push(_.camelCase('Foo Bar_baz-qux'), _.kebabCase('fooBarBaz'), _.snakeCase('Foo Bar'), _.startCase('--foo-bar--'), _.capitalize('FRED'), _.padStart('5', 3, '0'), _.truncate('hi-diddly-ho there, neighborino', {length: 24, separator: ' '}), _.escape('<a href="x">&</a>'), _.unescape('&lt;b&gt;'), _.words('fred, barney, & pebbles'));
    out.push(_.template('hello <%= user %>! <% _.forEach(list, function(x){ %><li><%- x %></li><% }); %>')({user:'fred', list:['<a>','b']}));
    out.push(_.range(0, 20, 5), _.sum([4,2,8,6]), _.mean([4,2,8,6]), _.max([4,2,8,6]), _.round(4.006, 2), _.clamp(10,-5,5), _.inRange(3,2,4), _.random === undefined);
    out.push(_.debounce !== undefined, _.memoize(function(n){ return n * 2; })(21), _.once(function(){ return Math.PI; })(), _.curry(function(a,b,c){ return [a,b,c]; })(1)(2)(3), _.partial(function(a,b){ return a+'-'+b; }, 'x')('y'), _.flow([function(n){ return n+1; }, function(n){ return n*3; }])(2));
    out.push(_.chain([4,1,3,2]).sortBy().map(function(n){ return n*10; }).take(3).value(), _([1,2,3]).reverse().value(), _.times(4, String), _.toPairs({a:1,b:2}), _.invert({a:'x',b:'y'}), _.mapValues({a:{n:1},b:{n:2}}, 'n'));
    out.push(_.intersectionBy([2.1,1.2],[2.3,3.4], Math.floor), _.unionWith([{x:1}],[{x:1},{x:2}], _.isEqual), _.xor([2,1],[2,3]), _.countBy(['one','two','three'], 'length'), _.sampleSize === undefined, _.toPath('a[0].b.c'), _.defaultsDeep({a:{b:2}}, {a:{b:1,c:3}}));
    try { _.template('<%= missing %>')({}); } catch (e) { out.push('ERR:' + e.name); }
    return out; })(_)`
  const a = runIn(src, calls)
  const b = runIn(r.code, calls)
  const diff = a.findIndex((x, i) => ser(x) !== ser(b[i]))
  check(`lodash 全库：${r.protos} 个函数虚拟化（含嵌套；${r.skipped.length} 个含不支持结构保持原样，编译 ${ms} ms），${a.length} 个 API 调用结果一致`, diff < 0 && a.length === b.length && r.protos > 500, diff >= 0 ? `第 ${diff} 项：${ser(a[diff]).slice(0, 200)} ≠ ${ser(b[diff]).slice(0, 200)}` : '')
}

// 3. esprima 全库（测试用的大样本：找不到就跳过）
let esprimaPath = null
try {
  esprimaPath = req.resolve('esprima/dist/esprima.js')
} catch {
  console.log('- 跳过 esprima 全库测试（没有安装 esprima：npm i -D esprima）')
}
if (esprimaPath) {
  const src = readFileSync(esprimaPath, 'utf8')
  const r = virtualizeJs(src, { all: true })
  const inputs = [readFileSync(join(HERE, 'fixtures', 'web-vmp', 'features.js'), 'utf8'), 'var a = 1 + 2 * (3 - x); if (a) { for (var i in o) f(i, ...rest); } else label: while (1) break label;', 'class A extends B { static *g() { yield* super.m(); } async f() { await 1; } }', 'const {a, b: [c, ...d] = []} = obj; x => ({ ...y, [z]: `t${w}` })']
  const prog = `(function () { return ${JSON.stringify(inputs)}.map(function (s) { try { return JSON.stringify(esprima.parseScript(s, { range: true, tokens: true })); } catch (e) { return 'ERR:' + e.message; } }); })()`
  const shim = 'var module = undefined, exports = undefined, define = undefined; var self = this, window = this;'
  const a = runIn(shim + src, prog)
  const b = runIn(shim + r.code, prog)
  check(`esprima 全库：${r.protos} 个函数虚拟化（含嵌套；${r.skipped.length} 个跳过），解析 ${inputs.length} 段源码的语法树逐字一致`, a.every((x, i) => x === b[i]) && r.protos > 100 && a.filter((x) => !x.startsWith('ERR')).length >= 2, a.map((x, i) => (x === b[i] ? 'ok' : `#${i} 不同`)).join(' '))
}

// 4. 多态与小程序约束
{
  const src = readFileSync(join(HERE, 'fixtures', 'web-vmp', 'features.js'), 'utf8')
  const x = virtualizeJs(src, { all: true }).code
  const y = virtualizeJs(src, { all: true }).code
  check('多态：同一文件两次虚拟化产物不同（随机操作码编号与密钥）', x !== y)
  const rt = x.slice(0, x.indexOf('var T = {}'))
  check('解释器不用 eval / new Function（微信小程序可用），不含 ES2015+ 语法', !/\beval\s*\(|new Function|Function\s*\(/.test(rt.replace(/Function\.prototype/g, '')) && !/=>|`|\*\*|\.\.\./.test(rt), '')
  // 原版函数体不再出现在产物里
  check('被虚拟化函数的源码不再以明文出现', !x.includes('fib(n - 1) + fib(n - 2)') && !x.includes("r += 'two'"))
}

// 5. 指令等效转换（全部可改写处都改写）：特性集与 lodash 结果一致；与虚拟化叠加
{
  const src = readFileSync(join(HERE, 'fixtures', 'web-vmp', 'features.js'), 'utf8')
  const call = (code) => runIn(code, `(function(){ var o = {}; Object.keys(T).forEach(function (k) { try { o[k] = T[k](); } catch (e) { o[k] = 'THROW:' + e.name; } }); return o; })()`)
  const r = equivalentTransform(src, { ratio: 1 })
  const both = equivalentTransform(virtualizeJs(src, { all: true }).code, { ratio: 1 })
  const a = call(src)
  const b = call(r.code)
  const c = call(both.code)
  const bad = Object.keys(a).filter((k) => ser(a[k]) !== ser(b[k]) || ser(a[k]) !== ser(c[k]))
  check(`指令等效转换：特性集 ${r.n} 处改写（叠加虚拟化后再改写 ${both.n} 处），结果逐项一致`, !bad.length && r.n > 10, bad.map((k) => `${k}: ${ser(a[k])} ≠ ${ser(b[k])} / ${ser(c[k])}`).join(' | ').slice(0, 400))
  if (lodashPath) {
    const lsrc = readFileSync(req.resolve('lodash/lodash.js'), 'utf8')
    const lr = equivalentTransform(lsrc, { ratio: 1 })
    const calls = `[_.chunk([1,2,3,4,5],2), _.sortBy([3,1,2]), _.isEqual({a:[1,{b:2}]},{a:[1,{b:2}]}), _.camelCase('Foo Bar'), _.template('<%= a %>!')({a:1}), _.cloneDeep({x:[1,2]}), _.uniq([1,1,2]), _.get({a:{b:[5]}},'a.b[0]'), _.range(10).filter(function(n){return n % 3;}), _.merge({a:{b:1}},{a:{c:2}}), _.debounce !== undefined, _.toNumber('0x1f'), _.clamp(-3, 0, 5), _.padEnd('x', 4, '-')]`
    const x = runIn(lsrc, calls)
    const y = runIn(lr.code, calls)
    check(`指令等效转换：lodash 全库 ${lr.n} 处改写，API 结果一致`, ser(x) === ser(y) && lr.n > 500, ser(y).slice(0, 200))
  }
  check('指令等效转换：多态（两次改写结果不同）', equivalentTransform(src).code !== equivalentTransform(src).code)
}

console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
