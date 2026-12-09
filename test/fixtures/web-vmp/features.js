// JSVMP 语义自检：每个 T.xxx 返回一个可比较的值；原版与虚拟化版逐项比对
var T = {};
var gCounter = 0;
function bump(n) { gCounter += n; return gCounter; }
T.closure = function () {
  function make(start) { var c = start; return { inc: function (d) { c += d || 1; return c; }, get: function () { return c; } }; }
  var a = make(10), b = make(100);
  a.inc(); a.inc(5); b.inc(-1);
  return [a.get(), b.get(), bump(3), bump(4)];
};
T.recursion = function () {
  function fib(n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
  var fact = function f(n) { return n <= 1 ? 1 : n * f(n - 1); };
  return [fib(15), fact(10), fact.name, fib.length];
};
T.params = function () {
  function d(a, b = a * 2, ...rest) { return [a, b, rest.length, arguments.length, d.length]; }
  function args() { var s = 0; for (var i = 0; i < arguments.length; i++) s += arguments[i]; return [s, typeof arguments, Array.prototype.slice.call(arguments, 1)]; }
  return [d(1), d(1, 5, 7, 8), args(1, 2, 3, 4)];
};
T.thisBinding = function () {
  var o = { v: 7, get: function () { return this.v; }, arrow: function () { var f = () => this.v * 2; return f(); } };
  function Pt(x, y) { this.x = x; this.y = y; }
  Pt.prototype.len = function () { return Math.sqrt(this.x * this.x + this.y * this.y); };
  var p = new Pt(3, 4);
  function sloppy() { return this === undefined ? 'undef' : typeof this; }
  function strict() { 'use strict'; return this === undefined ? 'undef' : typeof this; }
  return [o.get(), o.arrow(), p.len(), p instanceof Pt, Object.getPrototypeOf(p) === Pt.prototype, sloppy(), strict(), sloppy.call(5), strict.call(5)];
};
T.ctorReturn = function () {
  function A() { this.a = 1; return { b: 2 }; }
  function B() { this.a = 1; return 3; }
  return [new A().b, new B().a, new A() instanceof A];
};
T.tryFinally = function () {
  var log = [];
  function f1() { try { log.push('t'); return 'try'; } finally { log.push('f'); } }
  function f2() { try { throw new Error('x'); } catch (e) { log.push('c:' + e.message); return 'catch'; } finally { log.push('f2'); } }
  function f3() { for (var i = 0; i < 5; i++) { try { if (i === 1) continue; if (i === 3) break; log.push('i' + i); } finally { log.push('fin' + i); } } return i; }
  function f4() { try { try { throw new TypeError('inner'); } finally { log.push('inner-fin'); } } catch (e) { return e.name + ':' + e.message; } }
  function f5() { try { return 1; } finally { log.push('override'); } }
  var r6; try { (function () { try { null.x; } catch (e) { throw new RangeError('re'); } })(); } catch (e) { r6 = e.name; }
  return [f1(), f2(), f3(), f4(), f5(), r6, log.join(',')];
};
T.switchCase = function () {
  function s(x) { var r = ''; switch (x) { case 1: r += 'one'; case 2: r += 'two'; break; case 'a': r += 'A'; break; default: r += 'def'; case 9: r += 'nine'; } return r; }
  return [s(1), s(2), s('a'), s(5), s(9)];
};
T.loops = function () {
  var o = { a: 1, b: 2, c: 3 }, keys = [];
  for (var k in o) { keys.push(k); if (k === 'a') delete o.b; }
  var arr = [], s = 0, n = 0;
  for (var v of [1, 2, 3]) arr.push(v * v);
  for (var ch of 'héllo') s += ch.charCodeAt(0);
  var m = new Map([['x', 1], ['y', 2]]);
  for (var e of m) arr.push(e[0] + e[1]);
  do { n++; } while (n < 5);
  var fns = []; for (var j = 0; j < 3; j++) fns.push(function () { return j; });
  return [keys, arr, s, n, fns.map(function (f) { return f(); })];
};
T.operators = function () {
  var a = 5, b = '5', c = null, d;
  var o = { x: { y: { z: 1 } }, f: function () { return 'called'; } };
  var r = [a == b, a === b, a != b, typeof c, typeof d, typeof undeclaredThing, c ?? 'dflt', d ?? 0, 0 ?? 1, o.x?.y?.z, o.q?.y, o.f?.(), o.g?.(), (c || 'or') + (a && 'and'),
    7 % 3, -7 % 3, 2 ** 10, 1 << 5, -16 >> 2, -16 >>> 28, 5 & 3, 5 | 3, 5 ^ 3, ~5, !0, void 0, 'x' in o, delete o.f, 'f' in o, [1, 2] + '', 1 + '2' - 1, +'3.5', -'2'];
  var big = 2n ** 64n + 1n;
  r.push(String(big), typeof big);
  return r;
};
T.assign = function () {
  var o = { n: 1, arr: [1, 2, 3] }, i = 0, s = 'a';
  o.n += 5; o.n *= 2; o.n -= 1; o.n **= 2; o.arr[i++] += 10; o.arr[++i] *= 3; s += 'b'; s += 1;
  var post = o.n++, pre = ++o.n, k = 'n';
  o[k] %= 7;
  var x, y, z; x = y = z = 4;
  var big = 10n; big++;
  return [o, post, pre, i, s, x + y + z, (1, 2, 3), String(big)];
};
T.literals = function () {
  var name = 'world', n = 42, key = 'dyn';
  var o = { a: 1, 'b-c': 2, 3: 'three', [key + 1]: 'computed', name, method(x) { return x + this.a; }, nested: { arr: [1, , 3] } };
  var tpl = `hello ${name} ${n * 2} ${{}} ${[1, 2]}`;
  var re = /a(b+)c/gi, m = 'xABBCx abc'.match(re);
  var spreadA = [0, ...[1, 2], ...'ab'], spreadO = { ...o.nested, extra: true };
  function sum() { var t = 0; for (var i = 0; i < arguments.length; i++) t += arguments[i]; return t; }
  return [o.method(5), Object.keys(o), tpl, m, re.lastIndex, spreadA, spreadO, sum(...[1, 2, 3], 4), 1 in o.nested.arr, o.nested.arr.length];
};
T.callbacks = function () {
  var arr = [5, 3, 9, 1];
  var sorted = arr.slice().sort(function (a, b) { return a - b; });
  var mapped = arr.map((x, i) => x * i);
  var red = arr.reduce((acc, x) => acc + x, 0);
  var filtered = arr.filter(function (x) { return x > this.min; }, { min: 3 });
  var json = JSON.stringify({ a: [1, { b: 2 }] }, function (k, v) { return typeof v === 'number' ? v * 10 : v; });
  return [sorted, mapped, red, filtered, json, [3, 1, 2].map(String)];
};
T.errors = function () {
  var out = [];
  try { undefinedFunction(); } catch (e) { out.push(e.name); }
  try { null.prop; } catch (e) { out.push(e.name); }
  try { (void 0)(); } catch (e) { out.push(e.name); }
  try { throw { custom: 1 }; } catch (e) { out.push(e.custom); }
  try { new (function () {})().missing(); } catch (e) { out.push(e.name); }
  return out;
};
T.unsupportedGen = function () {
  // 生成器：所在函数保持原样，结果仍须一致
  function* gen() { yield 1; yield 2; }
  return [...gen()];
};
T.unsupportedLoopLet = function () {
  var fns = []; for (let i = 0; i < 3; i++) fns.push(() => i);
  return fns.map(function (f) { return f(); });
};
T.unsupportedDestructure = function () {
  var { a, b } = { a: 1, b: 2 };
  return a + b;
};
T.globalsAndShadow = function () {
  var Math = { max: function () { return 'shadow'; } };
  function inner() { return [Math.max(1, 2), typeof JSON.parse, parseInt('0x10'), isNaN('x')]; }
  return inner();
};
T.hoisting = function () {
  var r = [typeof later, hoisted(), typeof v1];
  var v1 = 1;
  function hoisted() { return 'hoisted'; }
  var later = function () {};
  { let blockLet = 5; r.push(blockLet); }
  const c = 10; r.push(c);
  return r;
};
