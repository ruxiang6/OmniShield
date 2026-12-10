// 编译器级混淆回归（BK-041 / 046 / 047 / 048）：bin/omni-clang（苹果 clang，只改 IR、不需要自建 LLVM）
//   1. 小样例（循环 / switch / 位运算）混淆 10 次（每次随机），结果都与原版一致；反汇编：指令数增加、间接跳转出现
//   2. 真实工程：Lua 5.4 全部源码经 omni-clang 编译（四项全开），运行测试脚本输出与原版一致
// 用法：node test/llvm-obf.mjs [Lua 源码目录，默认 /tmp/x64corpus/src/lua-5.4.7（没有则跳过第 2 项）]
import { execFileSync, spawnSync } from 'child_process'
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const CC = join(HERE, '..', 'bin', 'omni-clang')
const W = mkdtempSync(join(tmpdir(), 'shield-llvmobf-'))
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const sh = (cmd, args, env = {}) => spawnSync(cmd, args, { encoding: 'utf8', maxBuffer: 512 << 20, env: { ...process.env, ...env } })
const count = (bin, re) => (sh('objdump', ['-d', '--no-show-raw-insn', bin]).stdout.match(re) || []).length

// 1. 小样例
writeFileSync(join(W, 's.c'), `#include <stdio.h>
static int tab[16];
__attribute__((noinline)) unsigned mix(unsigned a, unsigned b) { unsigned r = 0; for (unsigned i = 0; i < b; i++) { r += (a ^ i) - (b & i); r |= i << 3; if (r & 1) r ^= 0x5bd1e995; else r = r * 31 + i; } return r; }
__attribute__((noinline)) int sw(int k) { switch (k % 5) { case 0: return 10; case 1: return tab[k & 15] + 1; case 2: return k * 3; default: return -k; } }
int main(void) { for (int i = 0; i < 16; i++) tab[i] = i * i; unsigned s = 0; for (int i = 0; i < 1000; i++) s = s * 7 + mix(i, i % 37) + sw(i); printf("%u\\n", s); return 0; }
`)
execFileSync('clang', ['-O2', join(W, 's.c'), '-o', join(W, 's')])
const want = sh(join(W, 's'), []).stdout
let ok = 0
for (let i = 0; i < 10; i++) {
  const c = sh(CC, ['-O2', '-c', join(W, 's.c'), '-o', join(W, 'so.o')], { OMNI_OBF_RATIO: '1' })
  if (c.status) continue
  execFileSync('clang', [join(W, 'so.o'), '-o', join(W, 'so')])
  if (spawnSync(join(W, 'so'), { encoding: 'utf8', timeout: 5000 }).stdout === want) ok++
}
const fnLen = (bin) => {
  const lines = sh('objdump', ['-d', '--no-show-raw-insn', bin]).stdout.split('\n')
  const i = lines.findIndex((l) => /<_mix>:$/.test(l))
  let n = 0
  for (let k = i + 1; i >= 0 && k < lines.length && lines[k].trim(); k++) n++
  return n
}
check(`小样例：混淆 10 次（随机）结果全部与原版一致`, ok === 10, `${ok}/10`)
check('小样例：反汇编可见混淆（mix 指令数明显增加）', fnLen(join(W, 'so')) > fnLen(join(W, 's')) * 1.5, `mix ${fnLen(join(W, 's'))} → ${fnLen(join(W, 'so'))} 行，间接跳转 ${count(join(W, 's'), /\sbr\s+x\d+/g)} → ${count(join(W, 'so'), /\sbr\s+x\d+/g)}`)
const only = (p) => {
  const c = sh(CC, ['-O2', '-c', join(W, 's.c'), '-o', join(W, 'sp.o')], { OMNI_OBF: p, OMNI_OBF_RATIO: '1' })
  if (c.status) return false
  execFileSync('clang', [join(W, 'sp.o'), '-o', join(W, 'sp')])
  return spawnSync(join(W, 'sp'), { encoding: 'utf8', timeout: 5000 }).stdout === want
}
check('四项单独开启（指令替换 / 基本块分裂 / 虚假控制流 / 间接跳转）结果都一致', ['sub', 'split', 'bcf', 'ind'].every(only))

// 2. Lua
const LUA = process.argv[2] || '/tmp/x64corpus/src/lua-5.4.7'
if (existsSync(join(LUA, 'src', 'lapi.c'))) {
  const srcs = readdirSync(join(LUA, 'src')).filter((f) => f.endsWith('.c') && f !== 'luac.c').map((f) => join(LUA, 'src', f))
  execFileSync('clang', ['-O2', '-DLUA_USE_POSIX', ...srcs, '-o', join(W, 'lua')])
  const script = join(W, 't.lua')
  writeFileSync(script, `local t = {} for i = 1, 2000 do t[i] = (i * 7919) % 211 end table.sort(t)
local s = 0 for i, v in ipairs(t) do s = (s * 31 + v * i) % 1000000007 end
local function fib(n) return n < 2 and n or fib(n - 1) + fib(n - 2) end
local str = ('The quick brown fox'):upper():gsub('O', '0')
print(s, fib(20), str, string.format('%.6f %x %q', math.pi, 255, 'a\\nb'), #('x'):rep(1000), math.floor(-3.5), 7 // 2, 2 ^ 10, pcall(error, 'boom'))
local co = coroutine.wrap(function (a) local b = coroutine.yield(a + 1) return b * 2 end) print(co(1), co(21))`)
  const lw = sh(join(W, 'lua'), [script]).stdout
  mkdirp(join(W, 'lo'))
  let bad = 0
  for (const f of srcs) if (sh(CC, ['-O2', '-DLUA_USE_POSIX', '-c', f, '-o', join(W, 'lo', f.split('/').pop().replace(/\.c$/, '.o'))]).status) bad++
  execFileSync('clang', [...readdirSync(join(W, 'lo')).map((f) => join(W, 'lo', f)), '-o', join(W, 'lua-obf')])
  const lg = spawnSync(join(W, 'lua-obf'), [script], { encoding: 'utf8', timeout: 30000 }).stdout
  check(`Lua 5.4 全部源码经 omni-clang（四项全开）编译，运行结果与原版一致，间接跳转明显增加`, bad === 0 && lg === lw && lw.length > 20 && count(join(W, 'lua-obf'), /\sbr\s+x\d+/g) > count(join(W, 'lua'), /\sbr\s+x\d+/g) * 2, `${bad} 个文件编译失败；间接跳转 ${count(join(W, 'lua'), /\sbr\s+x\d+/g)} → ${count(join(W, 'lua-obf'), /\sbr\s+x\d+/g)}`)
} else console.log('- 跳过 Lua（没有源码目录）')

function mkdirp(d) {
  execFileSync('mkdir', ['-p', d])
}
rmSync(W, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
