// 鸿蒙无源码 SO 检测（BK-064）：鸿蒙 NDK 编译两个样本——干净（hidden + FORTIFY + RELRO/NOW + strip）与问题样本（明文 HTTP / 口令、危险函数、
//   可读导出、未剥离 + 调试信息、可执行栈），inspectSo 逐项判断；再打进 HAP 走安装包模式，报告里要出现这些检测项
// 用法：node test/harmony-so-check.mjs
import { execFileSync, spawnSync } from 'child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const N = '/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native'
if (!existsSync(join(N, 'llvm/bin/clang'))) {
  console.log('- 跳过（没有鸿蒙 NDK）')
  process.exit(0)
}
const { inspectSo } = await import('../platforms/harmony/package.mjs')
const W = mkdtempSync(join(tmpdir(), 'shield-hmso-'))
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const cc = (src, out, ...f) => execFileSync(join(N, 'llvm/bin/clang'), ['--target=aarch64-linux-ohos', `--sysroot=${join(N, 'sysroot')}`, '-shared', '-fPIC', ...f, join(HERE, 'fixtures/harmony-so', src), '-o', join(W, out)], { stdio: 'pipe' })
cc('good.c', 'libgood.so', '-O2', '-fvisibility=hidden', '-fstack-protector-strong', '-D_FORTIFY_SOURCE=2', '-Wl,-z,relro,-z,now', '-s')
cc('bad.c', 'libbad.so', '-O0', '-g', '-fno-stack-protector', '-Wl,-z,norelro,-z,lazy,-z,execstack')
const g = inspectSo(join(W, 'libgood.so'))
const b = inspectSo(join(W, 'libbad.so'))
const lv = (r, id) => r.find((x) => x.id === id)
console.log(g.map((x) => `  [干净] ${x.level} ${x.id} ${x.msg}`).join('\n'))
console.log(b.map((x) => `  [问题] ${x.level} ${x.id} ${x.msg}`).join('\n'))
check('干净样本：全部通过（编译选项齐全、FORTIFY、已剥离、只导出入口、无危险函数 / 明文）', g.every((x) => x.level === 'ok') && lv(g, 'so-fortify') && lv(g, 'so-strip'))
check('问题样本：缺 RELRO / BIND_NOW / 栈保护、可执行栈', /RELRO/.test(lv(b, 'so')?.msg) && /BIND_NOW/.test(lv(b, 'so').msg) && /栈保护/.test(lv(b, 'so').msg) && /RWE/.test(lv(b, 'so').msg))
check('问题样本：带调试信息', lv(b, 'so-debug')?.level === 'warn')
check('问题样本：导出大量可读业务函数名', lv(b, 'so-exports')?.level === 'warn')
check('问题样本：危险函数 strcpy / strcat / sprintf / system', ['strcpy', 'strcat', 'sprintf', 'system'].every((n) => lv(b, 'so-danger')?.msg.includes(n)))
check('问题样本：明文 HTTP 地址与硬编码口令（error）', lv(b, 'so-http')?.level === 'error' && lv(b, 'so-secret')?.level === 'error')
check('问题样本：未用 FORTIFY', lv(b, 'so-fortify')?.level === 'warn')
// 打进 HAP，走安装包模式
const H = join(W, 'hap')
mkdirSync(join(H, 'libs', 'arm64-v8a'), { recursive: true })
writeFileSync(join(H, 'module.json'), JSON.stringify({ app: { bundleName: 'com.example.sotest', versionName: '1.0.0', buildMode: 'release' }, module: { name: 'entry', type: 'entry', mainElement: 'EntryAbility', abilities: [] } }))
execFileSync('cp', [join(W, 'libbad.so'), join(H, 'libs', 'arm64-v8a', 'libbad.so')])
execFileSync('zip', ['-qr', join(W, 'sotest.hap'), '.'], { cwd: H })
const r = spawnSync(process.execPath, [join(HERE, '..', 'shield.mjs'), 'harden', join(W, 'sotest.hap'), '--target', 'harmony'], { encoding: 'utf8', env: { ...process.env, SHIELD_BUILDS_DIR: join(W, 'builds'), NO_COLOR: '1' } })
const o = r.stdout + r.stderr
check('安装包模式：HAP 里的 SO 逐项检测并写入结果', /libbad\.so：缺少/.test(o) && /libbad\.so：调用了危险函数/.test(o) && /libbad\.so：明文 HTTP/.test(o), o.split('\n').filter((l) => /libbad/.test(l)).length + ' 条')
rmSync(W, { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
