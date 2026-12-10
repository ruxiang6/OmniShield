// 鸿蒙 HSP（共享包）加固实测（BK-064）：工程里 entry 依赖一个 HSP 模块，自检页调用 HSP 接口
//   原版：编译 HAP + 单独打 HSP → 一起安装运行 → 取自检结果
//   加固：shield harden（HSP 源码同样做字符串加密 / 控制流变换，导出接口名不变）→ 一起安装运行 → 逐项比对（diskcheck 除外）
//   另查：加固后 .hsp 里的字节码不再含 HSP 源码中的明文常量
// 用法：node test/harmony-hsp.mjs <工程目录（含 type=shared 模块与 SelfTest 页）> [HSP 中的明文常量]
import { execFileSync, spawnSync } from 'child_process'
import { cpSync, existsSync, readFileSync, readdirSync, rmSync, statSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SHIELD = join(HERE, '..')
const [proj, secret] = process.argv.slice(2)
const DEVECO = '/Applications/DevEco-Studio.app/Contents'
const HDC = join(DEVECO, 'sdk/default/openharmony/toolchains/hdc')
const target = (spawnSync(HDC, ['list', 'targets'], { encoding: 'utf8' }).stdout || '').split('\n').find((l) => l.trim() && !l.includes('Empty'))
if (!proj || !target) {
  console.error('用法：harmony-hsp.mjs <工程目录> [HSP 明文常量]，并连接鸿蒙设备 / 模拟器')
  process.exit(2)
}
let pass = 0
let fail = 0
const check = (n, c, d = '') => (c ? pass++ : fail++, console.log(`${c ? '✔' : '✖'} ${n}${d ? `  — ${d}` : ''}`))
const h = (...a) => spawnSync(HDC, ['-t', target.trim(), ...a], { encoding: 'utf8', maxBuffer: 64 << 20 }).stdout || ''
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
const env = { ...process.env, DEVECO_SDK_HOME: join(DEVECO, 'sdk'), NODE_HOME: join(DEVECO, 'tools', 'node'), PATH: `${join(DEVECO, 'tools', 'node', 'bin')}:${join(DEVECO, 'tools', 'ohpm', 'bin')}:${process.env.PATH}` }
const hvigor = (dir, ...task) => spawnSync(join(DEVECO, 'tools/node/bin/node'), [join(DEVECO, 'tools/hvigor/bin/hvigorw.js'), ...task, '-p', 'product=default', '-p', 'buildMode=release', '--no-daemon'], { cwd: dir, env, encoding: 'utf8', maxBuffer: 256 << 20 })
const find = (d, f, out = []) => {
  if (!existsSync(d)) return out
  for (const e of readdirSync(d)) {
    const p = join(d, e)
    if (statSync(p).isDirectory()) {
      if (!/oh_modules|\.hvigor/.test(e)) find(p, f, out)
    } else if (f(p)) out.push(p)
  }
  return out
}
const shared = (dir) =>
  readdirSync(dir).filter((m) => {
    const f = join(dir, m, 'src', 'main', 'module.json5')
    return existsSync(f) && /"type"\s*:\s*"shared"/.test(readFileSync(f, 'utf8'))
  })
const bundle = /"bundleName"\s*:\s*"([^"]+)"/.exec(readFileSync(join(proj, 'AppScope', 'app.json5'), 'utf8'))[1]
const pkgsOf = (dir) => find(dir, (p) => /\/outputs\//.test(p) && /\.(hsp|hap)$/.test(p)).sort((a, b) => (a.endsWith('.hsp') ? -1 : 1) - (b.endsWith('.hsp') ? -1 : 1))
const runSelftest = (dir) => {
  const pkgs = pkgsOf(dir)
  h('uninstall', bundle)
  const inst = pkgs.map((p) => /successfully/.test(h('install', p)))
  h('shell', `aa start -a EntryAbility -b ${bundle}`)
  sleep(10000)
  h('shell', 'uitest dumpLayout -p /data/local/tmp/hsp.json')
  let d = h('shell', 'cat /data/local/tmp/hsp.json')
  if (!/SELFTEST /.test(d) && /允许/.test(d)) {
    h('shell', 'uitest uiInput keyEvent Back')
    sleep(2000)
    h('shell', 'uitest dumpLayout -p /data/local/tmp/hsp.json')
    d = h('shell', 'cat /data/local/tmp/hsp.json')
  }
  h('uninstall', bundle)
  return { pkgs, inst, items: ((/SELFTEST ([^"]*)/.exec(d) || [])[1] || '').split(' ; ').filter(Boolean) }
}
const abcHas = (hsp, s) => {
  const t = join(tmpdir(), 'shield-hsp-x')
  rmSync(t, { recursive: true, force: true })
  execFileSync('unzip', ['-qo', hsp, '-d', t])
  const hit = find(t, (p) => p.endsWith('.abc')).some((p) => readFileSync(p).includes(Buffer.from(s)))
  rmSync(t, { recursive: true, force: true })
  return hit
}

const W = join(tmpdir(), 'shield-hsp-test')
rmSync(W, { recursive: true, force: true })
cpSync(proj, W, { recursive: true, filter: (s) => !/(^|\/)(build|\.hvigor|oh_modules)(\/|$)/.test(s.slice(proj.length)) })
spawnSync(join(DEVECO, 'tools/ohpm/bin/ohpm'), ['install', '--all'], { cwd: W, env, encoding: 'utf8' })
const mods = shared(W)
check('工程含 HSP 模块', mods.length > 0, mods.join(', '))
const b1 = hvigor(W, '--mode', 'module', 'assembleHap')
const b2 = mods.map((m) => hvigor(W, '--mode', 'module', '-p', `module=${m}@default`, 'assembleHsp'))
const okBuild = b1.status === 0 && b2.every((x) => x.status === 0) && pkgsOf(W).some((p) => p.endsWith('.hsp'))
check('原版：编译 HAP + 单独打包 HSP', okBuild, pkgsOf(W).map((p) => p.split('/').pop()).join(', '))
const a = okBuild ? runSelftest(W) : { items: [], inst: [] }
check('原版：HSP 与 HAP 一起安装、自检页调用 HSP 接口成功', a.inst.length && a.inst.every(Boolean) && a.items.some((x) => /^hsp=/.test(x)), a.items.find((x) => /^hsp=/.test(x)) || `项数 ${a.items.length}`)
const out = W + '-shield'
rmSync(out, { recursive: true, force: true })
const r = spawnSync(process.execPath, [join(SHIELD, 'shield.mjs'), 'harden', W, '--out', out], { encoding: 'utf8', maxBuffer: 64 << 20, env: { ...process.env, SHIELD_BUILDS_DIR: join(W + '-builds') } })
const hsps = pkgsOf(out).filter((p) => p.endsWith('.hsp'))
const hspSrc = mods.flatMap((m) => find(join(out, m, 'src'), (p) => p.endsWith('.ets')))
const srcPlain = secret ? hspSrc.some((p) => readFileSync(p, 'utf8').includes(secret)) : false
check('加固：编译通过并产出 .hsp；HSP 源码中的明文常量已加密', r.status === 0 && hsps.length > 0 && !srcPlain, `${hsps.map((p) => p.split('/').pop()).join(', ')}${secret ? (srcPlain ? '；源码仍含明文' : '；源码无明文') : ''}`)
if (secret && hsps.length) check('加固后 .hsp 字节码里没有明文常量（原版有）', abcHas(pkgsOf(W).find((p) => p.endsWith('.hsp')), secret) && !hsps.some((p) => abcHas(p, secret)))
const c = r.status === 0 ? runSelftest(out) : { items: [], inst: [] }
const diff = a.items.filter((x, i) => x !== c.items[i] && !/^diskcheck=/.test(x))
check(`加固版：一起安装运行，${a.items.length} 项自检与原版一致（含 HSP 调用；diskcheck 除外）`, c.inst.length && c.inst.every(Boolean) && a.items.length > 0 && c.items.length === a.items.length && diff.length === 0, diff.length ? `不同：${diff.slice(0, 3).join(' | ')} → ${c.items.filter((x, i) => x !== a.items[i]).slice(0, 3).join(' | ')}` : (c.items.find((x) => /^hsp=/.test(x)) || ''))
rmSync(W, { recursive: true, force: true })
rmSync(out, { recursive: true, force: true })
rmSync(W + '-builds', { recursive: true, force: true })
console.log(`\n${fail ? '✖' : '✔'} ${pass} 项通过，${fail} 项失败`)
process.exit(fail ? 1 : 0)
