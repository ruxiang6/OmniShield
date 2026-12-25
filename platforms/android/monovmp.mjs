// Unity Mono 代码虚拟化（GM-024，android.unity.monoVmp）：Assembly-CSharp 里选中方法的 IL 翻译成本次随机编码的虚拟指令（加密存放），
//   方法体换成调用解释器的桩；解释器（C#）整体克隆进同一个程序集（类名随机），不新增 DLL、不改 Unity 的程序集清单。
//   改写工具与解释器是 C#（platforms/android/monovmp/，闭源目录），第一次使用时用本机 .NET SDK（8+）编译，按源码哈希缓存在 ~/.slb-shield/cache/monovmp/。
//   不支持而跳过的方法（构造函数、泛型、ref / out、异常过滤器、取数组元素 / 结构体地址、结构体实例方法等）在报告里列出原因。
import { spawnSync } from 'child_process'
import { createHash, randomBytes } from 'crypto'
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { homedir } from 'os'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const HERE = dirname(fileURLToPath(import.meta.url))
const SRC = join(HERE, 'monovmp')
const CECIL = join(HERE, '..', '..', 'vendor', 'mono.cecil-0.11.6')

/** 本机 dotnet（SDK 8+）：SHIELD_DOTNET、~/.dotnet/dotnet、PATH */
export function findDotnet() {
  const cands = [process.env.SHIELD_DOTNET, join(homedir(), '.dotnet', 'dotnet'), '/usr/local/share/dotnet/dotnet', '/usr/share/dotnet/dotnet', 'dotnet'].filter(Boolean)
  for (const c of cands) {
    const r = spawnSync(c, ['--list-sdks'], { encoding: 'utf8' })
    if (r.status === 0 && /^(\d+)\./m.test(r.stdout) && Math.max(...[...r.stdout.matchAll(/^(\d+)\./gm)].map((m) => +m[1])) >= 8) return c
  }
  return null
}

const FILES = ['tool/Program.cs', 'tool/monovmp.csproj', 'interp/SlbVm.cs', 'interp/interp.csproj']
const has = (f) => existsSync(join(SRC, f)) || existsSync(join(SRC, f) + '.sealed') // 发布引擎里源码加密成 .sealed
export const available = () => FILES.every(has)

/** 编译（按源码哈希缓存）：返回 { tool: monovmp.dll, interp: slbvm-interp.dll, dotnet } */
export async function buildMonoVmp(home = join(homedir(), '.slb-shield')) {
  if (!available()) throw new Error('Mono 代码虚拟化需要商业版（OmniShield 开源版不含）')
  const dotnet = findDotnet()
  if (!dotnet) throw new Error('Mono 代码虚拟化需要 .NET SDK 8 及以上（https://dotnet.microsoft.com/download，或设 SHIELD_DOTNET）')
  const { cText } = await import('../../core/sealed.mjs')
  const text = Object.fromEntries(FILES.map((f) => [f, cText(join(SRC, f))]))
  const h = createHash('sha256')
  for (const f of FILES) h.update(text[f])
  h.update(readFileSync(join(CECIL, 'Mono.Cecil.dll')))
  const dir = join(home, 'cache', 'monovmp', h.digest('hex').slice(0, 16))
  const tool = join(dir, 'out', 'tool', 'monovmp.dll')
  const interp = join(dir, 'out', 'interp', 'slbvm-interp.dll')
  if (existsSync(tool) && existsSync(interp)) return { tool, interp, dotnet }
  rmSync(dir, { recursive: true, force: true })
  mkdirSync(dir, { recursive: true })
  for (const f of FILES) {
    mkdirSync(dirname(join(dir, 'src', f)), { recursive: true })
    writeFileSync(join(dir, 'src', f), text[f], { mode: 0o600 })
  }
  const env = { ...process.env, DOTNET_CLI_TELEMETRY_OPTOUT: '1', DOTNET_NOLOGO: '1', DOTNET_ROOT: dirname(dotnet) === '.' ? process.env.DOTNET_ROOT : dirname(dotnet) }
  for (const [proj, out, extra] of [['interp/interp.csproj', 'out/interp', []], ['tool/monovmp.csproj', 'out/tool', [`-p:CecilDir=${CECIL}`]]]) {
    const r = spawnSync(dotnet, ['build', join(dir, 'src', proj), '-c', 'Release', '-o', join(dir, out), '--nologo', '-v', 'q', ...extra], { encoding: 'utf8', env, maxBuffer: 64 << 20 })
    if (r.status !== 0) throw new Error(`编译 Mono 代码虚拟化工具失败：${(r.stdout + r.stderr).split('\n').filter((l) => /error/i.test(l)).slice(0, 3).join(' | ')}`)
  }
  return { tool, interp, dotnet }
}

/**
 * 原地虚拟化一个程序集。opts = { include: [], auto: false, max: 300, search: [目录] }
 * 返回 { virtualized: [...], skipped: [...], blob, refs }
 */
export async function virtualizeAssembly(dll, opts = {}) {
  const b = await buildMonoVmp()
  const out = dll + '.slbvm'
  const rep = dll + '.slbvm.json'
  const args = [b.tool, '--in', dll, '--out', out, '--interp', b.interp, '--seed', randomBytes(8).toString('hex'), '--report', rep, '--max', String(opts.max || 300)]
  for (const s of opts.search || []) args.push('--search', s)
  if (opts.include?.length) args.push('--include', opts.include.join(','))
  if (opts.auto) args.push('--auto')
  const r = spawnSync(b.dotnet, args, { encoding: 'utf8', maxBuffer: 64 << 20, env: { ...process.env, DOTNET_ROOT: dirname(b.dotnet), DOTNET_CLI_TELEMETRY_OPTOUT: '1' } })
  if (r.status !== 0) throw new Error(`Mono 代码虚拟化失败：${(r.stderr || r.stdout).split('\n').slice(0, 3).join(' | ')}`)
  const res = JSON.parse(readFileSync(rep, 'utf8'))
  writeFileSync(dll, readFileSync(out))
  rmSync(out, { force: true })
  rmSync(rep, { force: true })
  return res
}
