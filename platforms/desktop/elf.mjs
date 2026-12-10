// 桌面端原生程序加固：Linux ELF（可执行程序 / 共享库，x86_64 / arm64），复用 core/elf 的加壳与虚拟化
//   · 代码段 .text 与常量段 .rodata 加密，注入加载桩：可执行程序改入口点（跳板保留启动寄存器），共享库加 DT_INIT
//   · 加载桩：反调试（TracerPid）、解密、代码完整性（解密后哈希与加固时一致，文件被改即终止）
//   · arm64 / x86_64：可选函数虚拟化（desktop.native.vmp.include = 函数名通配）
//   · 产物落盘前做静态复检：按产物自带参数还原，必须与原文件逐字节一致
import { readFileSync, writeFileSync, statSync, chmodSync } from 'fs'
import { basename, resolve } from 'path'
import { createHash, randomBytes } from 'crypto'
import { log } from '../../core/util.mjs'
import { writeReport } from '../../core/report.mjs'
import { saveBuild } from '../../core/build-record.mjs'
import { packSo, unpackForVerify } from '../../core/elf/sopack.mjs'

const glob = (p) => new RegExp('^' + String(p).replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$')

export async function hardenElf(input, policy, opts = {}) {
  const t0 = Date.now()
  const P = policy.desktop?.native || {}
  input = resolve(input)
  const out = resolve(opts.out || input + '-shield')
  const buildId = `${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${randomBytes(4).toString('hex')}`
  const findings = []
  const add = (level, id, msg) => findings.push({ level, id, msg })
  log.step(`Linux ELF 加固 ${basename(input)}  build=${buildId}`)
  const src = readFileSync(input)
  if (src[4] !== 2) throw new Error('只支持 64 位 ELF（x86_64 / arm64）')
  const pats = (P.vmp?.include || []).map(glob)
  const r = packSo(src, null, { desktop: true, antiDebug: P.antiDebug !== false, integrity: P.integrity !== false, vmp: pats.length ? (fn) => pats.some((g) => g.test(fn)) : null, vmpMax: P.vmp?.maxFunctions })
  if (r.skip) throw new Error(`无法加固：${r.skip}${/PT_NOTE/.test(r.skip) ? '（加载桩要占用 PT_NOTE 段；zig、部分 musl 工具链默认不生成，请加 -Wl,--build-id 重新链接）' : ''}`)
  // 静态复检：按产物参数还原加密区段，必须与原文件一致；明文不能残留
  const u = unpackForVerify(r.buf)
  const orig = (vaddr, size) => {
    const ph = []
    const phoff = Number(src.readBigUInt64LE(32))
    const n = src.readUInt16LE(56)
    for (let i = 0; i < n; i++) {
      const o = phoff + i * 56
      if (src.readUInt32LE(o) === 1) ph.push({ off: Number(src.readBigUInt64LE(o + 8)), va: Number(src.readBigUInt64LE(o + 16)), fs: Number(src.readBigUInt64LE(o + 32)) })
    }
    const p = ph.find((x) => vaddr >= x.va && vaddr < x.va + x.fs)
    return src.subarray(vaddr - p.va + p.off, vaddr - p.va + p.off + size)
  }
  const vmPatched = !!r.vm?.funcs.length
  const same = u.ranges.every((x, i) => (i === 0 && vmPatched) || orig(x.vaddr, x.size).equals(x.plain))
  const hashOk = createHash('sha256').update(u.ranges[0].plain).digest('hex') === u.textHash
  add(same && hashOk ? 'ok' : 'error', 'verify', same && hashOk ? '静态复检：按产物参数还原的代码 / 常量与原文件逐字节一致，完整性哈希正确' : '静态复检失败：还原结果与原文件不一致')
  add('ok', 'pack', `代码加壳：${r.ranges.map((x) => `${x.n}（${(x.size / 1024).toFixed(1)} KB）`).join('、')} 已加密；${r.exec ? '入口点改到加载桩（保留启动寄存器后跳回原入口）' : '共享库以 DT_INIT 最先解密'}`)
  if (P.antiDebug !== false) add('ok', 'antidebug', '反调试：启动时检查 TracerPid，被 gdb / strace 等附加即终止')
  if (P.integrity !== false) add('ok', 'integrity', '完整性：解密后代码哈希与加固时比对，文件被改 / 打补丁即终止')
  if (vmPatched) add('ok', 'vmp', `函数虚拟化（${r.abi === 'x86_64' ? 'x86_64' : 'arm64'}）：${r.vm.funcs.length} 个函数（${r.vm.insns} 条指令）转成随机编码的虚拟指令`)
  for (const x of (r.vm?.skipped || []).slice(0, 8)) add('warn', 'vmp', `未虚拟化 ${x}`)
  if (pats.length && !['arm64-v8a', 'x86_64'].includes(r.abi)) add('warn', 'vmp', '函数虚拟化只支持 arm64 / x86_64，本文件未虚拟化')
  const errors = findings.filter((x) => x.level === 'error').length
  if (!errors) {
    writeFileSync(out, r.buf)
    try {
      chmodSync(out, statSync(input).mode)
    } catch {}
  }
  const rec = { buildId, platform: 'desktop-elf', createdAt: new Date().toISOString(), app: { name: basename(input), version: '' }, output: out, expect: {}, secrets: {}, platforms: {} }
  saveBuild(rec)
  for (const x of findings) log[x.level === 'error' ? 'bad' : x.level === 'warn' ? 'warn' : 'ok'](x.msg)
  log.info(`报告：${writeReport({ kind: 'desktop-elf', version: '1.0.0', buildId, createdAt: rec.createdAt, target: basename(input), ok: !errors, errors, warns: findings.filter((x) => x.level === 'warn').length, ms: Date.now() - t0, sizeDelta: r.buf.length - src.length, findings })}`)
  if (errors) throw new Error('ELF 加固复检失败，未输出')
  log.ok(`输出 ${out}（${r.abi === 'arm64-v8a' ? 'arm64' : r.abi}，${(src.length / 1024).toFixed(0)} KB → ${(r.buf.length / 1024).toFixed(0)} KB）`)
  return rec
}
