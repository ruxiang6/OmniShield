// 公共：Mach-O arm64 函数虚拟化（macOS 原生程序与 iOS 安装包共用；与 ELF 同一套翻译器 / 解释器）
import { join, dirname } from 'path'
import { fileURLToPath } from 'url'
import { randomBytes } from 'crypto'
import { machoFunctions, dataSlot, segments, dataInCode } from './macho.mjs'
import { translateA64, makeVmPerm, encodeIns } from './elf/sovmp.mjs'
import { chachaBlock } from './elf/sopack.mjs'
import { translateX64, makeX64Perm, encodeX64, redirectX64 } from './x64vm.mjs'

const SOVM = join(dirname(fileURLToPath(import.meta.url)), 'elf', 'stub', 'sovm.c')
const SOVM64 = join(dirname(fileURLToPath(import.meta.url)), 'elf', 'stub', 'sovm_x64.c')
export const globPattern = (p) => new RegExp('^' + String(p).replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$')

/**
 * arm64 函数虚拟化（与 ELF 同一套翻译器 / 解释器）：选中函数的机器码翻译成随机编码的虚拟指令，函数入口改成
 * 「adrp/ldr 读 __DATA 空闲槽位 → mov x16, #编号 → br」，解释器与指令数据编进防护库，防护库加载时把解释器入口写进槽位。
 * 直接改 buf（主程序文件内容），返回要一起编进防护库的 C 源码；不适用时返回 { skip }
 */
export function virtualizeMacho(buf, sl, pats, max = 500) {
  if (sl.arch === 'x86_64') return virtualizeMachoX64(buf, sl, pats, max)
  const slot = dataSlot(buf, sl)
  if (!slot) return { skip: '__DATA 段末尾没有空闲空间放解释器入口' }
  const text = segments(buf, sl).find((x) => x.seg === '__TEXT')
  const picked = []
  const skipped = []
  for (const [name, f] of machoFunctions(buf, sl)) {
    if (!pats.some((g) => g.test(name))) continue
    if (f.size < 16 || f.vaddr % 4) {
      skipped.push(`${name}：太短`)
      continue
    }
    const t = translateA64(buf.subarray(f.off, f.off + f.size), f.vaddr, { apple: true })
    if (t.reason) skipped.push(`${name}：${t.reason}`)
    else picked.push({ name, ...f, ins: t.ins })
    if (picked.length >= max) break
  }
  if (!picked.length) return { skip: '没有可虚拟化的函数', skipped }
  const perm = makeVmPerm()
  const key = randomBytes(32)
  const blobs = []
  let off = 0
  const tab = []
  picked.forEach((f, id) => {
    const code = encodeIns(f.ins, perm)
    for (let o = 0; o < code.length; o += 64) {
      const ks = chachaBlock(key, ((o >>> 6) + id * 0x01000000) >>> 0)
      for (let k = 0; k < 64 && o + k < code.length; k++) code[o + k] ^= ks[k]
    }
    tab.push(`{0x${f.vaddr.toString(16)}ull, (uint64_t)(uintptr_t)(SLB_CODE + ${off}), ${f.ins.length}u, ${f.size}u}`)
    blobs.push(code)
    off += code.length
    // 入口改写：adrp x17, 槽位页；ldr x17, [x17, #页内偏移]；movz x16, #编号；br x17；其余字节随机（原机器码抹掉）
    const page = (Math.floor(slot / 4096) - Math.floor(f.vaddr / 4096)) & 0x1fffff
    const red = randomBytes(f.size)
    red.writeUInt32LE((0x90000000 | ((page & 3) << 29) | (((page >>> 2) & 0x7ffff) << 5) | 17) >>> 0, 0)
    red.writeUInt32LE((0xf9400000 | (((slot & 0xfff) / 8) << 10) | (17 << 5) | 17) >>> 0, 4)
    red.writeUInt32LE((0xd2800010 | (id << 5)) >>> 0, 8)
    red.writeUInt32LE(0xd61f0220, 12)
    red.copy(buf, f.off)
  })
  const code = Buffer.concat(blobs)
  const hex = (b) => [...b].map((x) => '0x' + x.toString(16)).join(',')
  const c = `/* 自动生成：macOS arm64 函数虚拟化（${picked.length} 个函数） */
#define SLB_TEXT_VMADDR 0x${text.vmaddr.toString(16)}ull
#include "${SOVM}"
__attribute__((visibility("hidden"))) const uint8_t SLB_CODE[] = {${hex(code)}};
__attribute__((visibility("hidden"))) const vfunc_t SLB_TAB[] = {${tab.join(',')}};
__attribute__((visibility("hidden"))) const struct slb_vmp slb_vmp = {0x564d5053u, ${picked.length}u, 0, 0, {${hex(key)}}, {${hex(perm.dec)}}};
__attribute__((constructor)) static void slb_vm_install(void) {
  uintptr_t base = (uintptr_t)_NSGetMachExecuteHeader() - (uintptr_t)SLB_TEXT_VMADDR;
  *(void *volatile *)(base + 0x${slot.toString(16)}ull) = (void *)slb_vm_entry;
}
`
  return { c, funcs: picked.map((f) => f.name), insns: picked.reduce((a, f) => a + f.ins.length, 0), skipped }
}

/**
 * x86_64 切片：x86 翻译器 + sovm_x64.c 解释器；入口改写「push 编号; jmp [rip+槽位]」，槽位由防护库构造函数写入解释器入口。
 * 防护库这个切片需要 -mno-red-zone 编译
 */
function virtualizeMachoX64(buf, sl, pats, max) {
  const slot = dataSlot(buf, sl)
  if (!slot) return { skip: '__DATA 段末尾没有空闲空间放解释器入口' }
  const text = segments(buf, sl).find((x) => x.seg === '__TEXT')
  const dic = dataInCode(buf, sl)
  const picked = []
  const skipped = []
  for (const [name, f] of machoFunctions(buf, sl)) {
    if (!pats.some((g) => g.test(name))) continue
    if (f.size < 16) {
      skipped.push(`${name}：太短`)
      continue
    }
    const code = buf.subarray(f.off, f.off + f.size)
    const data = dic.filter((d) => d.off < f.off + f.size && d.off + d.len > f.off).map((d) => [d.off - f.off, d.off - f.off + d.len])
    const t = translateX64(code, f.vaddr, { data })
    if (t.reason) skipped.push(`${name}：${t.reason}`)
    else picked.push({ name, ...f, ins: t.ins, keep: t.keep })
    if (picked.length >= max) break
  }
  if (!picked.length) return { skip: '没有可虚拟化的函数', skipped }
  const perm = makeX64Perm()
  const key = randomBytes(32)
  const blobs = []
  let off = 0
  const tab = []
  const done = []
  picked.forEach((f) => {
    const id = done.length
    const red = redirectX64(buf.subarray(f.off, f.off + f.size), f.vaddr, id, { slot }, f.keep)
    if (!red) {
      skipped.push(`${f.name}：太短`)
      return
    }
    const code = encodeX64(f.ins, perm)
    for (let o = 0; o < code.length; o += 64) {
      const ks = chachaBlock(key, ((o >>> 6) + id * 0x01000000) >>> 0)
      for (let k = 0; k < 64 && o + k < code.length; k++) code[o + k] ^= ks[k]
    }
    tab.push(`{0x${f.vaddr.toString(16)}ull, (uint64_t)(uintptr_t)(SLB_CODE + ${off}), ${f.ins.length}u, ${f.size}u}`)
    blobs.push(code)
    off += code.length
    red.copy(buf, f.off)
    done.push(f)
  })
  if (!done.length) return { skip: '没有可虚拟化的函数', skipped }
  const code = Buffer.concat(blobs)
  const hex = (b) => [...b].map((x) => '0x' + x.toString(16)).join(',')
  const c = `/* 自动生成：macOS x86_64 函数虚拟化（${done.length} 个函数） */
#define SLB_TEXT_VMADDR 0x${text.vmaddr.toString(16)}ull
#include "${SOVM64}"
__attribute__((visibility("hidden"))) const uint8_t SLB_CODE[] __attribute__((aligned(16))) = {${hex(code)}};
__attribute__((visibility("hidden"))) const vfunc_t SLB_TAB[] = {${tab.join(',')}};
__attribute__((visibility("hidden"))) const struct slb_vmp slb_vmp = {0x564d5053u, ${done.length}u, 0, 0, {${hex(key)}}, {${hex(perm.dec)}}};
__attribute__((constructor)) static void slb_vm_install(void) {
  uintptr_t base = (uintptr_t)_NSGetMachExecuteHeader() - (uintptr_t)SLB_TEXT_VMADDR;
  *(void *volatile *)(base + 0x${slot.toString(16)}ull) = (void *)slb_vm_entry;
}
`
  return { c, funcs: done.map((f) => f.name), insns: done.reduce((a, f) => a + f.ins.length, 0), skipped, arch: 'x86_64' }
}
