// 开源版占位：LLVM 编译器级混淆为商业版能力。omni-clang / omni-swiftc 照常编译，IR 原样返回（不混淆）
import { COMMERCIAL_MSG } from './edition.mjs'
export function namesOf(n) { return [n] }
export function obfuscateIR(ir) { return { ir, stats: { funcs: 0, sub: 0, split: 0, bcf: 0, ind: 0, str: 0 }, note: `LLVM 编译器级混淆：${COMMERCIAL_MSG}` } }
