// 开源版占位：Mach-O（iOS / macOS）函数虚拟化为商业版能力
import { COMMERCIAL_MSG } from './edition.mjs'
export function globPattern(p) { return new RegExp('^' + String(p).replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$') }
export function virtualizeMacho() { return { skip: `代码虚拟化：${COMMERCIAL_MSG}` } }
