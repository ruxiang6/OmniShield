// 开源版占位：JS 代码虚拟化为商业版能力：原样返回，报告里列为未虚拟化
import { COMMERCIAL_MSG } from '../../core/edition.mjs'
export function virtualizeJs(code) { return { code, funcs: [], protos: 0, skipped: [`JS 代码虚拟化：${COMMERCIAL_MSG}`] } }
