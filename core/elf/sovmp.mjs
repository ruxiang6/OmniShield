// 开源版占位：arm64 函数虚拟化为商业版能力（翻译一律返回不支持，调用方按「未虚拟化」报告）
import { CommercialOnly, COMMERCIAL_MSG } from '../edition.mjs'
export const vmOps = () => []
export const translateA64 = () => ({ reason: COMMERCIAL_MSG })
export function funcSymbols() { return [] }
export function makeVmPerm() { throw new CommercialOnly('函数虚拟化') }
export function encodeIns() { throw new CommercialOnly('函数虚拟化') }
export function redirect() { throw new CommercialOnly('函数虚拟化') }
