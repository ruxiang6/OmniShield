// 开源版占位：x86_64 函数虚拟化为商业版能力
import { CommercialOnly, COMMERCIAL_MSG } from './edition.mjs'
export const x64Ops = () => []
export const translateX64 = () => ({ reason: COMMERCIAL_MSG })
export function makeX64Perm() { throw new CommercialOnly('函数虚拟化') }
export function encodeX64() { throw new CommercialOnly('函数虚拟化') }
export function redirectX64() { throw new CommercialOnly('函数虚拟化') }
