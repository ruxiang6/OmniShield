// 开源版占位：安卓原生防护核心为商业版能力。nativeAvailable() 恒为 false，加固流程走「密钥在 Java 层派生」的基础路径。
import { ABIS, sdk } from '../../core/toolchain.mjs'
import { CommercialOnly } from '../../core/edition.mjs'
export { ABIS, sdk }
export const nativeAvailable = () => false
export function elfTextHash() { throw new CommercialOnly('原生防护核心') }
export function buildAndroidNative() { throw new CommercialOnly('原生防护核心') }
