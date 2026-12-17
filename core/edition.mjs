// 版本：OmniShield 开源版（基础能力）。代码虚拟化、函数抽取、原生防护核心、SO / Mach-O / x64 虚拟化、LLVM 编译器级混淆、鸿蒙改包加固、JS 虚拟化为商业版能力。
export const EDITION = 'oss'
export const COMMERCIAL_MSG = '商业版能力（OmniShield 开源版不含）'
export class CommercialOnly extends Error {
  constructor(feature) {
    super(`${feature}：${COMMERCIAL_MSG}`)
    this.code = 'COMMERCIAL_ONLY'
  }
}
