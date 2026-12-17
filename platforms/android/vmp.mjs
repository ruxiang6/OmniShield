// 开源版占位：DEX 代码虚拟化 / Java2C 为商业版能力（需要原生核心，开源版不会走到这些调用）。vmpMatcher 是通用的名字通配，照常可用。
import { CommercialOnly } from '../../core/edition.mjs'
export const OPS = []
export function parseSig() { throw new CommercialOnly('代码虚拟化') }
export class Pool { constructor() { throw new CommercialOnly('代码虚拟化') } }
export function encodeMethod() { throw new CommercialOnly('代码虚拟化') }
export function stubBody() { throw new CommercialOnly('代码虚拟化') }
export function serialize() { throw new CommercialOnly('代码虚拟化') }
export const makePerm = () => null
export function vmpMatcher(include = []) {
  const rx = include.map((p) => {
    const [c, mth] = String(p).split('#')
    const esc = (x) => x.replace(/[.+?^${}()|[\]\\$]/g, '\\$&').replace(/\*/g, '.*')
    return new RegExp(`^${esc(c)}#${mth ? esc(mth) : '.*'}$`)
  })
  return (cls, name) => rx.some((r) => r.test(`${cls}#${name}`))
}
export function virtualizeSmali() { throw new CommercialOnly('代码虚拟化') }
export function java2cSource() { throw new CommercialOnly('Java2C') }
