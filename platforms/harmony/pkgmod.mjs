// 开源版占位：鸿蒙安装包模式改包加固（.abc 字节码混淆、SO 虚拟化）为商业版能力；只读策略开关，不改包
import { COMMERCIAL_MSG } from '../../core/edition.mjs'
export function harmonySdk() { return null }
export function pkgModOptions(policy) {
  const h = policy.harmony || {}
  const abc = !!(h.packageAbc && h.packageAbc.enable)
  const so = h.soVmp && h.soVmp.enabled !== false ? (h.soVmp.include || []).map(String).filter(Boolean) : []
  return { abc, so, any: abc || so.length > 0 }
}
export function abcKeepNames() { return { keep: [], uiComponents: 0 } }
export async function modifyHap() { return { changed: false, findings: [['warn', 'pkgmod', `改包加固（.abc 字节码混淆 / SO 虚拟化）：${COMMERCIAL_MSG}`]] } }
export const _test = {}
