// 开源版占位：DEX 控制流平坦化为商业版能力：原样返回、不平坦化（加固报告不会出现平坦化统计）
export function flattenMethod(decl, body) { return { body, blocks: 0 } }
export function flattenSmali(src) { return { src, methods: 0, blocks: 0, note: '控制流平坦化：商业版能力（OmniShield 开源版不含）' } }
