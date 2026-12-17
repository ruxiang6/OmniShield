// 开源版占位：H5 资源加密为商业版能力：不改动页面，报告里说明
import { COMMERCIAL_MSG } from '../../core/edition.mjs'
export function encryptPages() { return { pages: 0, scripts: 0, styles: 0, kept: [], removed: [], modules: 0, csp: 0, commercial: `H5 资源加密：${COMMERCIAL_MSG}` } }
export const _test = {}
