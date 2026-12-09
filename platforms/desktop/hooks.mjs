// 接入 electron-builder 的钩子（在 打包工具/内部脚本/after-pack.cjs 里调用）
import { join } from 'path'
import { existsSync } from 'fs'
import { SHIELD_DIR, loadPolicy } from '../../core/util.mjs'
import { seal } from './seal.mjs'

const projectPolicy = () => {
  const f = join(SHIELD_DIR, 'policy.project.json')
  return loadPolicy(existsSync(f) ? f : undefined)
}

/** afterPack：在 Fuses 翻转之后、mac 整体签名之前调用 */
export async function afterPackSeal(context) {
  return seal(context, projectPolicy())
}
