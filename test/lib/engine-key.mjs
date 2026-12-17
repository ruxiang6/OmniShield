// 测试签授权时带上引擎密钥（发布引擎里闭源实现的解密密钥，见 scripts/protect-engine.mjs）：插件 / 客户端 / 下载的引擎都是受保护的发布形态
import { existsSync, readFileSync } from 'fs'
import { homedir } from 'os'
import { join } from 'path'
import { spawnSync } from 'child_process'
import { pathToFileURL } from 'url'
const F = process.env.SHIELD_ENGINE_KEY || join(homedir(), '.slb-shield', 'vendor', 'engine-key.json')
export const ckField = () => {
  if (!existsSync(F)) return {}
  const k = JSON.parse(readFileSync(F, 'utf8'))
  return { ck: { [k.kid]: k.key } }
}

/** 插件 / 客户端自带引擎的版本标识（发布引擎里 edition.mjs 已混淆，不能按文本匹配，要实际加载） */
export function engineEdition(engine) {
  const f = join(engine, 'core', 'edition.mjs')
  if (!existsSync(f)) return ''
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', `const m = await import(${JSON.stringify(pathToFileURL(f).href)}); console.log(m.EDITION)`], { encoding: 'utf8' })
  return (r.stdout || '').trim()
}
