// 编译器级混淆的商业授权检查（bin/omni-clang、bin/omni-swiftc 调用）：商业版每个要混淆的编译单元检查一次（只读、可并发）；
// 开源版不检查（核心混淆是占位实现）。不通过直接让这次编译失败并说明原因——不静默产出未混淆的目标文件。
import { readFileSync } from 'fs'
import { EDITION } from './edition.mjs'

/** 按编译参数判断加固方向：-target 三元组 / -isysroot / -sdk 路径 */
export function compilePlatform(args) {
  // Xcode 把 -target 等公共参数放在 @响应文件（…-common-args.resp）里，要展开后再判断
  const s = args
    .map((a) => {
      if (!a.startsWith('@')) return a
      try {
        return readFileSync(a.slice(1), 'utf8')
      } catch {
        return a
      }
    })
    .join(' ')
  if (/(-apple-ios|iPhoneOS|iPhoneSimulator)/.test(s)) return 'ios'
  if (/-linux-android|-android\d*\b/.test(s)) return 'android'
  if (/-linux-ohos|-ohos\b/.test(s)) return 'harmony'
  return 'desktop'
}

export async function compileGate(tool, args) {
  if (EDITION !== 'commercial') return
  const { checkLicense } = await import('./license.mjs')
  const r = checkLicense({ platform: compilePlatform(args), server: process.env.SHIELD_SERVER_MODE === '1' })
  if (!r.ok) {
    process.stderr.write(`${tool}: ✖ ${r.reason}\n`)
    process.exit(1)
  }
  try {
    await (await import('./sealed.mjs')).sealedReady()
  } catch (e) {
    process.stderr.write(`${tool}: ✖ ${e.message}\n`)
    process.exit(1)
  }
}
