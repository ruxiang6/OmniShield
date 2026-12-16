#!/usr/bin/env node
// 把 SLB-Shield 接入 Xcode 工程（或移除）
//   node install.mjs <工程目录或 .xcodeproj>            接入：Release 构建自动加固（Swift / ObjC / C / C++ 编译器级混淆 + 字符串加密 + 运行时防护）
//   node install.mjs <工程目录或 .xcodeproj> --remove   移除：去掉 pbxproj 里加的设置，删除引擎与包装（配置与报告保留）
import { install, uninstall } from './lib.mjs'

const args = process.argv.slice(2)
const dir = args.find((a) => !a.startsWith('--'))
if (!dir) {
  console.error('用法：node install.mjs <Xcode 工程目录或 .xcodeproj> [--remove]')
  process.exit(2)
}
try {
  if (args.includes('--remove')) {
    const r = uninstall(dir)
    console.log(`✔ 已从 ${r.proj} 移除 SLB-Shield（编译设置已还原；slbshield/config.json、policy.json、reports 保留）`)
  } else {
    const r = await install(dir)
    console.log(`✔ 已接入 ${r.proj}（改动 ${r.changed} 个构建配置）`)
    console.log('  · 之后 Product → Archive（或任何 Release 构建）即自动加固；Debug 运行调试不受影响')
    console.log('  · 配置：slbshield/config.json（混淆方式 all / key / off、关键函数、字符串加密、运行时防护）；策略：slbshield/policy.json')
    console.log('  · 构建日志里有「omni-swiftc：已混淆 Swift 模块…」「SLB-Shield：已生成运行时防护库…」即生效')
  }
} catch (e) {
  console.error(`✖ ${e.message}`)
  process.exit(1)
}
