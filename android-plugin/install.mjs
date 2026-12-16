#!/usr/bin/env node
// 把 SLB-Shield 接入安卓 Gradle 工程（或移除）
//   node install.mjs <工程根目录>            接入：release 构建（assembleRelease / bundleRelease / Android Studio「Generate Signed Bundle / APK」）自动加固
//   node install.mjs <工程根目录> --remove   移除：去掉 build.gradle 里加的一行，删除引擎（配置、报告、构建记录保留）
import { install, uninstall } from './lib.mjs'

const args = process.argv.slice(2)
const dir = args.find((a) => !a.startsWith('--'))
if (!dir) {
  console.error('用法：node install.mjs <安卓工程根目录（含 settings.gradle）> [--remove]')
  process.exit(2)
}
try {
  if (args.includes('--remove')) {
    const r = uninstall(dir)
    console.log(`✔ 已从 ${r.root} 移除 SLB-Shield（构建脚本已还原；slbshield/config.json、policy.json、reports、records 保留）`)
  } else {
    const r = await install(dir)
    console.log(`✔ 已接入 ${r.root}：${r.apps.map((a) => a.slice(r.root.length + 1)).join('、')}${r.patched.length ? '' : '（已接入过，引擎已更新）'}`)
    console.log('  · 之后 assembleRelease / bundleRelease（或 Android Studio「Build → Generate Signed Bundle / APK」）产出的就是加固版；debug 不受影响')
    console.log('  · 签名：沿用工程 release 的 signingConfig（Android Studio 生成签名包时选的证书同样生效）')
    console.log('  · 配置：slbshield/config.json；策略：slbshield/policy.json；报告：slbshield/reports/')
  }
} catch (e) {
  console.error(`✖ ${e.message}`)
  process.exit(1)
}
