#!/usr/bin/env node
// 把 SLB-Shield 构建插件装进鸿蒙工程（或移除）
//   node install.mjs <鸿蒙工程根目录>            装入：复制 slbshield/（插件 + 加固引擎），工程根目录 hvigorfile.ts 加一行插件
//   node install.mjs <鸿蒙工程根目录> --remove   移除：还原 hvigorfile.ts，删除插件与引擎（records 构建记录保留）
// 不带参数时会询问工程目录。用 DevEco 自带的 node 即可运行。
import { createInterface } from 'readline'
import { install, uninstall } from './lib.mjs'

const args = process.argv.slice(2)
const remove = args.includes('--remove')
let dir = args.find((a) => !a.startsWith('--'))
if (!dir) {
  const rl = createInterface({ input: process.stdin, output: process.stdout })
  dir = (await new Promise((r) => rl.question('请输入（或拖入）鸿蒙工程根目录：', r))).trim().replace(/^['"]|['"]$/g, '')
  rl.close()
}
try {
  if (remove) {
    uninstall(dir)
    console.log(`✔ 已从 ${dir} 移除构建插件（hvigorfile.ts 已还原；slbshield/records 里的构建记录保留，用于还原崩溃堆栈）`)
  } else {
    const r = install(dir)
    console.log(`✔ 已装入 ${r.home}`)
    console.log(r.hvigorfile === 'already' ? '  · hvigorfile.ts 已包含插件，未改动' : '  · 工程根目录 hvigorfile.ts 已加入插件（原文件备份为 hvigorfile.ts.slbshield.bak）')
    console.log('  · 之后在 DevEco 里正常「Build Hap(s)」/「Build App(s)」（release 模式）即自动加固；运行调试（debug）不加固')
    console.log('  · 配置：slbshield/config.json；策略（可选）：slbshield/policy.json；报告：slbshield/reports/')
  }
} catch (e) {
  console.error(`✖ ${e.message}`)
  process.exit(1)
}
