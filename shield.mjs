#!/usr/bin/env node
/**
 * SLB-Shield 加固插件 —— 本地命令行入口（服务端部署见 server/）
 *
 *   node shield.mjs                               菜单：先选加固方向（安卓 / iOS / 鸿蒙 / H5 小程序 / 桌面 / 安全组件包），再拖入安装包或工程
 *   node shield.mjs doctor                        环境检查：各方向需要的外部工具是否齐全（客户端界面同样会标出）
 *   node shield.mjs directions                    查看架构：公共能力（core/）与各方向专用实现（platforms/<方向>/），见 docs/架构说明.md
 *   node shield.mjs harden <工程目录 | 安装包...> [--target android,ios,harmony,web,desktop]
 *                                                 按方向加固（--target 限定方向，输入不属于所选方向即报错；不给则自动识别）
 *        安卓 APK：--ks 签名证书.jks --ks-pass 口令 --ks-alias 别名 [--key-pass 口令] [--out 输出.apk]（不给则用测试证书）
 *                  [--channels huawei,xiaomi,oppo | --channels 渠道列表.txt]  加固后直接出多渠道包
 *                  [--obb main.<版本号>.<包名>.obb[,patch….obb]]  外部 OBB 一起加密（大小不变，输出到 <输出名>-obb/）
 *        安卓 SDK（.aar / .jar）：[--classpath 依赖1.jar,依赖2.jar]  公开 API 不变，内部改名 + 字符串加密 + 删日志
 *        鸿蒙工程 / 安卓 NDK：[--native-obf all|key|off] [--key-funcs 函数名,类名::方法,Sign*]  原生代码（C/C++）编译器级混淆：
 *                  all 全部混淆（默认，最强；原生代码运行约慢 1～2 倍）｜key 只混淆关键函数（其余保持原性能）｜off 关闭
 *        鸿蒙 HAP / HSP / APP：安全检测（不改 .abc）；[--p12 证书.p12 --p12-pass 口令 --key-alias 别名 --key-pass 口令 --cert 证书.cer --profile 描述文件.p7b] 重签名
 *   node shield.mjs channel <已加固.apk> [--channels ...] [--out-dir 目录]  出渠道包（不重新加固）；不给 --channels 则读出包内渠道号
 *   node shield.mjs ndk-obf <C/C++ 源码目录> [--out 目录]  安卓 NDK 源码混淆（编译前：字符串加密、平坦化、虚假控制流、指令替换）
 *   node shield.mjs kit --out 目录 [--key 32位十六进制] [--sm4-key 32位十六进制] [--module-key 模块签名私钥.pem] [--platforms android,c,harmony,ios,web,unity]
 *   node shield.mjs mtls --out 目录 [--hosts 域名,IP] [--client 包名,...]   风控通道双向认证：生成客户端 CA、服务端证书、应用客户端证书（E-08）
 *   node shield.mjs sign-module <模块文件> --key module-sign-private.pem --name 模块名 --version 版本号 [--bundle 包名] [--expires-days 天数]
 *                                                安全组件包：按应用生成密钥白盒表 + 各端安全键盘 SDK（密钥只出现在 server/wb-key.hex）
 *   node shield.mjs prepare [--root 目录]         桌面端：对编译产物 out/ 加固（build.mjs 自动调用）
 *   node shield.mjs scan <目录 | 安装包...>       安全扫描 / 复检（.exe .dmg .AppImage .deb、解包目录、out/）
 *   node shield.mjs watermark <图片.png…> --app <包名>  美术资源水印提取：找到是哪个构建流出的（策略 watermark.enable 加固时嵌入）
 *   node shield.mjs unity-seal <资源包文件或目录…> --pkg <包名> [--out 目录]  Unity 热更新资源加密（'SLBA1'，游戏 LoadFromFile 读取时原生核心自动解密）
 *   node shield.mjs assets <.apk | .ipa / .app | 鸿蒙工程 | H5 目录> [--json 输出.json] [--all]  资产识别（加固前预分析）：按代码行为把业务函数分为核心 / 重要 / 基础并给出依据与建议
 *   node shield.mjs verify-dist [目录]            复检目录下全部安装包（默认 dist/）
 *   node shield.mjs restack <buildId> [堆栈文件]  把用户发来的混淆后崩溃堆栈还原成原始位置（不给文件则读标准输入）
 *   node shield.mjs secret <set|del|list> ...     管理某次构建的在线托管密钥（服务端在线证明通过后下发）
 *   node shield.mjs builds | stats | platforms    构建记录 / 加固统计 / 平台支持情况
 *   node shield.mjs pin <https://服务端地址>       计算服务端 TLS 证书公钥指纹（填进 policy.server.pins）
 *   node shield.mjs gui                           本机加固工具：打开窗口，把安装包 / 工程拖进去，产出加固包
 *   node shield.mjs serve [--port 8790]           以服务端模式运行（网页上传 / 下载加固 + 授权/风控后端 + 控制台）
 *
 * 通用参数：--policy 策略.json（与默认策略深合并）
 */
import { readFileSync, existsSync, readdirSync, writeFileSync, mkdirSync } from 'fs'
import { basename, dirname, join, resolve } from 'path'
import { spawnSync } from 'child_process'
import { PROJECT_ROOT, SHIELD_DIR, SHIELD_VERSION, loadPolicy, log } from './core/util.mjs'
import { prepare } from './platforms/desktop/prepare.mjs'
import { scanApp, scanInstaller, scanOut, publicKeyFor } from './platforms/desktop/scan.mjs'
import { writeReport, stats } from './core/report.mjs'
import { listBuilds, loadBuild, saveBuild } from './core/build-record.mjs'
import { COMMON, DIRECTIONS, hardenInput, parseTargets } from './platforms/index.mjs'

const argv = process.argv.slice(2)
const cmd = argv[0]
const opt = (k, d) => {
  const i = argv.indexOf(`--${k}`)
  return i === -1 ? d : argv[i + 1]
}
const positional = argv.slice(1).filter((a, i, all) => !a.startsWith('--') && !(i > 0 && all[i - 1].startsWith('--')))
const policyFile = opt('policy') || (existsSync(join(SHIELD_DIR, 'policy.project.json')) ? join(SHIELD_DIR, 'policy.project.json') : undefined)
const policy = loadPolicy(policyFile)

/**
 * 原生代码（C/C++）编译器级混淆的一键选项 → 策略（harmony.llvmObf；命令行 / 客户端 / DevEco 插件共用）
 *   all：全部函数、四项全开（含控制流间接化：代码生成用 -O0，原生代码运行约慢 1～2 倍）
 *   key：只混淆列出的关键函数（四项全开），其余函数不经 LLVM 层、保持原性能（源码级字符串加密等照常）
 *   off：关闭 LLVM 层（源码级变换照常）
 */
function applyNativeObf(policy, mode, funcs) {
  if (!mode && !funcs) return
  const list = String(funcs || '').split(/[,，\s]+/).map((x) => x.trim()).filter(Boolean)
  const m = mode || (list.length ? 'key' : 'all')
  if (!['all', 'key', 'off'].includes(m)) throw new Error(`--native-obf 只能是 all / key / off（收到 ${m}）`)
  policy.harmony = policy.harmony || {}
  if (m === 'off') policy.harmony.llvmObf = false
  else if (m === 'key') {
    if (!list.length) throw new Error('--native-obf key 需要用 --key-funcs 列出关键函数（函数名、类名::方法名，可用 * 通配）')
    policy.harmony.llvmObf = { ...(typeof policy.harmony.llvmObf === 'object' ? policy.harmony.llvmObf : {}), funcs: list.join(','), mode: 'key' }
  } else policy.harmony.llvmObf = { ...(typeof policy.harmony.llvmObf === 'object' ? policy.harmony.llvmObf : {}), funcs: '', mode: 'all' }
}

const cli = { opt, flag: (k) => argv.includes(`--${k}`) }

/** 显示架构：公共能力 + 各加固方向（目录、输入、能力） */
function showDirections() {
  console.log('\n【公共能力】core/（所有方向共用）')
  for (const c of COMMON) console.log(`  · ${c.name} —— ${c.dir}\n      ${c.desc}`)
  console.log('\n【加固方向】platforms/<方向>/（各方向专用实现）')
  Object.entries(DIRECTIONS).forEach(([id, D], i) => {
    console.log(`\n  ${i + 1}. ${D.name}（${id}）${D.status === 'ready' ? '' : '  [部分能力规划中]'}  → ${D.dir}`)
    console.log(`     输入：${D.inputs.join('、')}`)
    console.log(`     能力：${D.features.join('；')}`)
    console.log(`     用到公共能力：${D.uses.join('、')}`)
  })
  console.log('\n用法：node shield.mjs（菜单选择）｜ node shield.mjs harden <输入...> [--target android,ios,...]')
}

/** 交互菜单：选加固方向 → 输入安装包 / 工程路径 → 逐个加固 */
async function startMenu() {
  const { createInterface } = await import('readline/promises')
  const rl = createInterface({ input: process.stdin, output: process.stdout })
  const ids = Object.keys(DIRECTIONS)
  try {
    console.log('\n══════ SLB-Shield 加固工具 ══════')
    ids.forEach((id, i) => console.log(`  ${i + 1}. ${DIRECTIONS[id].name}　（${DIRECTIONS[id].inputs.join('、')}）`))
    console.log(`  ${ids.length + 1}. 安全组件包（安全键盘 + 白盒 + 国密）`)
    console.log('  0. 查看架构说明（公共能力 / 各方向目录）')
    const pick = (await rl.question('\n选择本次加固的方向（可多选，如 1,3）：')).trim()
    if (pick === '0') return showDirections()
    const nums = pick.split(/[,，\s]+/).filter(Boolean).map(Number)
    if (nums.includes(ids.length + 1)) {
      const out = (await rl.question('安全组件包输出目录 [slb-kit]：')).trim() || 'slb-kit'
      let t = null
      try {
        t = (await import('./platforms/android/apk.mjs')).androidTools()
      } catch {}
      ;(await import('./core/kits/kit.mjs')).buildKit({ out: resolve(out), platforms: t ? ['android', 'c', 'harmony', 'ios', 'web'] : ['c', 'harmony', 'ios', 'web'], t })
      log.ok(`安全组件包已生成 → ${resolve(out)}`)
    }
    const targets = nums.filter((n) => n >= 1 && n <= ids.length).map((n) => ids[n - 1])
    if (!targets.length) return
    log.step(`本次方向：${targets.map((t) => DIRECTIONS[t].name).join('、')}`)
    for (;;) {
      const p = (await rl.question('拖入或输入安装包 / 工程路径（直接回车结束）：')).trim().replace(/^['"]|['"]$/g, '').replace(/\\ /g, ' ')
      if (!p) break
      try {
        const { d, D } = await hardenInput(resolve(p), policy, cli, targets)
        log.ok(`完成：${D.name} · ${d.mode === 'source' ? '源码工程' : '安装包'}`)
      } catch (e) {
        log.bad(e.message)
      }
    }
  } finally {
    rl.close()
  }
}

function printFindings(title, F) {
  log.step(title)
  for (const x of F.items) log[x.level === 'error' ? 'bad' : x.level === 'warn' ? 'warn' : 'ok'](x.msg)
}

function scanTargets(targets) {
  const pub = publicKeyFor(policy)
  const t0 = Date.now()
  let errors = 0
  let warns = 0
  const all = []
  for (const t of targets) {
    const p = resolve(t)
    const results = existsSync(join(p, 'out', 'main')) && !existsSync(join(p, 'resources'))
      ? [{ app: p, F: scanOut(p, policy, (() => { try { return loadBuild() } catch { return null } })()) }]
      : existsSync(p) && !/\.(exe|dmg|appimage|deb)$/i.test(p)
        ? [{ app: p, ...scanApp(p, policy, pub) }]
        : scanInstaller(p, policy, pub)
    for (const r of results) {
      printFindings(`复检 ${r.app}${r.platform ? `（${r.platform}）` : ''}`, r.F)
      errors += r.F.errors.length
      warns += r.F.items.filter((x) => x.level === 'warn').length
      all.push(...r.F.items.map((x) => ({ ...x, msg: `[${r.app}] ${x.msg}` })))
    }
  }
  const html = writeReport({ kind: 'scan', version: SHIELD_VERSION, createdAt: new Date().toISOString(), target: targets.join(', '), ok: !errors, errors, warns, ms: Date.now() - t0, findings: all })
  log.info(`报告：${html}`)
  console.log(errors ? `\n✖ 复检发现 ${errors} 个错误` : `\n✔ 复检通过（${warns} 个提示）`)
  return errors
}

async function restack(id, file) {
  const { SourceMapConsumer } = (await import('module')).createRequire(join(PROJECT_ROOT, 'package.json'))('source-map-js')
  const { readMaybeSealed } = await import('./core/secure-store.mjs')
  const rec = loadBuild(id)
  if (String(rec.platform || '').startsWith('harmony')) {
    const text = file ? readFileSync(file, 'utf8') : readFileSync(0, 'utf8')
    process.stdout.write((await import('./platforms/harmony/restack.mjs')).harmonyRestack(rec, text))
    return
  }
  const mapDir = join((await import('./core/build-record.mjs')).buildDir(rec.buildId), 'maps')
  const text = file ? readFileSync(file, 'utf8') : readFileSync(0, 'utf8')
  const cache = {}
  const out = text.replace(/((?:out[\\/][\w\\/.-]+\.js)):(\d+):(\d+)/g, (m, f, l, c) => {
    const key = f.replace(/\\/g, '/').replace(/^.*?(out\/)/, '$1')
    const mf = join(mapDir, `${key}.map`)
    if (!existsSync(mf)) return m
    cache[mf] ??= new SourceMapConsumer(JSON.parse(readMaybeSealed(mf).toString('utf8')))
    const p = cache[mf].originalPositionFor({ line: +l, column: +c - 1 })
    return p.line ? `${key}:${p.line}:${p.column + 1}${p.name ? ` (${p.name})` : ''}` : m
  })
  process.stdout.write(out)
}

async function channelize(apk, chs, outDir) {
  const { makeChannels, readChannel } = await import('./platforms/android/channel.mjs')
  const { dirname, basename } = await import('path')
  const { mkdirSync } = await import('fs')
  const dir = resolve(outDir || dirname(apk))
  mkdirSync(dir, { recursive: true })
  const t0 = Date.now()
  const r = makeChannels(apk, chs, join(dir, basename(apk).replace(/\.apk$/i, '') + '-{channel}.apk'))
  for (const x of r) if (readChannel(readFileSync(x.file))?.channel !== x.channel) throw new Error(`渠道包 ${x.file} 回读校验失败`)
  log.ok(`多渠道包 ${r.length} 个（${((Date.now() - t0) / 1000).toFixed(1)}s，签名与包内文件不变，Walle / VasDolly 格式）→ ${dir}`)
  return r
}

try {
  switch (cmd) {
    case 'channel': {
      const apk = resolve(positional[0] || '')
      const chs = (await import('./platforms/android/channel.mjs')).parseChannels(opt('channels'))
      if (!chs.length) {
        const c = (await import('./platforms/android/channel.mjs')).readChannel(readFileSync(apk))
        console.log(c ? JSON.stringify(c) : '（没有渠道号）')
      } else await channelize(apk, chs, opt('out-dir'))
      break
    }
    case 'license': {
      // 商业授权：shield license machine（本机机器码，发给供应商）| status（当前授权）| install <授权文件或内容>
      const L = await import('./core/license.mjs')
      const sub = positional[0]
      if (sub === 'machine') {
        console.log(L.machineId() || '（读取机器码失败）')
        break
      }
      if (sub === 'lease') {
        // 离线续期文件（在线租约授权、不能联网的环境）：shield license lease <租约文件或内容>
        const src = positional[1]
        if (!src) throw new Error('用法：shield license lease <离线续期文件 .slbl 或内容>')
        const tok = existsSync(resolve(src)) ? readFileSync(resolve(src), 'utf8') : src
        const r = (await import('./core/lease.mjs')).installLease(tok, L.PUBKEY_DER)
        if (!r.ok) throw new Error(r.reason)
        log.ok(`租约已安装 → ${r.path}（到期 ${new Date(r.body.exp).toISOString().slice(0, 16).replace('T', ' ')}）`)
        break
      }
      if (sub === 'install') {
        const src = positional[1]
        if (!src) throw new Error('用法：shield license install <授权文件 .slb 或授权内容>')
        const tok = existsSync(resolve(src)) ? readFileSync(resolve(src), 'utf8') : src
        const r = L.installLicense(tok)
        if (!r.ok) throw new Error(r.reason)
        log.ok(`授权已安装 → ${r.path}`)
      }
      const st = L.licenseStatus()
      if (!st.ok) {
        log.bad(st.reason)
        process.exit(1)
      }
      const l = st.lic
      const PZ = { android: '安卓', ios: 'iOS', harmony: '鸿蒙', web: 'H5 / 小程序', desktop: '桌面' }
      log.ok(`授权有效：${l.customer}（${l.id}），到期 ${new Date(l.expires).toISOString().slice(0, 10)}（剩 ${st.daysLeft} 天）`)
      log.info(`加固方向：${(l.platforms || []).includes('*') ? '全部' : (l.platforms || []).map((x) => PZ[x] || x).join('、')}；服务器部署：${l.server ? '含' : '不含'}；应用数：${l.maxApps || '不限'}（已用 ${st.apps}）${(l.apps || []).length ? `；只允许应用：${l.apps.join('、')}` : ''}；机器：${(l.machines || []).length ? `绑定 ${l.machines.length} 台（本机 ${st.machine}）` : '不绑定'}`)
      if (st.daysLeft <= 30) log.warn(`授权将于 ${st.daysLeft} 天后到期，请及时续期`)
      if (l.lease) {
        const LS = await import('./core/lease.mjs')
        const cur = LS.parseLease(LS.findLease(), L.PUBKEY_DER)
        if (cur.ok && cur.body.lic === l.id && cur.body.exp > Date.now()) log.info(`在线租约：有效至 ${new Date(cur.body.exp).toISOString().slice(0, 16).replace('T', ' ')}（授权服务器 ${l.lease.url}，剩余不到一半时自动续租）`)
        else log.warn(`在线租约：当前没有有效租约（授权服务器 ${l.lease.url}；加固时自动领取，不能联网时用 shield license lease <离线续期文件>）`)
      }
      break
    }
    case 'perf': {
      // 加固前后性能对比（安卓）：shield perf 原包.apk 加固包.apk [--serial 设备号] [--rounds 3] [--starts 6] [--cpu-sec 20] [--steady-after 30] [--monkey 500] [--fps 秒数（游戏帧率对照）] [--out 报告.md]
      //   阈值默认按常见 RFP（冷启动 ≤ +300 ms、包体 ≤ +20%、CPU ≤ +5 个百分点、内存 ≤ +10%），可用策略 perf.thresholds 覆盖；全部达标退出码 0
      const [o, h] = positional.map((x) => resolve(x))
      if (!o || !h || !/\.apk$/i.test(o) || !/\.apk$/i.test(h)) throw new Error('用法：shield perf 原包.apk 加固包.apk [--serial 设备号] [--out 报告.md]')
      const serial = opt('serial') || process.env.ANDROID_SERIAL || (spawnSync('adb', ['devices'], { encoding: 'utf8' }).stdout || '').split('\n').slice(1).map((l) => l.split('\t')).find((x) => x[1] === 'device')?.[0]
      if (!serial) throw new Error('没有在线的安卓设备：连接真机 / 启动模拟器，或用 --serial 指定')
      const pol = opt('policy') ? JSON.parse(readFileSync(resolve(opt('policy')), 'utf8')) : {}
      const { perfCompare } = await import('./platforms/android/perf.mjs')
      log.step(`性能对比 ${basename(o)} ↔ ${basename(h)}（设备 ${serial}）`)
      const r = perfCompare({ orig: o, hard: h, serial, rounds: +opt('rounds', 3), starts: +opt('starts', 6), cpuSec: +opt('cpu-sec', 20), steadyAfter: +opt('steady-after', 30), monkey: +opt('monkey', 500), fps: +opt('fps', 0), thresholds: pol.perf?.thresholds || {}, log: (m) => log.info(m) })
      const out = resolve(opt('out', join(process.env.SHIELD_REPORTS_DIR || join(PROJECT_ROOT, 'reports'), `perf-${r.pkg}-${Date.now()}.md`)))
      mkdirSync(dirname(out), { recursive: true })
      writeFileSync(out, r.md)
      writeFileSync(out.replace(/\.md$/i, '') + '.json', JSON.stringify(r.json, null, 2))
      console.log(r.md)
      log[r.ok ? 'ok' : 'warn'](`${r.ok ? '全部达标' : '有指标超出阈值'}：${out}`)
      process.exit(r.ok ? 0 : 1)
    }
    case 'ndk-obf': {
      // 安卓 NDK C / C++ 源码混淆（编译前）
      const src = resolve(positional[0] || '.')
      const out = resolve(opt('out', src + '-shield'))
      ;(await import('./platforms/android/ndk.mjs')).obfuscateNative(src, out)
      break
    }
    case 'kit': {
      const out = resolve(opt('out', 'slb-kit'))
      const plats = (opt('platforms') || 'android,c,harmony,ios,web').split(',')
      let t = null
      if (plats.includes('android')) {
        try {
          t = (await import('./platforms/android/apk.mjs')).androidTools()
        } catch (e) {
          log.warn(`安卓 SDK 工具不全，跳过安卓组件：${e.message}`)
        }
      }
      const r = (await import('./core/kits/kit.mjs')).buildKit({ out, key: opt('key'), sm4Key: opt('sm4-key'), moduleKey: opt('module-key') ? resolve(opt('module-key')) : null, platforms: plats, t })
      log.ok(`安全组件包已生成 → ${out}（白盒表 ${r.tables}；密钥 server/wb-key.hex 只放服务端；模块签名私钥 ${r.moduleKey} 只放发布服务器）`)
      break
    }
    case 'sign-module': {
      // 动态模块（热更新）签名（BK-076）：shield sign-module <模块文件> --key 私钥.pem --name 模块名 --version 版本号 [--bundle 包名] [--expires-days 天数] [--out 清单]
      const file = positional[0]
      if (!file || !opt('key') || !opt('name') || opt('version') === undefined) throw new Error('用法：shield sign-module <模块文件> --key module-sign-private.pem --name 模块名 --version 版本号 [--bundle 包名] [--expires-days 天数] [--out 清单路径]')
      const { signModule } = await import('./core/kits/module/module.mjs')
      const m = signModule(readFileSync(resolve(file)), readFileSync(resolve(opt('key')), 'utf8'), { name: opt('name'), version: opt('version'), bundle: opt('bundle', '*'), expiresDays: Number(opt('expires-days', 0)) })
      const outp = resolve(opt('out', file + '.slbsig'))
      writeFileSync(outp, m)
      log.ok(`模块已签名 → ${outp}（随模块一起下发，客户端用 SLBModuleVerifier / ModuleVerifier 校验后再加载）`)
      break
    }
    case 'mtls': {
      // 风控通道双向认证（E-08）证书：shield mtls --out 目录 [--hosts 域名,IP] [--client 包名,...]
      const out = resolve(opt('out', 'mtls'))
      const { initMtls, issueClient } = await import('./core/mtls.mjs')
      const m = initMtls(out, String(opt('hosts', 'localhost,127.0.0.1')).split(',').filter(Boolean))
      log.ok(`客户端 CA：${m.clientCa}（服务端 config.json 的 tls.clientCa；或 nginx ssl_client_certificate）`)
      log.ok(`服务端证书：${m.serverCert} / ${m.serverKey}（自建 / 测试用；正式环境可换成正式证书）；客户端信任用 ${m.serverCa}（policy.server.ca）`)
      for (const name of String(opt('client', '')).split(',').filter(Boolean)) {
        const c = issueClient(out, name)
        log.ok(`应用 ${name} 的客户端证书：安卓 policy.server.clientCert = { "p12": "${c.p12}", "pass": "${c.pass}" }；鸿蒙用 ${c.cert} + ${c.key}`)
      }
      break
    }
    case 'prepare':
      await prepare(resolve(opt('root', PROJECT_ROOT)), policy, { label: opt('label', '') })
      break
    case 'harden': {
      // 统一入口：--target 限定加固方向（android / ios / harmony / web / desktop，可多选）；不给则按输入自动识别
      const targets = parseTargets(opt('target'))
      applyNativeObf(policy, opt('native-obf'), opt('key-funcs'))
      // 安卓外部 OBB（GM-080）：--obb main.<版本号>.<包名>.obb[,patch...]，与安装包一起加密
      if (opt('obb')) policy.android.obb = { ...(policy.android.obb || {}), files: opt('obb').split(',').map((x) => resolve(x.trim())).filter(Boolean) }
      const inputs = positional.length ? positional : [PROJECT_ROOT]
      for (const raw of inputs) {
        const input = resolve(raw)
        const { d, D, result } = await hardenInput(input, policy, cli, targets)
        log.step(`方向：${D.name} · ${d.mode === 'source' ? '源码工程' : '安装包'} · 实现：${D.dir}`)
        if (result?.scanOnly) process.exitCode = scanTargets([input]) ? 1 : process.exitCode
        if (d.platform === 'android' && !d.kind && result?.output) {
          const chs = (await import('./platforms/android/channel.mjs')).parseChannels(opt('channels') || (policy.android.channels || []).join(','))
          if (chs.length) await channelize(result.output, chs, opt('out-dir'))
        }
      }
      break
    }
    case 'doctor': {
      // 环境检查：各加固方向需要的外部工具
      const { checkEnv } = await import('./core/env.mjs')
      const r = checkEnv()
      console.log(`\n运行环境：${r.platform}`)
      for (const [id, x] of Object.entries(r.directions)) {
        console.log(`  ${x.ok ? (x.partial.length ? '◐' : '✔') : '✖'} ${DIRECTIONS[id].name}${x.missing.length ? `  缺少：${x.missing.join('、')}` : ''}${x.partial.length ? `  部分能力需要：${x.partial.join('、')}` : ''}`)
      }
      break
    }
    case 'start':
      await startMenu()
      break
    case 'watermark': {
      // 美术资源水印提取（GM-064）：从（被盗用的）图片里提取水印标识，并在本机构建记录 / H5 报告里找到对应的构建
      if (!positional.length || (!opt('app') && !opt('key'))) throw new Error('用法：shield watermark <图片.png…> --app <包名或 H5 目录名> [--key 64 位十六进制]')
      const { wmKeyFor, extractWatermark, wmId } = await import('./core/watermark.mjs')
      const { BUILDS_DIR } = await import('./core/build-record.mjs')
      const { readMaybeSealed } = await import('./core/secure-store.mjs')
      const key = (await wmKeyFor(opt('app') || 'custom', opt('key') || '')).key
      // 已知标识：安卓构建记录里的 watermark.id、H5 报告里的 watermark.label
      const known = new Map()
      try {
        for (const d of readdirSync(BUILDS_DIR)) {
          try {
            const r = JSON.parse(readMaybeSealed(join(BUILDS_DIR, d, 'build.json')).toString('utf8'))
            if (r.watermark?.id) known.set(r.watermark.id, `构建 ${r.buildId}（${r.app?.name || ''} ${r.app?.version || ''}，${r.createdAt || ''}）`)
          } catch {}
        }
      } catch {}
      const RD = process.env.SHIELD_REPORTS_DIR || join(PROJECT_ROOT, 'reports')
      try {
        for (const f of readdirSync(RD).filter((x) => x.endsWith('.json'))) {
          try {
            const r = JSON.parse(readFileSync(join(RD, f), 'utf8'))
            if (r.watermark?.label) known.set(wmId(r.watermark.label).toString('hex'), `H5 加固 ${r.watermark.label}（${r.target || ''}，${r.createdAt || ''}）`)
          } catch {}
        }
      } catch {}
      let found = 0
      for (const f of positional) {
        const r = extractWatermark(readFileSync(resolve(f)), key)
        if (r) found++
        console.log(`${f}：${r ? `水印 ${r.id}${known.has(r.id) ? ` → ${known.get(r.id)}` : '（本机没有对应的构建记录）'}，置信度 ${Math.round(r.votes * 100)}%` : '没有水印（或密钥不对 / 图片被有损压缩、缩放、裁剪过）'}`)
      }
      process.exit(found ? 0 : 1)
    }
    case 'unity-seal': {
      // Unity 热更新资源加密：用应用的热更新密钥把资源包（AssetBundle 等）加密成 'SLBA1' 文件，游戏 LoadFromFile 读取时原生核心自动解密
      const pkg = opt('pkg')
      if (!positional.length || (!pkg && !opt('key'))) throw new Error('用法：shield unity-seal <资源包文件或目录…> --pkg <包名> [--key <64 位十六进制>] [--out 输出目录（默认原地加密）] [--open 解开（排查用）]')
      const { hotKeyFor, sealHotAsset, openHotAsset } = await import('./platforms/android/unity.mjs')
      const { statSync: st, readdirSync: rd, readFileSync: rf, writeFileSync: wf, mkdirSync: md } = await import('fs')
      const { join: pj, relative: rel, dirname: dn } = await import('path')
      const hk = hotKeyFor(pkg || 'custom', opt('key') || '').key
      const files = []
      const walk = (p, root) => (st(p).isDirectory() ? rd(p).forEach((e) => walk(pj(p, e), root)) : files.push({ p, root }))
      for (const x of positional) walk(x, st(x).isDirectory() ? x : dn(x))
      const out = opt('out')
      let n = 0
      let skipped = 0
      for (const { p, root } of files) {
        const b = rf(p)
        const isSealed = b.toString('latin1', 0, 5) === 'SLBA1'
        if (argv.includes('--open') ? !isSealed : isSealed) {
          skipped++
          continue
        }
        const r = argv.includes('--open') ? openHotAsset(b, hk) : sealHotAsset(b, hk)
        const dst = out ? pj(out, rel(root, p)) : p
        md(dn(dst), { recursive: true })
        wf(dst, r)
        n++
      }
      console.log(`${argv.includes('--open') ? '解开' : '加密'} ${n} 个文件${skipped ? `，跳过 ${skipped} 个（${argv.includes('--open') ? '不是' : '已是'}密文）` : ''}${out ? ` → ${out}` : '（原地）'}`)
      break
    }
    case 'assets': {
      if (!positional.length) throw new Error('用法：shield assets <.apk | .ipa / .app | 鸿蒙工程 | H5 目录> [--json 输出.json] [--all]')
      const { analyzeApk, dotted } = await import('./platforms/android/assets.mjs')
      const pol = loadPolicy(opt('policy'))
      const input = resolve(positional[0])
      let g
      if (/\.apk$/i.test(input)) {
        g = await analyzeApk(input, { exclude: pol.assets?.exclude || [] })
        for (const x of g.methods) x.label = `${dotted(x.cls)}#${x.name}${x.sig.replace(/\).*/, ')')}`
      } else if (/\.(ipa|app)$/i.test(input)) {
        const { gradeMacho } = await import('./core/assets-macho.mjs')
        const { slices } = await import('./core/macho.mjs')
        const { mkdtempSync, rmSync } = await import('fs')
        const { tmpdir } = await import('os')
        let app = input
        let tmp = null
        if (/\.ipa$/i.test(input)) {
          tmp = mkdtempSync(join(tmpdir(), 'shield-assets-ipa-'))
          spawnSync('unzip', ['-q', input, '-d', tmp])
          const pl = join(tmp, 'Payload')
          app = join(pl, readdirSync(pl).find((x) => x.endsWith('.app')))
        }
        const exe = (/<key>CFBundleExecutable<\/key>\s*<string>([^<]+)/.exec(spawnSync('plutil', ['-convert', 'xml1', '-o', '-', join(app, 'Info.plist')], { encoding: 'utf8' }).stdout) || [])[1]
        const b = readFileSync(join(app, exe))
        const sl = slices(b).find((x) => x.arch === 'arm64') || slices(b)[0]
        g = gradeMacho(b, sl)
        if (tmp) rmSync(tmp, { recursive: true, force: true })
      } else {
        const { gradeJs, jsFunctions, tsFunctions } = await import('./core/assets-js.mjs')
        const files = []
        const harmony = existsSync(join(input, 'AppScope', 'app.json5'))
        const ts = harmony ? (await import('./platforms/harmony/transform.mjs')).arkts() : null
        const walkDir = (d) => {
          for (const e of readdirSync(d, { withFileTypes: true })) {
            const p = join(d, e.name)
            if (e.isDirectory()) {
              if (!/^(node_modules|oh_modules|build|\.hvigor|\.git|slbshield)$/.test(e.name)) walkDir(p)
            } else if (harmony ? /\.(ets|ts)$/.test(e.name) && !e.name.endsWith('.d.ts') && /\/src\/main\//.test(p) : /\.js$/.test(e.name)) {
              const code = readFileSync(p, 'utf8')
              files.push({ rel: p.slice(input.length + 1), code, funcs: harmony ? tsFunctions(ts, code, p) : jsFunctions(code) })
            } else if (!harmony && /\.html?$/i.test(e.name)) {
              // 页面内联脚本（与加固时的分析一致）
              ;[...readFileSync(p, 'utf8').matchAll(/<script(\s[^>]*)?>([\s\S]*?)<\/script>/gi)].filter((m) => !/\bsrc\s*=/i.test(m[1] || '') && m[2].trim()).forEach((m, i) => files.push({ rel: `${p.slice(input.length + 1)}#script${i}`, code: m[2], funcs: jsFunctions(m[2]) }))
            }
          }
        }
        walkDir(input)
        g = gradeJs(files)
      }
      const lim = cli.flag('all') ? Infinity : 30
      const show = (t, list) => {
        console.log(`\n${t}（${list.length} 个方法）`)
        for (const x of list.slice(0, lim)) console.log(`  ${x.label}  — ${x.signals.join('、')}`)
        if (list.length > lim) console.log(`  … 另有 ${list.length - lim} 个（--all 全部列出）`)
      }
      log.step(`资产识别 ${basename(input)}：核心 ${g.byGrade.core.length}、重要 ${g.byGrade.important.length}、基础 ${g.byGrade.basic.length}`)
      show('核心', g.byGrade.core)
      show('重要', g.byGrade.important)
      console.log('\n加固时按级别自动处理：策略 assets.mode = "apply"——安卓：核心→代码虚拟化（assets.core = "java2c" 则转 C），重要→控制流平坦化；iOS：核心→代码虚拟化；H5：核心→JS 代码虚拟化；鸿蒙：核心函数入口织入检测因子')
      if (opt('json')) {
        const pick = (x) => (x.sig ? { method: `${dotted(x.cls)}#${x.name}`, sig: x.sig, insns: x.insns, signals: x.signals } : { method: x.label, signals: x.signals })
        writeFileSync(opt('json'), JSON.stringify({ input: basename(input), counts: { core: g.byGrade.core.length, important: g.byGrade.important.length, basic: g.byGrade.basic.length }, core: g.byGrade.core.map(pick), important: g.byGrade.important.map(pick) }, null, 2))
        log.ok(`已写出 ${opt('json')}`)
      }
      break
    }
    case 'scan':
      if (!positional.length) throw new Error('用法：shield scan <目录 | 安装包...>')
      process.exit(scanTargets(positional) ? 1 : 0)
      break
    case 'verify-dist': {
      const dir = resolve(positional[0] || join(PROJECT_ROOT, 'dist'))
      const files = readdirSync(dir).filter((f) => /\.(exe|dmg|AppImage|deb)$/.test(f) && !/uninstall/i.test(f)).map((f) => join(dir, f))
      if (!files.length) throw new Error(`${dir} 里没有安装包`)
      process.exit(scanTargets(files) ? 1 : 0)
      break
    }
    case 'restack':
      await restack(positional[0], positional[1])
      break
    case 'secret': {
      const [sub, id, name, value] = positional
      const rec = loadBuild(id)
      if (sub === 'set') rec.secrets[name] = Buffer.from(value, /^[0-9a-f]+$/i.test(value) && value.length % 2 === 0 ? 'hex' : 'utf8').toString('base64')
      else if (sub === 'del') delete rec.secrets[name]
      if (sub !== 'list') saveBuild(rec)
      console.log(Object.keys(rec.secrets).join('\n') || '（无）')
      break
    }
    case 'builds':
      for (const b of listBuilds()) console.log(`${b.buildId}  ${b.createdAt}  ${b.app?.name} ${b.app?.version}  平台: ${Object.keys(b.platforms || {}).join(', ') || '-'}`)
      break
    case 'stats':
      console.log(JSON.stringify(stats(), null, 2))
      break
    case 'platforms':
    case 'directions':
      showDirections()
      break
    case 'pin': {
      const tls = await import('tls')
      const { createHash } = await import('crypto')
      const u = new URL(positional[0])
      const s = tls.connect({ host: u.hostname, port: +u.port || 443, servername: u.hostname }, () => {
        const c = s.getPeerCertificate()
        console.log(createHash('sha256').update(c.pubkey).digest('base64'))
        s.end()
      })
      break
    }
    case 'gui': {
      // 本机加固工具：只监听 127.0.0.1、随机端口、一次性令牌；有 Electron 就开独立窗口，否则用浏览器
      const { randomBytes } = await import('crypto')
      const { spawn } = await import('child_process')
      const tok = randomBytes(18).toString('base64url')
      const srv = await (await import('./server/server.mjs')).start({ port: 0, local: true, token: tok, data: opt('data') || join(SHIELD_DIR, 'server-data', 'local') })
      const url = `http://127.0.0.1:${srv.address().port}/tool#t=${tok}`
      let electronBin = null
      try {
        electronBin = (await import('module')).createRequire(join(PROJECT_ROOT, 'package.json'))('electron')
      } catch {}
      if (typeof electronBin === 'string' && !argv.includes('--browser')) {
        const child = spawn(electronBin, [join(SHIELD_DIR, 'deploy', 'client', 'main.cjs'), url], { stdio: 'ignore', env: { ...process.env, ELECTRON_RUN_AS_NODE: '' } })
        child.on('exit', () => process.exit(0))
      } else {
        spawn(process.platform === 'darwin' ? 'open' : process.platform === 'win32' ? 'cmd' : 'xdg-open', process.platform === 'win32' ? ['/c', 'start', '', url] : [url], { stdio: 'ignore', detached: true })
        console.log(`已在浏览器打开：${url}\n（关闭本窗口即停止加固工具）`)
      }
      break
    }
    case 'admin-token': {
      // 重置服务器管理员令牌（服务器停止时执行）：shield admin-token --reset [--data 数据目录]
      if (!argv.includes('--reset')) throw new Error('用法：shield admin-token --reset [--data 服务器数据目录]')
      const tok = await (await import('./core/onsite.mjs')).adminTokenReset(opt('data'))
      log.ok(`管理员令牌已重置（只显示这一次，数据目录里只存摘要）：${tok}`)
      break
    }
    case 'datafile': {
      // 查看 / 修改数据目录里加密存放的配置：shield datafile cat|put <文件名> [--data 数据目录]
      const r = await (await import('./core/onsite.mjs')).dataFile(positional[0], positional[1], opt('data'))
      process.stdout.write(r.endsWith('\n') ? r : r + '\n')
      break
    }
    case 'rekey': {
      // 更换数据加密主密钥（服务器停止时执行）：SHIELD_NEW_MASTER_KEY=… shield rekey [--data 数据目录]
      const r = await (await import('./core/onsite.mjs')).rekey(opt('data'))
      log.ok(`已用新主密钥重新加密 ${r.files} 个文件、${r.rows || 0} 条数据库记录；之后用新主密钥启动服务器（旧主密钥不再能解开）`)
      break
    }
    case 'serve':
      // --workers N：多进程模式（工作进程处理上报 / 策略，主进程唯一写入者）；默认单进程
      if (+opt('workers', process.env.SHIELD_WORKERS || 1) > 1) await import('./server/cluster.mjs').then((m) => m.startCluster({ port: +opt('port', process.env.PORT || 8790), data: opt('data'), token: opt('token'), workers: +opt('workers', process.env.SHIELD_WORKERS) }))
      else await import('./server/server.mjs').then((m) => m.start({ port: +opt('port', process.env.PORT || 8790), data: opt('data'), token: opt('token') }))
      break
    case undefined:
      if (process.stdin.isTTY) {
        await startMenu()
        break
      }
    // 非交互环境：打印用法
    // falls through
    default:
      console.log(readFileSync(new URL(import.meta.url), 'utf8').split('*/')[0].replace(/^#!.*\n\/\*\*?/, '').replace(/^ \* ?/gm, ''))
  }
} catch (e) {
  log.bad(e.message)
  process.exit(1)
}
