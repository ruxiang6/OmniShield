// 加固主流程（打包前，对 out/ 就地处理）：混淆 + 织入 → 加壳 → 构建记录 → 自动扫描 → 报告
import { join } from 'path'
import { existsSync, readFileSync } from 'fs'
import { SHIELD_VERSION, log, publicPem, rand, randIdent, signingKey, walk, sizeOf } from '../../core/util.mjs'
import { obfuscateAll } from './obfuscate.mjs'
import { shellAll } from './shell.mjs'
import { buildDir, saveBuild } from '../../core/build-record.mjs'
import { scanOut } from './scan.mjs'
import { writeReport } from '../../core/report.mjs'

const outSize = (root, policy) => walk(join(root, policy.app.outDir)).reduce((a, f) => a + sizeOf(f), 0)

export async function prepare(root, policy, { label = '' } = {}) {
  const t0 = Date.now()
  const out = join(root, policy.app.outDir)
  if (!existsSync(join(root, policy.app.mainEntry))) throw new Error(`找不到 ${policy.app.mainEntry}，请先编译（electron-vite build）`)
  const pkg = existsSync(join(root, 'package.json')) ? JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) : {}
  const priv = signingKey(policy)
  const buildId = `${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${rand(4).toString('hex')}`
  const ctx = { buildId, seed: rand(32), guardName: randIdent(10), publicKeyPem: publicPem(priv) }
  const before = outSize(root, policy)
  log.step(`加固 ${pkg.productName || pkg.name || ''} ${pkg.version || ''}  build=${buildId}`)

  log.step('源码级防护：删除日志 / 织入检测因子 / 深度混淆（每次随机种子）')
  const ob = obfuscateAll(root, policy, { guardName: ctx.guardName, mapDir: policy.obfuscate.sourceMap ? join(buildDir(buildId), 'maps') : null })

  log.step('代码加壳：主进程代码加密 + 生成加载器')
  const sh = shellAll(root, policy, ctx)

  const rec = {
    buildId,
    createdAt: new Date().toISOString(),
    label,
    app: { name: pkg.productName || pkg.name, version: pkg.version },
    shieldVersion: SHIELD_VERSION,
    seed: ctx.seed.toString('base64'),
    guard: ctx.guardName,
    fusePrefix: policy.shell.fusePrefix,
    obfuscateSeed: ob.seed,
    shell: sh,
    // 在线托管密钥：服务端在授权有效、度量值一致时下发给客户端（不进安装包）。可用 shield secret 增删
    secrets: {},
    platforms: {}
  }
  saveBuild(rec, { current: true })

  log.step('自动安全扫描（out/）')
  const F = scanOut(root, policy, rec)
  for (const x of F.items) log[x.level === 'error' ? 'bad' : x.level === 'warn' ? 'warn' : 'ok'](x.msg)
  const after = outSize(root, policy)
  const rep = {
    kind: 'prepare',
    version: SHIELD_VERSION,
    buildId,
    createdAt: rec.createdAt,
    target: `${rec.app.name} ${rec.app.version}`,
    ok: !F.errors.length,
    errors: F.errors.length,
    warns: F.items.filter((x) => x.level === 'warn').length,
    ms: Date.now() - t0,
    sizeDelta: after - before,
    findings: F.items,
    obfuscate: ob,
    shell: sh,
    policySummary: {
      混淆: policy.obfuscate.enabled ? `重度 ${policy.obfuscate.targets.join(', ')}；轻度 ${policy.obfuscate.light.join(', ')}` : '关闭',
      日志删除: (policy.obfuscate.stripLogs || []).join(', ') || '关闭',
      检测因子织入: policy.weave.enabled ? `比例 ${policy.weave.ratio}，每 ${policy.weave.everyNCalls} 次调用检测一次` : '关闭',
      加壳: policy.shell.enabled ? `${sh.files.length} 个文件，密钥绑定加载器哈希 + Fuse ${policy.shell.fusePrefix}` : '关闭',
      服务端: policy.server.url || '离线（未配置）',
      运行时处置: Object.entries(policy.runtime.detections).map(([k, v]) => `${k}=${v.action}`).join('  ')
    }
  }
  const html = writeReport(rep)
  log.info(`报告：${html}`)
  if (F.errors.length) throw new Error(`加固后扫描发现 ${F.errors.length} 个错误，已中止`)
  log.ok(`加固完成，用时 ${((Date.now() - t0) / 1000).toFixed(1)}s，out/ 体积变化 ${((after - before) / 1048576).toFixed(2)} MB`)
  return rec
}
