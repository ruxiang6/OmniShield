// 混合应用一次加固（安卓 + 鸿蒙）：一个 zip / 目录里同时放安卓安装包（.apk / .aab）与鸿蒙安装包（.hap / .hsp / .app）或鸿蒙工程，
// 一条命令按同一份策略逐个处理，产物放进同一个输出目录（输入是 zip 时另打一个 zip），并出一份合并报告：
//   每个产物的加固结果、错误与警告数；两端应用标识与版本号是否一致；两端同名检测项的处置是否一致（银行要求同一应用各端策略统一）
// 鸿蒙安装包按华为规则只做检测 / 合规评估 / 可选重签名（不改 .abc），鸿蒙工程走完整的源码加固
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { basename, extname, join, resolve } from 'path'
import { log } from '../core/util.mjs'
import { writeReport } from '../core/report.mjs'
import { unzipTo, zipDir, zipList } from '../core/cli.mjs'

const ANDROID = /\.(apk|aab)$/i
const HARMONY = /\.(hap|hsp|app)$/i
const isHarmonyProject = (d) => existsSync(join(d, 'build-profile.json5')) && existsSync(join(d, 'AppScope', 'app.json5'))

/** zip / 目录是否为混合应用包：同时含安卓与鸿蒙的安装包（或鸿蒙工程） */
export function isBundle(input) {
  try {
    if (statSync(input).isFile()) {
      if (extname(input).toLowerCase() !== '.zip') return false
      const names = zipList(input).filter((n) => !/(^|\/)(__MACOSX|\.)/.test(n))
      const android = names.some((n) => ANDROID.test(n) && n.split('/').length <= 3)
      const harmony = names.some((n) => (HARMONY.test(n) && n.split('/').length <= 3) || /(^|\/)AppScope\/app\.json5$/.test(n))
      return android && harmony
    }
    const items = collect(input)
    return items.some((x) => x.platform === 'android') && items.some((x) => x.platform === 'harmony')
  } catch {
    return false
  }
}

/** 收集目录里的待加固项（最多两层）：安卓 / 鸿蒙安装包文件、鸿蒙工程目录 */
function collect(dir, depth = 0, out = []) {
  if (depth === 0 && isHarmonyProject(dir)) return out // 目录本身是鸿蒙工程：不是混合包
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.name.startsWith('.') || e.name === '__MACOSX') continue
    const p = join(dir, e.name)
    if (e.isDirectory()) {
      if (isHarmonyProject(p)) out.push({ path: p, platform: 'harmony', mode: 'source' })
      else if (depth < 1 && !/\.app$/i.test(e.name)) collect(p, depth + 1, out)
    } else if (ANDROID.test(e.name)) out.push({ path: p, platform: 'android', mode: 'package' })
    else if (HARMONY.test(e.name)) out.push({ path: p, platform: 'harmony', mode: 'package' })
  }
  return out
}

/** 应用标识与版本（用于两端核对） */
function identity(item, result) {
  if (item.platform === 'android') return { id: result?.app?.name || '', version: result?.app?.version || '' }
  try {
    if (item.mode === 'source') {
      const t = readFileSync(join(item.path, 'AppScope', 'app.json5'), 'utf8')
      return { id: (/"bundleName"\s*:\s*"([^"]+)"/.exec(t) || [])[1] || '', version: (/"versionName"\s*:\s*"([^"]+)"/.exec(t) || [])[1] || '' }
    }
    const w = mkdtempSync(join(tmpdir(), 'shield-bid-'))
    try {
      unzipTo(item.path, w)
      let mj = join(w, 'module.json')
      if (!existsSync(mj)) {
        // .app：取第一个 HAP 的 module.json
        const hap = readdirSync(w).find((f) => /\.hap$/i.test(f))
        if (hap) {
          unzipTo(join(w, hap), join(w, 'h'))
          mj = join(w, 'h', 'module.json')
        }
      }
      const app = JSON.parse(readFileSync(mj, 'utf8')).app || {}
      return { id: app.bundleName || '', version: app.versionName || '' }
    } finally {
      rmSync(w, { recursive: true, force: true })
    }
  } catch {
    return { id: '', version: '' }
  }
}

/** 两端同名检测项（名字不同的做映射）的处置比对 */
const SAME = { debugger: 'debugger', injection: 'injection', root: 'root', emulator: 'emulator', usbDebug: 'usbDebug', screenCapture: 'screenCapture', proxy: 'proxy', screenShare: 'screenShare', accessibility: 'accessibility', multiOpen: 'multiOpen', integrity: 'integrity', cloudPhone: 'cloudPhone', speed: 'speedHack' }
function policyDiff(policy) {
  const A = policy.android?.detections || {}
  const H = policy.harmony?.detections || {}
  const out = []
  for (const [h, a] of Object.entries(SAME)) {
    const ha = H[h]?.action ?? 'report'
    const aa = A[a]?.action
    if (aa && aa !== ha) out.push(`${h}：安卓 ${aa} / 鸿蒙 ${ha}`)
  }
  return out
}

/**
 * hardenOne(item, out) 由调用方提供（复用各方向的 harden 入口）：返回该方向的结果对象
 * 返回 { outDir, zip, items: [{ input, platform, mode, ok, output, errors, warns, id, version, error }] }
 */
export async function hardenBundle(input, policy, { out, hardenOne }) {
  const t0 = Date.now()
  input = resolve(input)
  const isZip = statSync(input).isFile()
  const base = basename(input).replace(/\.zip$/i, '')
  const outDir = resolve(out ? out.replace(/\.zip$/i, '') : join(input, '..', `${base}-shield`))
  const work = isZip ? mkdtempSync(join(tmpdir(), 'shield-bundle-')) : null
  rmSync(outDir, { recursive: true, force: true })
  mkdirSync(outDir, { recursive: true })
  try {
    if (isZip) unzipTo(input, work)
    const src = isZip ? work : input
    const items = collect(src)
    log.step(`混合应用加固 ${basename(input)}：安卓 ${items.filter((x) => x.platform === 'android').length} 个、鸿蒙 ${items.filter((x) => x.platform === 'harmony').length} 个（${items.map((x) => basename(x.path) + (x.mode === 'source' ? '（工程）' : '')).join('、')}）`)
    const res = []
    for (const it of items) {
      const name = basename(it.path)
      const dst = it.mode === 'source' ? join(outDir, `${name}-shield`) : join(outDir, name.replace(/(\.[^.]+)$/, '-shield$1'))
      const row = { input: name, platform: it.platform, mode: it.mode, ok: false, output: '', errors: 0, warns: 0, id: '', version: '' }
      try {
        const r = await hardenOne(it, dst)
        row.ok = true
        if (it.platform === 'android') row.output = r?.output || dst
        else if (it.mode === 'source') {
          // 源码加固：把编译出的安装包也放到输出目录，便于直接交付
          row.output = r?.outDir || dst
          for (const h of r?.result?.haps || []) cpSync(h, join(outDir, basename(h).replace(/(\.[^.]+)$/, `-${name}$1`)))
        } else {
          row.output = r?.output || dst
          row.errors = r?.errors || 0
          row.warns = (r?.findings || []).filter((f) => f.level === 'warn').length
        }
        Object.assign(row, identity(it, r))
      } catch (e) {
        row.error = String(e.message || e).split('\n')[0].slice(0, 300)
        log.bad(`${name}：${row.error}`)
      }
      res.push(row)
    }
    // 合并结论
    const findings = []
    for (const r of res) findings.push({ level: r.ok ? (r.errors ? 'warn' : 'ok') : 'error', id: `item-${r.platform}`, msg: `${r.input}（${r.platform === 'android' ? '安卓' : '鸿蒙'}${r.mode === 'source' ? '工程' : '安装包'}）：${r.ok ? `完成${r.platform === 'harmony' && r.mode === 'package' ? '（安装包按华为规则只做检测 / 合规评估 / 重签名）' : ''} → ${basename(r.output)}${r.errors ? `，检测发现 ${r.errors} 个问题` : ''}` : `失败：${r.error}`}` })
    const ids = [...new Set(res.filter((r) => r.id).map((r) => `${r.platform === 'android' ? '安卓' : '鸿蒙'} ${r.id} ${r.version}`))]
    const versions = new Set(res.filter((r) => r.version).map((r) => r.version.replace(/(\.0)+$/, '')))
    const names = new Set(res.filter((r) => r.id).map((r) => r.id))
    findings.push({ level: versions.size > 1 ? 'warn' : 'ok', id: 'identity', msg: `应用标识：${ids.join('；') || '未取到'}${versions.size > 1 ? '——两端版本号不一致，请确认是同一次发布' : ''}${names.size > 1 ? '（包名不同属正常：安卓包名与鸿蒙 bundleName 可不一致）' : ''}` })
    const diff = policyDiff(policy)
    findings.push({ level: diff.length ? 'warn' : 'ok', id: 'policy', msg: diff.length ? `两端同名检测项处置不一致 ${diff.length} 项：${diff.join('、')}——如需统一，在策略里把两端改成同一处置` : '两端同名检测项处置一致（同一份策略）' })
    const failed = res.filter((r) => !r.ok).length
    const report = { kind: 'bundle', version: '1.0.0', buildId: `bundle-${Date.now().toString(36)}`, createdAt: new Date().toISOString(), target: basename(input), ok: !failed, errors: failed, warns: findings.filter((x) => x.level === 'warn').length, ms: Date.now() - t0, items: res, findings }
    writeFileSync(join(outDir, 'slb-bundle-report.json'), JSON.stringify(report, null, 2))
    for (const x of findings) log[x.level === 'error' ? 'bad' : x.level === 'warn' ? 'warn' : 'ok'](x.msg)
    log.info(`报告：${writeReport(report)}`)
    let zip = null
    if (isZip) {
      zip = `${outDir}.zip`
      zipDir(outDir, zip)
    }
    log.ok(`输出目录 ${outDir}${zip ? `；打包 ${zip}` : ''}，用时 ${((Date.now() - t0) / 1000).toFixed(1)}s`)
    if (failed) throw new Error(`混合应用加固：${failed} 个产物失败（其余已完成，见报告）`)
    return { outDir, zip, items: res, report }
  } finally {
    if (work) rmSync(work, { recursive: true, force: true })
  }
}
