// 安卓加固前后性能对比（招标常见指标：冷启动增量、包体增量、CPU 增幅、内存增幅、稳定性），同一台设备、两个版本交替测量：
//   · 包体：两个 APK 文件大小
//   · 冷启动：am start -S -W 的 TotalTime（进程创建到首帧），每轮 N 次丢弃第 1 次，取中位数 / P90
//   · 启动期 CPU：冷启动后 10 秒内进程累计 CPU 时间 ÷ 10 秒（占单核百分比）
//   · 稳定期 CPU：启动 steadyAfter 秒（默认 30，启动期工作基本结束）后再测 cpuSec 秒内的 CPU 时间增量 ÷ cpuSec
//   · 内存：稳定期结束时 dumpsys meminfo 的 TOTAL PSS，隔 3 秒取 3 次的中位数（单次会受 GC / 内存整理时机影响）
//   · 稳定性：同一随机种子的 Monkey 随机操作，统计崩溃 / 无响应
//   两个版本按轮交替（同包名不能共存，每轮重装），抵消设备与宿主机负载随时间的波动。阈值默认按常见 RFP：
//   冷启动 ≤ +300 ms、包体 ≤ +20%、CPU ≤ +5 个百分点、内存 ≤ +10%、崩溃 / 无响应不多于原版。
//   · 帧率（fps 秒，游戏招标 GM-160）：稳定期从 SurfaceFlinger 取应用图层的逐帧显示时间戳（dumpsys SurfaceFlinger --latency，每秒取一次、
//     按时间戳去重合并；游戏优先 SurfaceView 图层），算平均 FPS、P50 / P95 帧间隔、长帧比例（帧间隔 > 2 × 中位数）；平均 FPS 下降 ≤ 5%
import { spawnSync } from 'child_process'
import { statSync } from 'fs'
import { join } from 'path'
import { androidTools } from './apk.mjs'

export const DEFAULT_THRESHOLDS = { startMs: 300, sizePct: 20, cpuPts: 5, memPct: 10, fpsPct: 5 }
/** 各项超标时的来源与可选调整（数据：NewPipe 0.29.3，Android 13 模拟器；默认加固 vs 关闭函数抽取） */
const ADVICE = {
  '内存（PSS）增幅': '主要来自两部分：① 业务 DEX 解密后在匿名内存里的副本（约等于 DEX 总大小，整体加壳的固有开销，原版是可共享、可回收的文件映射）；② 函数抽取的回填表（约等于被抽取指令的大小）。策略 {"android":{"extract":false}} 关闭函数抽取可去掉第 ② 部分——实测 NewPipe 内存增幅 18.4% → 9.1%；代价是少一层防内存 dump（DEX 头与结构表抹除仍在）',
  '启动期 CPU 增幅': '主要来自启动时解密业务 DEX、函数抽取回填、全文件完整性校验。关闭函数抽取（{"android":{"extract":false}}）实测 NewPipe 启动期 CPU 增幅 6.2 → 4.9 个百分点、冷启动增量 183 → 79 ms；也可关闭全文件完整性校验（{"android":{"fileIntegrity":false}}，签名校验仍在）',
  '冷启动增量': '同「启动期 CPU」：关闭函数抽取最有效（NewPipe 实测 183 → 79 ms）；代码虚拟化 / Java2C 只选核心算法，不要选启动路径上的高频方法',
  '稳定期 CPU 增幅': '后台检测按 intervalSeconds（默认 15 秒）一轮；可在策略 runtime.intervalSeconds 调大，或把不需要的检测项设为 ignore',
  '包体增量': '固定开销约 0.4～0.8 MB（壳 DEX + 原生核心，按 ABI 计）；大应用里主要来自 DEX 字符串加密的解密调用，可把大型第三方库加入 android.stringExclude',
  '稳定性（崩溃 / 无响应）': '先用 adb logcat 查看崩溃堆栈（崩溃堆栈可用 shield restack 还原），多数为某项检测处置为「退出」或兼容性问题',
  '平均帧率下降': '帧率主要受运行期检测频率与资源解密影响：把 runtime.intervalSeconds 调大；Unity 资源加密按读取解密，只影响加载阶段，若加载时卡顿明显可用 android.unity.assetsExclude 排除频繁流式读取的大文件（如视频）',
  '启动后界面与原版一致': '加固版停在了原版不会出现的界面：查 logcat 的异常（例如应用自带 SQLite 与 SQLite 落盘加密冲突、某项检测处置为「阻断」）'
}
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
/** 应用的 SurfaceFlinger 候选图层（按优先级）：SurfaceView 的 BLAST 缓冲层（Android 12+，游戏实际出帧的层）→ SurfaceView → 带 BLAST 的应用层 → 应用层 */
export function layersOf(list, pkg) {
  const ls = list.split('\n').map((l) => l.trim()).filter((l) => l.includes(pkg) && !/Background|Bounds for|InputSink|Splash|Starting|^ActivityRecord/.test(l))
  const rank = (l) => (/^SurfaceView/.test(l) ? 0 : 2) + (/\(BLAST\)/.test(l) ? 0 : 1)
  return [...ls].sort((a, b) => rank(a) - rank(b))
}
export const layerOf = (list, pkg) => layersOf(list, pkg)[0] || ''
/** 帧统计：逐帧实际显示时间戳（ns，升序、去重）→ { frames, fps, p50, p95（毫秒）, longPct } */
export function frameStats(ts) {
  const t = [...new Set(ts)].filter((x) => x > 0 && x < 9e18).sort((a, b) => a - b)
  if (t.length < 10) return null
  const iv = []
  for (let i = 1; i < t.length; i++) iv.push((t[i] - t[i - 1]) / 1e6)
  const sorted = [...iv].sort((a, b) => a - b)
  const q = (p) => sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))]
  const p50 = q(0.5)
  const span = (t[t.length - 1] - t[0]) / 1e9
  return { frames: t.length, fps: +((t.length - 1) / span).toFixed(1), p50: +p50.toFixed(1), p95: +q(0.95).toFixed(1), longPct: +((iv.filter((x) => x > 2 * p50).length / iv.length) * 100).toFixed(1) }
}
const median = (a) => (a.length ? [...a].sort((x, y) => x - y)[a.length >> 1] : NaN)
const p90 = (a) => (a.length ? [...a].sort((x, y) => x - y)[Math.min(a.length - 1, Math.floor(a.length * 0.9))] : NaN)

function badging(apk) {
  const t = androidTools()
  const aapt = join(t.zipalign, '..', 'aapt')
  const out = spawnSync(aapt, ['dump', 'badging', apk], { encoding: 'utf8', maxBuffer: 64 << 20 }).stdout || ''
  const pkg = (/^package: name='([^']+)'/m.exec(out) || [])[1]
  const act = (/^launchable-activity: name='([^']+)'/m.exec(out) || [])[1]
  if (!pkg || !act) throw new Error(`读不出包名 / 启动页：${apk}`)
  return { pkg, act }
}

/**
 * orig / hard：两个 APK 路径（包名必须相同）；serial：adb 设备；返回 { device, data, rows, verdicts, ok, md, json }
 */
export function perfCompare({ orig, hard, serial, rounds = 3, starts = 6, cpuSec = 20, steadyAfter = 30, monkey = 500, seed = 4242, fps = 0, thresholds = {}, log = () => {} }) {
  const T = { ...DEFAULT_THRESHOLDS, ...thresholds }
  const adb = (...a) => spawnSync('adb', ['-s', serial, ...a], { encoding: 'utf8', maxBuffer: 64 << 20 }).stdout || ''
  if (!/device/.test(spawnSync('adb', ['-s', serial, 'get-state'], { encoding: 'utf8' }).stdout || '')) throw new Error(`设备 ${serial} 不在线`)
  const b0 = badging(orig)
  const b1 = badging(hard)
  if (b0.pkg !== b1.pkg) throw new Error(`两个包的包名不同（${b0.pkg} / ${b1.pkg}），不是同一应用的加固前后版本`)
  const pkg = b0.pkg
  const hz = +adb('shell', 'getconf', 'CLK_TCK').trim() || 100
  const ticks = (pid) => {
    const f = adb('shell', 'cat', `/proc/${pid}/stat`).trim()
    const rest = f.slice(f.lastIndexOf(')') + 2).split(' ')
    return +rest[11] + +rest[12] // utime + stime（字段 14、15）
  }
  const pidOf = () => adb('shell', 'pidof', pkg).trim().split(/\s+/)[0]
  // 测量期间保持亮屏（屏幕熄灭后应用不出帧、进后台，帧率 / CPU 都会失真），结束后恢复原设置
  const stayOn0 = adb('shell', 'settings', 'get', 'global', 'stay_on_while_plugged_in').trim()
  adb('shell', 'svc', 'power', 'stayon', 'true')
  adb('shell', 'input', 'keyevent', 'KEYCODE_WAKEUP')
  const variants = [
    { name: '原版', apk: orig, act: b0.act, start: [], cpuStart: [], cpuSteady: [], pss: [], tops: [], frames: [] },
    { name: '加固版', apk: hard, act: b1.act, start: [], cpuStart: [], cpuSteady: [], pss: [], tops: [], frames: [] }
  ]
  const comp = (v) => `${pkg}/${v.act.startsWith(pkg) ? v.act.slice(pkg.length) : v.act}`
  for (let r = 0; r < rounds; r++) {
    for (const v of variants) {
      log(`第 ${r + 1}/${rounds} 轮：${v.name}`)
      adb('uninstall', pkg)
      const ins = adb('install', '-r', '-g', v.apk)
      if (!/Success/.test(ins)) throw new Error(`${v.name}安装失败：${ins.trim().slice(-200)}`)
      for (let i = 0; i < starts; i++) {
        const o = adb('shell', 'am', 'start', '-S', '-W', '-n', comp(v))
        const m = /TotalTime:\s*(\d+)/.exec(o)
        if (m && i > 0) v.start.push(+m[1])
        sleep(1500)
        // 冷启动后停在哪个界面（第 2 次起才暴露「首次启动写的数据第二次读不了」一类问题）
        const top = (/(?:topResumedActivity|mResumedActivity)[^\n]*?\/([\w.$]+)/.exec(adb('shell', 'dumpsys', 'activity', 'activities')) || [])[1]
        if (top) v.tops.push(top)
      }
      // CPU / 内存：再冷启动一次，按时间窗读进程 CPU 时间
      adb('shell', 'am', 'force-stop', pkg)
      sleep(1000)
      adb('shell', 'am', 'start', '-W', '-n', comp(v))
      sleep(10000)
      const pid = pidOf()
      if (!pid) throw new Error(`${v.name}启动后进程不在（可能被防护退出：测性能请在策略里把模拟器 / Root 等检测设为 report）`)
      const t10 = ticks(pid)
      v.cpuStart.push((t10 / hz / 10) * 100)
      if (steadyAfter > 10) sleep((steadyAfter - 10) * 1000)
      const t1 = ticks(pid)
      sleep(cpuSec * 1000)
      const t2 = ticks(pid)
      v.cpuSteady.push(((t2 - t1) / hz / cpuSec) * 100)
      const ps = []
      for (let k = 0; k < 3; k++) {
        if (k) sleep(3000)
        const mi = adb('shell', 'dumpsys', 'meminfo', pkg)
        const pss = (/TOTAL PSS:\s*(\d+)/.exec(mi) || /^\s*TOTAL\s+(\d+)/m.exec(mi) || [])[1]
        if (pss) ps.push(+pss)
      }
      if (ps.length) v.pss.push(median(ps))
      // 帧率：稳定期逐帧显示时间戳（--latency 每次只给最近 128 帧，每秒取一次合并）
      if (fps > 0) {
        adb('shell', 'input', 'keyevent', 'KEYCODE_WAKEUP')
        // 逐个试候选图层，取第一个真有帧数据的（Android 12+ 的 SurfaceView 容器层没有帧，出帧的是它的 BLAST 层）
        const q = (l) => `'${l.replace(/'/g, "'\\\\''")}'`
        const frameLines = (l) => adb('shell', 'dumpsys', 'SurfaceFlinger', '--latency', q(l)).split('\n').slice(1).filter((x) => +(x.trim().split(/\s+/)[1] || 0) > 0).length
        const layer = layersOf(adb('shell', 'dumpsys', 'SurfaceFlinger', '--list'), pkg).find((l) => frameLines(l) >= 10) || ''
        const ts = []
        for (let k = 0; layer && k < fps; k++) {
          const out = adb('shell', 'dumpsys', 'SurfaceFlinger', '--latency', q(layer))
          for (const l of out.split('\n').slice(1)) {
            const c = l.trim().split(/\s+/)
            if (c.length >= 3 && +c[1] > 0) ts.push(+c[1])
          }
          sleep(1000)
        }
        const st = frameStats(ts)
        if (st) v.frames.push({ ...st, layer })
        else log(`${v.name}：没取到帧数据（图层 ${layer || '未找到'}）`)
      }
      adb('shell', 'am', 'force-stop', pkg)
    }
  }
  // 稳定性：同一种子的 Monkey
  for (const v of variants) {
    log(`Monkey ${monkey} 次随机操作：${v.name}`)
    adb('uninstall', pkg)
    adb('install', '-r', '-g', v.apk)
    const o = adb('shell', 'monkey', '-p', pkg, '-s', String(seed), '--throttle', '80', '--pct-syskeys', '0', '--pct-anyevent', '0', '--ignore-security-exceptions', '-v', String(monkey))
    v.crash = (o.match(/\/\/ CRASH:/g) || []).length
    v.anr = (o.match(/\/\/ NOT RESPONDING:|ANR in /g) || []).length
    v.monkeyDone = /Events injected:\s*(\d+)/.exec(o)?.[1] || '0'
    adb('shell', 'am', 'force-stop', pkg)
  }
  adb('uninstall', pkg)
  adb('shell', 'settings', 'put', 'global', 'stay_on_while_plugged_in', /^\d+$/.test(stayOn0) ? stayOn0 : '0')
  const size = [statSync(orig).size, statSync(hard).size]
  const fmed = (v, k) => (v.frames.length ? median(v.frames.map((f) => f[k])) : null)
  const rows = variants.map((v, i) => ({ name: v.name, sizeKB: Math.round(size[i] / 1024), startMed: median(v.start), startP90: p90(v.start), samples: v.start.length, cpuStart: +median(v.cpuStart).toFixed(1), cpuSteady: +median(v.cpuSteady).toFixed(1), pssMB: +(median(v.pss) / 1024).toFixed(1), crash: v.crash, anr: v.anr, monkey: v.monkeyDone, fps: fmed(v, 'fps'), p50: fmed(v, 'p50'), p95: fmed(v, 'p95'), longPct: fmed(v, 'longPct'), frames: v.frames.reduce((a, f) => a + f.frames, 0), layer: v.frames[0]?.layer || '' }))
  const [o, h] = rows
  const pct = (a, b) => ((b - a) / a) * 100
  const seen0 = new Set(variants[0].tops)
  const odd = [...new Set(variants[1].tops.filter((t) => !seen0.has(t)))]
  const verdicts = [
    { item: '启动后界面与原版一致', value: odd.length ? `出现原版没有的界面 ${odd.join('、')}` : `一致（${[...seen0].join('、') || '—'}）`, unit: '', limit: '与原版相同', ok: !odd.length && variants[1].tops.length > 0, note: odd.length ? '加固版启动后停在错误页 / 安全提示页等原版不会出现的界面：先排查功能问题（查 logcat），性能数字此时没有参考价值' : '' },
    { item: '冷启动增量', value: h.startMed - o.startMed, unit: 'ms', limit: T.startMs, ok: h.startMed - o.startMed <= T.startMs },
    { item: '包体增量', value: +pct(size[0], size[1]).toFixed(1), unit: '%', limit: T.sizePct, ok: pct(size[0], size[1]) <= T.sizePct, note: size[0] < 1 << 20 ? '原包小于 1 MB：加固的固定开销（原生核心约 0.8 MB）在比例上被放大，按绝对增量看' : '' },
    { item: '启动期 CPU 增幅', value: +(h.cpuStart - o.cpuStart).toFixed(1), unit: '个百分点', limit: T.cpuPts, ok: h.cpuStart - o.cpuStart <= T.cpuPts },
    { item: '稳定期 CPU 增幅', value: +(h.cpuSteady - o.cpuSteady).toFixed(1), unit: '个百分点', limit: T.cpuPts, ok: h.cpuSteady - o.cpuSteady <= T.cpuPts },
    { item: '内存（PSS）增幅', value: +pct(o.pssMB, h.pssMB).toFixed(1), unit: '%', limit: T.memPct, ok: pct(o.pssMB, h.pssMB) <= T.memPct, note: `绝对增量 ${(h.pssMB - o.pssMB).toFixed(1)} MB；DEX 加壳后业务 DEX 解密在匿名内存里（原版是可共享、可回收的文件映射），这部分约等于 DEX 大小，属于整体加壳的固有开销${o.pssMB < 60 ? '；原版内存小，比例被放大' : ''}` },
    { item: '稳定性（崩溃 / 无响应）', value: `${h.crash} / ${h.anr}`, unit: '次', limit: `≤ 原版 ${o.crash} / ${o.anr}`, ok: h.crash <= o.crash && h.anr <= o.anr },
    ...(fps > 0 ? [o.fps && h.fps ? { item: '平均帧率下降', value: +(((o.fps - h.fps) / o.fps) * 100).toFixed(1), unit: '%', limit: T.fpsPct, ok: ((o.fps - h.fps) / o.fps) * 100 <= T.fpsPct, note: `P95 帧间隔 ${o.p95} → ${h.p95} ms，长帧 ${o.longPct}% → ${h.longPct}%` } : { item: '平均帧率下降', value: '没取到帧数据', unit: '', limit: `≤ ${T.fpsPct} %`, ok: false, note: '应用没有可见图层（被防护退出 / 不在前台）' }] : [])
  ]
  const device = `${adb('shell', 'getprop', 'ro.product.model').trim()} / Android ${adb('shell', 'getprop', 'ro.build.version.release').trim()}（${adb('shell', 'getprop', 'ro.product.cpu.abi').trim()}）`
  const ok = verdicts.every((x) => x.ok)
  const md = `# 加固前后性能对比：${pkg}

> 设备：${device}；生成时间：${new Date().toISOString().slice(0, 16).replace('T', ' ')}；方法：两个版本按轮交替测 ${rounds} 轮（每轮重装），每轮冷启动 ${starts} 次丢弃第 1 次；CPU 为占单核百分比（启动期 = 冷启动后 10 秒累计，稳定期 = 启动 ${steadyAfter} 秒后的 ${cpuSec} 秒）；内存为稳定期结束时 TOTAL PSS（隔 3 秒 3 次取中位数）；稳定性为同一种子（${seed}）Monkey ${monkey} 次随机操作${fps > 0 ? `；帧率为稳定期 ${fps} 秒内 SurfaceFlinger 逐帧显示时间戳（每轮取中位数）` : ''}。

| 指标 | 原版 | 加固版 |
|---|---|---|
| 安装包大小 | ${o.sizeKB} KB | ${h.sizeKB} KB |
| 冷启动中位数 / P90（${o.samples} 个样本） | ${o.startMed} / ${o.startP90} ms | ${h.startMed} / ${h.startP90} ms |
| 启动期 CPU | ${o.cpuStart}% | ${h.cpuStart}% |
| 稳定期 CPU | ${o.cpuSteady}% | ${h.cpuSteady}% |
| 内存 PSS | ${o.pssMB} MB | ${h.pssMB} MB |
| Monkey 崩溃 / 无响应（完成事件数） | ${o.crash} / ${o.anr}（${o.monkey}） | ${h.crash} / ${h.anr}（${h.monkey}） |
${fps > 0 ? `| 平均帧率（FPS） | ${o.fps ?? '—'} | ${h.fps ?? '—'} |
| 帧间隔 P50 / P95 | ${o.p50 ?? '—'} / ${o.p95 ?? '—'} ms | ${h.p50 ?? '—'} / ${h.p95 ?? '—'} ms |
| 长帧比例（> 2 × 中位帧间隔） | ${o.longPct ?? '—'}% | ${h.longPct ?? '—'}% |
| 统计帧数（图层） | ${o.frames}（${o.layer || '—'}） | ${h.frames}（${h.layer || '—'}） |
` : ''}
| 考核项 | 实测 | 阈值 | 结论 |
|---|---|---|---|
${verdicts.map((x) => `| ${x.item} | ${x.value} ${x.unit} | ${typeof x.limit === 'number' ? `≤ ${x.limit} ${x.unit}` : x.limit} | ${x.ok ? '✔ 达标' : `✖ 超出${x.note ? `（${x.note}）` : ''}`} |`).join('\n')}

${ok ? '' : `## 超标项的来源与可选调整

${verdicts.filter((x) => !x.ok).map((x) => `- **${x.item}**：${ADVICE[x.item] || '请结合 logcat 排查'}`).join('\n')}

调整后用本命令复测确认。安全强度与资源占用需要按业务取舍：核心资产多的应用建议保持默认，对内存 / 启动考核严格的再按上面逐项关闭。

`}说明：模拟器与真机绝对数值不同，相对开销大致一致；正式对外数据建议在客户指定的真机上用本命令复测（\`shield perf 原包.apk 加固包.apk --serial 设备号\`）。
`
  return { device, pkg, rows, verdicts, ok, md, json: { device, pkg, thresholds: T, rows, verdicts, ok } }
}
