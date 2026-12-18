// H-04 统计报表 / H-06 结果可视化：每次加固生成 JSON + HTML 报告，并追加到 reports/history.jsonl 供统计。
import { appendFileSync, existsSync, readFileSync, writeFileSync } from 'fs'
import { join } from 'path'
import { SHIELD_DIR, ensureDir } from './util.mjs'

export const REPORTS_DIR = process.env.SHIELD_REPORTS_DIR || join(SHIELD_DIR, 'reports')

const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c])

export function writeReport(rep) {
  ensureDir(REPORTS_DIR)
  const stamp = rep.createdAt.replace(/[:.]/g, '-')
  const base = join(REPORTS_DIR, `${stamp}-${rep.kind}-${rep.buildId || 'scan'}`)
  writeFileSync(`${base}.json`, JSON.stringify(rep, null, 2))
  writeFileSync(`${base}.html`, html(rep))
  // 服务器任务：同时存一份到任务目录（按任务下载报告，CI 归档用）
  if (process.env.SHIELD_REPORT_COPY) {
    ensureDir(process.env.SHIELD_REPORT_COPY)
    const cb = join(process.env.SHIELD_REPORT_COPY, `${stamp}-${rep.kind}-${rep.buildId || 'scan'}`)
    writeFileSync(`${cb}.json`, JSON.stringify(rep, null, 2))
    writeFileSync(`${cb}.html`, html(rep))
  }
  appendFileSync(join(REPORTS_DIR, 'history.jsonl'), JSON.stringify({ createdAt: rep.createdAt, kind: rep.kind, buildId: rep.buildId, ok: rep.ok, errors: rep.errors, warns: rep.warns, ms: rep.ms, target: rep.target }) + '\n')
  return `${base}.html`
}

export function history() {
  const f = join(REPORTS_DIR, 'history.jsonl')
  if (!existsSync(f)) return []
  return readFileSync(f, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l))
}

export function stats() {
  const h = history()
  const by = (k) => h.filter((x) => x.kind === k)
  return {
    total: h.length,
    prepare: by('prepare').length,
    scans: h.filter((x) => x.kind !== 'prepare').length,
    failed: h.filter((x) => !x.ok).length,
    lastAt: h.at(-1)?.createdAt || null,
    avgPrepareSec: by('prepare').length ? +(by('prepare').reduce((a, x) => a + (x.ms || 0), 0) / by('prepare').length / 1000).toFixed(1) : 0
  }
}

function html(rep) {
  const row = (x) => `<tr class="${x.level}"><td>${{ error: '✖ 错误', warn: '! 提示', ok: '✔ 通过' }[x.level]}</td><td>${esc(x.id)}</td><td>${esc(x.msg)}</td></tr>`
  const files = (rep.obfuscate?.files || [])
    .map((f) => `<tr><td>${esc(f.file)}</td><td>${f.kind}</td><td>${(f.before / 1024).toFixed(0)} KB</td><td>${(f.after / 1024).toFixed(0)} KB</td><td>${f.woven || ''}</td><td>${(f.ms / 1000).toFixed(1)}s</td></tr>`)
    .join('')
  const shell = (rep.shell?.files || []).map((f) => `<tr><td>${esc(f.file)}</td><td>${esc(f.id)}.bin</td><td>${(f.size / 1024).toFixed(0)} KB</td></tr>`).join('')
  return `<!doctype html><html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>加固报告</title>
<style>
:root{--bg:#fff;--fg:#1d2433;--mut:#6b7280;--line:#e5e7eb;--ok:#15803d;--warn:#b45309;--err:#b91c1c;--card:#f8fafc}
@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--fg:#e5e7eb;--mut:#9ca3af;--line:#262b35;--ok:#4ade80;--warn:#fbbf24;--err:#f87171;--card:#161a21}}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.6 -apple-system,"PingFang SC","Microsoft YaHei",sans-serif}
main{max-width:1000px;margin:0 auto;padding:24px 16px}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 8px}
.mut{color:var(--mut)}.kpi{display:flex;gap:12px;flex-wrap:wrap;margin-top:16px}.kpi div{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 14px;min-width:120px}
.kpi b{display:block;font-size:20px}table{width:100%;border-collapse:collapse;font-size:13px}td,th{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top;word-break:break-all}
tr.error td:first-child{color:var(--err)}tr.warn td:first-child{color:var(--warn)}tr.ok td:first-child{color:var(--ok)}.wrap{overflow-x:auto}
</style></head><body><main>
<h1>${rep.ok ? '✔' : '✖'} 加固报告 · ${esc(rep.kind)}</h1>
<div class="mut">构建 ${esc(rep.buildId || '-')} · ${esc(rep.createdAt)} · 目标 ${esc(rep.target || '')} · SLB-Shield ${esc(rep.version)}</div>
<div class="kpi"><div><span class="mut">错误</span><b>${rep.errors}</b></div><div><span class="mut">提示</span><b>${rep.warns}</b></div><div><span class="mut">耗时</span><b>${((rep.ms || 0) / 1000).toFixed(1)}s</b></div>
${rep.obfuscate ? `<div><span class="mut">混淆文件</span><b>${rep.obfuscate.files.length}</b></div><div><span class="mut">织入检测因子</span><b>${rep.obfuscate.woven}</b></div>` : ''}
${rep.sizeDelta != null ? `<div><span class="mut">体积变化</span><b>${(rep.sizeDelta / 1048576).toFixed(2)} MB</b></div>` : ''}</div>
<h2>检查结果</h2><div class="wrap"><table><tr><th>级别</th><th>项</th><th>说明</th></tr>${(rep.findings || []).map(row).join('')}</table></div>
${files ? `<h2>混淆</h2><div class="wrap"><table><tr><th>文件</th><th>强度</th><th>混淆前</th><th>混淆后</th><th>织入</th><th>耗时</th></tr>${files}</table></div>` : ''}
${shell ? `<h2>加壳</h2><p class="mut">加载器 ${esc(rep.shell.loader)}（sha256 ${esc(rep.shell.loaderHash.slice(0, 16))}…）</p><div class="wrap"><table><tr><th>原文件</th><th>密文</th><th>原大小</th></tr>${shell}</table></div>` : ''}
${rep.assets ? `<h2>资产识别</h2><p class="mut">按代码行为分级（${rep.assets.mode === 'apply' ? '已按级别加固' : '只列清单，策略 assets.mode = "apply" 自动按级别加固'}）：核心 ${rep.assets.counts.core}、重要 ${rep.assets.counts.important}、基础 ${rep.assets.counts.basic}</p><div class="wrap"><table><tr><th>级别</th><th>方法与依据</th></tr>${[...rep.assets.core.map((x) => ['核心', x]), ...rep.assets.important.map((x) => ['重要', x])].map(([g, x]) => `<tr><td>${g}</td><td>${esc(x)}</td></tr>`).join('')}</table></div>` : ''}
${rep.policySummary ? `<h2>策略</h2><div class="wrap"><table>${Object.entries(rep.policySummary).map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`).join('')}</table></div>` : ''}
</main></body></html>`
}
