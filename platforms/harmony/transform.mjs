// ArkTS（.ets / .ts）源到源加固：字符串加密、控制流平坦化、虚假控制流（不透明谓词）。
// 用 DevEco SDK 自带的 ArkTS 版 TypeScript 编译器解析（支持 struct / 装饰器 / UI 声明式语法），按语法树精确定位。
// 生成的代码遵守 ArkTS 严格模式：显式类型、无 any、无解构、无索引签名。
import { createRequire } from 'module'
import { existsSync } from 'fs'
import { randomBytes } from 'crypto'

const SDK_TS = [
  process.env.DEVECO_SDK_HOME && `${process.env.DEVECO_SDK_HOME}/default/openharmony/ets/build-tools/ets-loader/node_modules/typescript/lib/typescript.js`,
  '/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/ets/build-tools/ets-loader/node_modules/typescript/lib/typescript.js'
].filter(Boolean)
let tsMod = null
export function arkts() {
  if (tsMod) return tsMod
  const f = SDK_TS.find((p) => existsSync(p))
  if (!f) throw new Error('找不到 DevEco SDK 里的 ArkTS 编译器（设置 DEVECO_SDK_HOME）')
  tsMod = createRequire(import.meta.url)(f)
  return tsMod
}

const r31 = () => randomBytes(4).readUInt32LE(0) & 0x7fffffff
const rid = () => randomBytes(4).toString('hex')
const UI_DECORATORS = new Set(['Builder', 'Styles', 'Extend', 'AnimatableExtend', 'LocalBuilder', 'Computed', 'Monitor', 'Watch'])

function decoratorNames(ts, node) {
  const ds = (ts.getDecorators ? ts.getDecorators(node) : node.decorators) || []
  return ds.map((d) => {
    const e = d.expression
    return ts.isCallExpression(e) ? e.expression.getText() : e.getText()
  })
}

/** 字符串能否替换：排除装饰器、类型位置、import、枚举值、属性名、资源引用等必须是字面量的位置 */
function replaceable(ts, node) {
  const p = node.parent
  if (!p) return false
  if ((ts.isImportDeclaration(p) || ts.isExportDeclaration(p)) && p.moduleSpecifier === node) return false
  if (ts.isExternalModuleReference?.(p)) return false
  if (ts.isEnumMember(p)) return false
  if ((ts.isPropertyAssignment(p) || ts.isPropertyDeclaration(p) || ts.isPropertySignature(p) || ts.isMethodDeclaration(p) || ts.isEnumMember(p) || ts.isGetAccessor(p) || ts.isSetAccessor(p)) && p.name === node) return false
  if (ts.isCallExpression(p) && ts.isIdentifier(p.expression) && /^\$(r|rawfile)$/.test(p.expression.text)) return false
  if (ts.isCallExpression(p) && p.expression.kind === ts.SyntaxKind.ImportKeyword) return false
  if (ts.isLiteralTypeNode(p)) return false
  // 系统接口的字面量类型参数：事件名（xxx.on('windowEvent', …) / off / once / emit）与已知要求字面量联合类型的接口参数，改成解密调用会编译失败
  if (ts.isCallExpression(p) && ts.isPropertyAccessExpression(p.expression)) {
    const m = p.expression.name.text
    if (/^(on|off|once|emit)$/.test(m) && p.arguments[0] === node) return false
    if (/^(getAccessibilityExtensionList|createAsyKeyGenerator|createVerify|createSign|createCipher|createMac|createMd|createSymKeyGenerator|getValueSync|requestPermissionsFromUser)$/.test(m)) return false
  }
  for (let a = p; a; a = a.parent) {
    if (ts.isDecorator(a)) return false
    if (ts.isTypeNode(a) && !ts.isExpressionWithTypeArguments(a)) return false
    if (ts.isImportDeclaration(a) || ts.isExportDeclaration(a)) return false
    if (ts.isEnumDeclaration(a)) return false
    if (ts.isModuleDeclaration(a)) return false
  }
  return true
}

/** 语句里是否有会跳出到外层的 break / continue（被语句内部的循环 / switch 吃掉的不算） */
function escapesLoop(ts, stmt) {
  let bad = false
  const visit = (n, inner) => {
    if (bad) return
    if (ts.isFunctionLike(n) || ts.isClassLike(n)) return
    if ((ts.isBreakStatement(n) || ts.isContinueStatement(n)) && (!inner || n.label)) bad = true
    const loop = ts.isIterationStatement(n, false) || ts.isSwitchStatement(n)
    ts.forEachChild(n, (c) => visit(c, inner || loop))
  }
  visit(stmt, ts.isIterationStatement(stmt, false) || ts.isSwitchStatement(stmt))
  return bad
}

function flattenable(ts, s) {
  const K = ts.SyntaxKind
  if (![K.ExpressionStatement, K.IfStatement, K.ForStatement, K.ForOfStatement, K.ForInStatement, K.WhileStatement, K.DoStatement, K.SwitchStatement, K.TryStatement, K.Block].includes(s.kind)) return false
  if (ts.isExpressionStatement(s) && ts.isCallExpression(s.expression) && s.expression.expression.kind === K.SuperKeyword) return false
  if (escapesLoop(ts, s)) return false
  let yields = false
  const v = (n) => {
    if (yields || ts.isFunctionLike(n)) return
    if (ts.isYieldExpression(n)) yields = true
    ts.forEachChild(n, v)
  }
  v(s)
  return !yields
}

/** 箭头函数体里有没有组件声明（语句的调用链根是大写开头的函数调用，如 Text('a').fontSize(12)、Column() { … }、ForEach(…)）：有就是界面构建闭包，不能改写 */
function hasUiStatement(ts, body) {
  let ui = false
  const root = (e) => {
    while (e && (ts.isCallExpression(e) || ts.isPropertyAccessExpression(e) || ts.isNonNullExpression?.(e) || ts.isParenthesizedExpression(e))) {
      if (ts.isCallExpression(e) && ts.isIdentifier(e.expression)) return e.expression.text
      e = e.expression
    }
    return ts.isIdentifier(e) ? '' : ''
  }
  const v = (n) => {
    if (ui) return
    if (ts.isExpressionStatement(n) && /^[A-Z]/.test(root(n.expression))) ui = true
    // ArkTS 尾随闭包写法 Column() { … } 解析后不是普通调用：遇到 EtsComponentExpression 等组件节点一律视为界面
    if (/Ets|Struct/.test(ts.SyntaxKind[n.kind] || '')) ui = true
    if (!ui) ts.forEachChild(n, v)
  }
  v(body)
  return ui
}

/** 可加固的函数体：普通函数 / 方法（含 struct 里的非 UI 方法），跳过 build()、UI 构建装饰器、构造函数、生成器。
 *  箭头函数（块体）：
 *    · 位于已收集的普通函数里：由「嵌套平坦化」处理，这里不重复收集；
 *    · 位于 build() / @Builder 等界面函数里：只收集事件回调——作为 .onXxx(…) 属性方法参数的箭头函数（onClick / onChange / onAppear …），
 *      里面是普通业务代码；ForEach 条目生成、bindMenu / bindPopup 等 CustomBuilder 闭包是组件声明，不动；
 *    · 其他位置（类属性、模块顶层、struct 成员初始化）：收集；
 *    · 任何位置的箭头函数体里只要出现组件声明语句就跳过 */
function bodies(ts, sf) {
  const out = []
  const visit = (n, ctx) => {
    let next = ctx
    if ((ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n) || ts.isFunctionExpression(n)) && n.body && ts.isBlock(n.body) && !n.asteriskToken) {
      const name = n.name ? n.name.getText() : ''
      const decos = decoratorNames(ts, n)
      const inStruct = n.parent && (n.parent.kind === ts.SyntaxKind.StructDeclaration)
      const ui = decos.some((d) => UI_DECORATORS.has(d)) || (inStruct && name === 'build')
      if (!ui) out.push({ node: n, body: n.body, key: `${name}@${n.parent?.name?.getText?.() || ''}:${n.parameters.map((p) => p.name.getText()).join(',')}` })
      next = ui ? 'ui' : ctx === 'ui' ? 'ui' : 'fn'
    } else if (ts.isArrowFunction(n) && n.body && ts.isBlock(n.body) && ctx !== 'fn') {
      const p = n.parent
      const handler = p && ts.isCallExpression(p) && p.arguments.includes(n) && ts.isPropertyAccessExpression(p.expression) && /^on[A-Z]/.test(p.expression.name.text)
      if ((ctx !== 'ui' || handler) && n.body.statements.length && !hasUiStatement(ts, n.body)) {
        const lc = sf.getLineAndCharacterOfPosition(n.getStart())
        out.push({ node: n, body: n.body, arrow: true, ui: ctx === 'ui', key: `=>@${lc.line + 1}:${lc.character}` })
        next = 'fn' // 它里面再嵌套的箭头函数交给嵌套平坦化
      }
    }
    ts.forEachChild(n, (c) => visit(c, next))
  }
  visit(sf, '')
  return out
}

/**
 * 单文件变换。ex = { strings:Set<原始偏移>, noCff:Set<函数key>, noAll:Set<函数key> }
 * 返回 { code, table, stats }
 */
export function transformArkTS(src, fileName, ex, opts = {}) {
  const ts = arkts()
  const kind = ts.ScriptKind.ETS ?? ts.ScriptKind.TS
  const sf = ts.createSourceFile(fileName, src, ts.ScriptTarget.Latest, true, fileName.endsWith('.ets') ? kind : ts.ScriptKind.TS)
  const tag = `SLB_${rid()}`
  const stats = { strings: 0, cff: 0, cffStmts: 0, op: 0, renamed: 0, numbers: 0, mba: 0 }
  const fns = bodies(ts, sf)
  const fnOf = (pos) => fns.filter((f) => pos > f.body.getStart() && pos < f.body.end).sort((a, b) => a.body.end - a.body.getStart() - (b.body.end - b.body.getStart()))[0]

  // 0. 硬编码密钥白盒化（E-05，免改源码）：识别出的密钥字面量换成 SlbKeys.s(i) / SlbKeys.b(i)，
  //    密钥以「白盒 CTR 密文」存放在模块的 SlbKeys.ets 里，用到时才由白盒表还原（表里没有密钥）
  const table = []
  const strEdits = []
  const keyRefs = []
  const keyRanges = []
  let keysUsed = false
  if (opts.keyVault && opts.keysImport) {
    ex.keys ??= new Set()
    for (const k of findKeyNodes(ts, sf)) {
      const n = k.node
      const start = n.getStart()
      const fn = fnOf(start)
      if (ex.keys.has(start) || (fn && ex.noAll.has(fn.key))) continue
      if (k.kind === 's' && !replaceable(ts, n)) continue
      if (strEdits.some((e) => e.start < n.end && start < e.end)) continue
      const id = opts.keyVault.add(k.kind, k.bytes, { file: fileName, line: sf.getLineAndCharacterOfPosition(start).line + 1, why: k.why })
      strEdits.push({ start, end: n.end, text: `SlbKeys.${k.kind}(${id})` })
      keyRefs.push({ id, off: start })
      keyRanges.push([start, n.end])
      keysUsed = true
      stats.keys = (stats.keys || 0) + 1
    }
  }
  const inKey = (p) => keyRanges.some(([s, e]) => p >= s && p < e)
  opts = { ...opts, inKey }

  // 1. 字符串
  if (opts.strings !== false) {
    const visit = (n) => {
      if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) {
        const start = n.getStart()
        if (inKey(start)) return
        const fn = fnOf(start)
        const excluded = (opts.stringExclude || []).some((re) => re.test(n.text))
        if (!excluded && !ex.strings.has(start) && !(fn && ex.noAll.has(fn.key)) && replaceable(ts, n)) {
          const idx = table.length
          table.push({ val: n.text, off: start })
          strEdits.push({ start, end: n.end, text: `${tag}.s(${idx})` })
          stats.strings++
        }
      }
      ts.forEachChild(n, visit)
    }
    visit(sf)
  }

  // 1a. 关系型数据库透明加密（E-01）：getRdbStore(ctx, cfg) → getRdbStore(ctx, TAG.rdb(ctx, cfg))；新建库自动 encrypt（系统 HUKS 管理密钥），已存在的旧库保持原样
  let rdbUsed = false
  if (opts.rdbEncrypt !== false) {
    const pure = (e) => ts.isIdentifier(e) || (ts.isPropertyAccessExpression(e) && (pure(e.expression) || e.expression.kind === ts.SyntaxKind.ThisKeyword))
    const v = (n) => {
      if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === 'getRdbStore' && n.arguments.length >= 2 && pure(n.arguments[0])) {
        const fn = fnOf(n.getStart())
        if (!(fn && ex.noAll.has(fn.key)) && !ex.strings.has(-n.getStart())) {
          const a0 = n.arguments[0].getText()
          const a1 = n.arguments[1]
          strEdits.push({ start: a1.getStart(), end: a1.getStart(), text: `${tag}.rdb(${a0}, `, rdbArg: n.arguments[0] })
          strEdits.push({ start: a1.end, end: a1.end, text: ')' })
          rdbUsed = true
          stats.rdb = (stats.rdb || 0) + 1
        }
      }
      ts.forEachChild(n, v)
    }
    v(sf)
  }

  // 1a'. 首选项透明加密（E-01）：preferences.getPreferences(...) / getPreferencesSync(...) → SlbPrefs.wrap(...)（键名 HMAC、值加密，接口不变）
  let prefsUsed = false
  if (opts.prefsImport) {
    const ns = new Set()
    for (const st of sf.statements) {
      if (!ts.isImportDeclaration(st) || !st.importClause) continue
      const m = st.moduleSpecifier.text
      const cl = st.importClause
      if (m === '@ohos.data.preferences' && cl.name) ns.add(cl.name.text)
      if (m === '@kit.ArkData' && cl.namedBindings && ts.isNamedImports(cl.namedBindings)) for (const e of cl.namedBindings.elements) if ((e.propertyName || e.name).text === 'preferences') ns.add(e.name.text)
    }
    const v = (n) => {
      if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && ts.isIdentifier(n.expression.expression) && ns.has(n.expression.expression.text) && /^getPreferences(Sync)?$/.test(n.expression.name.text)) {
        const last = n.arguments[n.arguments.length - 1]
        const cb = last && (ts.isArrowFunction(last) || ts.isFunctionExpression(last))
        const fn = fnOf(n.getStart())
        if (!cb && !(fn && ex.noAll.has(fn.key)) && !ex.strings.has(-n.getStart())) {
          strEdits.push({ start: n.getStart(), end: n.getStart(), text: 'SlbPrefs.wrap(' })
          strEdits.push({ start: n.end, end: n.end, text: ')' })
          prefsUsed = true
          stats.prefs = (stats.prefs || 0) + 1
        }
      }
      ts.forEachChild(n, v)
    }
    v(sf)
  }

  // 1a''. 证书 / 密钥文件解密（C-08）：xxx.getRawFileContent(…) / getRawFileContentSync(…) → SlbRaw.dec(…)（不是加密文件则原样返回）
  let rawUsed = false
  if (opts.rawImport) {
    const v = (n) => {
      if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && /^getRawFileContent(Sync)?$/.test(n.expression.name.text)) {
        const last = n.arguments[n.arguments.length - 1]
        const cb = last && (ts.isArrowFunction(last) || ts.isFunctionExpression(last))
        const fn = fnOf(n.getStart())
        if (!cb && !(fn && ex.noAll.has(fn.key)) && !ex.strings.has(-n.getStart())) {
          strEdits.push({ start: n.getStart(), end: n.getStart(), text: 'SlbRaw.dec(' })
          strEdits.push({ start: n.end, end: n.end, text: ')' })
          rawUsed = true
          stats.raw = (stats.raw || 0) + 1
        }
      }
      ts.forEachChild(n, v)
    }
    v(sf)
  }

  // 1a'''. 检测因子织入（A-15）：随机挑几个业务函数，入口插入 SlbGuard.tick()（节流的环境检测），检测不只在启动时做一次
  let woven = 0
  if (opts.guardImport && opts.weave > 0) {
    const cands = fns.filter((f) => (ts.isFunctionDeclaration(f.node) || ts.isMethodDeclaration(f.node)) && f.body.statements.length >= 2 && !ex.noAll.has(f.key) && /\s/.test(src[f.body.getStart() + 1] || ''))
    for (let i = cands.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1))
      ;[cands[i], cands[j]] = [cands[j], cands[i]]
    }
    // 资产识别 apply：本文件的核心函数全部织入（攻击者 hook / 模拟调用核心函数时即触发检测），其余仍随机挑
    const pref = opts.weavePrefer || new Set()
    const nm = (f) => (f.node.name && f.node.name.text) || ''
    const picked = [...cands.filter((f) => pref.has(nm(f))), ...cands.filter((f) => !pref.has(nm(f))).slice(0, opts.weave)]
    stats.wovenCore = cands.filter((f) => pref.has(nm(f))).length
    for (const f of picked) {
      const at = f.body.getStart() + 1
      strEdits.push({ start: at, end: at, text: ' SlbGuard.tick();' })
      woven++
    }
    stats.woven = woven
  }

  // 1b. 深度混淆：局部名称 / 整数常量 / 位运算表达式（与字符串编辑一样是互不重叠的细粒度编辑）
  // 已有的字符串加密 / 接口包装 / 织入编辑位置：加减乘改写的操作数不能覆盖它们（这些编辑不在深度混淆的细粒度编辑里，无法并入）
  const deep = deepEdits(ts, sf, src, fns, ex, { ...opts, blocked: strEdits.map((e) => [e.start, e.end]) }, stats, (pos) => fnOf(pos))
  for (const e of deep.fine) strEdits.push(e)
  // getRdbStore 包装里复制的第一个参数：若其中的局部名称被改名，复制的文本也要用新名字
  for (const e of strEdits.filter((x) => x.rdbArg)) {
    const a = e.rdbArg
    const inner = deep.fine.filter((x) => x.start >= a.getStart() && x.end <= a.end).sort((p, q) => p.start - q.start)
    let t = ''
    let pos = a.getStart()
    for (const x of inner) {
      t += src.slice(pos, x.start) + x.text
      pos = x.end
    }
    e.text = `${tag}.rdb(${t + src.slice(pos, a.end)}, `
  }
  const composite = deep.composite // 位运算 MBA：覆盖整个二元表达式，内部的细粒度编辑已并入其文本

  // 2. 平坦化 + 不透明谓词
  const blocks = []
  for (const f of fns) {
    if (ex.noAll.has(f.key)) continue
    if (opts.op !== false) {
      const k = r31()
      blocks.push({ start: f.body.getStart() + 1, end: f.body.getStart() + 1, text: `\n    if (${tag}.op(${k})) { ${tag}.junk(${k}); }` })
      stats.op++
    }
    if (opts.cff === false || ex.noCff.has(f.key)) continue
    let run = []
    const flush = () => {
      if (run.length >= (opts.minRun || 3)) {
        blocks.push({ start: run[0].getStart(), end: run.at(-1).end, run: run.slice() })
        stats.cff++
        stats.cffStmts += run.length
      }
      run = []
    }
    for (const s of f.body.statements) {
      if (flattenable(ts, s)) run.push(s)
      else flush()
    }
    flush()
    // 嵌套代码块（if 分支、循环体、try / catch / finally、箭头函数体）里连续 2 条以上的语句也平坦化；内层先生成、再整体嵌进外层
    if (opts.nestedCff !== false) {
      const nested = (n) => {
        if (n !== f.body && (ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isMethodDeclaration(n) || ts.isConstructorDeclaration(n) || ts.isGetAccessor(n) || ts.isSetAccessor(n) || ts.isClassLike(n))) return
        if (ts.isBlock(n) && n !== f.body) {
          let r = []
          const fl = () => {
            if (r.length >= 2) {
              blocks.push({ start: r[0].getStart(), end: r.at(-1).end, run: r.slice() })
              stats.cff++
              stats.cffStmts += r.length
            }
            r = []
          }
          for (const s of n.statements) {
            if (flattenable(ts, s)) r.push(s)
            else fl()
          }
          fl()
        }
        ts.forEachChild(n, nested)
      }
      ts.forEachChild(f.body, nested)
    }
  }

  // 应用编辑并记录锚点 [输出偏移, 原文偏移, 是否逐字对应]（用于生成行号映射，还原崩溃堆栈）
  const apply = (text, base, list) => {
    let out = ''
    let pos = base
    const anchors = []
    for (const e of list.sort((x, y) => x.start - y.start)) {
      anchors.push([out.length, pos, 1])
      out += text.slice(pos - base, e.start - base)
      if (e.anchors) for (const [o, g, x] of e.anchors) anchors.push([out.length + o, g, x])
      else anchors.push([out.length, e.start, 0])
      out += e.text
      pos = e.end
    }
    anchors.push([out.length, pos, 1])
    out += text.slice(pos - base)
    return { out, anchors }
  }
  const final = []
  const used = new Set()
  // 先生成小的（内层）状态机，外层的每条语句把已生成的内层状态机、虚假分支插入、细粒度编辑一并并入
  const runs = blocks.filter((b) => b.run).sort((x, y) => x.end - x.start - (y.end - y.start))
  for (const b of runs) {
    const piece = (s) => {
      const inner = [...composite, ...strEdits.filter((e) => !e.inComposite), ...blocks.filter((x) => x !== b && !used.has(x) && x.text !== undefined && x.start >= s.getStart() && x.end <= s.end)]
        .filter((e) => e.start >= s.getStart() && e.end <= s.end && !used.has(e))
      // 去掉被更大编辑完全包含的编辑（它们已在那个编辑的文本里）
      const top = inner.filter((e) => !inner.some((o) => o !== e && o.start <= e.start && o.end >= e.end && (o.start < e.start || o.end > e.end) && o.run))
      top.forEach((e) => used.add(e))
      inner.forEach((e) => { if (blocks.some((o) => o.run && o !== e && top.includes(o) && o.start <= e.start && o.end >= e.end)) used.add(e) })
      return { ...apply(src.slice(s.getStart(), s.end), s.getStart(), top), orig: s.getStart() }
    }
    const cf = emitCff(b.run.map(piece), tag)
    b.text = cf.text
    b.anchors = cf.anchors
  }
  for (const b of blocks) if (!used.has(b) && b.text !== undefined) final.push(b)
  for (const e of [...composite, ...strEdits.filter((x) => !x.inComposite)]) if (!used.has(e) && !blocks.some((b) => b.run && e.start >= b.start && e.end <= b.end)) final.push(e)
  const ap = apply(src, 0, final)
  let code = ap.out
  let anchors = ap.anchors
  const step = (next) => {
    anchors = shiftAnchors(anchors, code, next)
    code = next
  }
  if (table.length || stats.op || stats.cff || rdbUsed) step(injectHelper(ts, code, fileName, tag, table, rdbUsed))
  if (woven && !/import\s*\{[^}]*\bSlbGuard\b/.test(src)) step(`import { SlbGuard } from '${opts.guardImport}';\n` + code)
  if (keysUsed) step(`import { SlbKeys } from '${opts.keysImport}';\n` + code)
  if (prefsUsed || rawUsed) {
    const names = [prefsUsed ? 'SlbPrefs' : '', rawUsed ? 'SlbRaw' : ''].filter(Boolean).join(', ')
    step(`import { ${names} } from '${opts.prefsImport || opts.rawImport}';\n` + code)
  }
  const funcs = {}
  for (const f of fns) {
    const nm = f.node.name ? f.node.name.getText() : ''
    if (nm && !(nm in funcs)) funcs[nm] = sf.getLineAndCharacterOfPosition(f.node.getStart()).line + 1
  }
  return { code, table, stats, tag, lines: lineMap(src, code, anchors), renames: deep.renames, funcs, keyRefs }
}

/**
 * 深度混淆（A-05 / A-07 / A-08 / A-09 / A-10）：
 *   局部名称：函数顶层作用域声明的参数 / 局部变量 / 局部函数改成随机名（闭包里的引用一并改）；
 *     保守规则：嵌套块里有同名声明、嵌套函数遮蔽、用到 arguments、struct（ArkUI 组件）里的函数、带装饰器的函数，都不改
 *   整数常量：n → (a ^ b)；装饰器参数、枚举、case、类型位置、属性名不动
 *   位运算：a ^ b → (a | b) - (a & b)，a | b → (a ^ b) + (a & b)，a & b → (a | b) - (a ^ b)；只对无副作用的操作数
 */
function deepEdits(ts, sf, src, fns, ex, opts, stats, fnOf) {
  const renames = {}
  const fine = []
  const composite = []
  const allNames = new Set()
  const collect = (n) => {
    if (ts.isIdentifier(n)) allNames.add(n.text)
    ts.forEachChild(n, collect)
  }
  collect(sf)
  const fresh = () => {
    let x
    do x = `l${randomBytes(4).toString('hex')}`
    while (allNames.has(x))
    allNames.add(x)
    return x
  }
  const inStruct = (n) => {
    for (let a = n.parent; a; a = a.parent) if (a.kind === ts.SyntaxKind.StructDeclaration || ts.isDecorator(a)) return true
    return false
  }
  const isFn = (n) => ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n) || ts.isMethodDeclaration(n) || ts.isConstructorDeclaration(n) || ts.isGetAccessor(n) || ts.isSetAccessor(n)
  /** 名称 X 是否在节点 n 的子树里（不进入嵌套函数时 nested=false）被声明 */
  const declares = (n, name, intoFns) => {
    let hit = false
    const v = (c) => {
      if (hit) return
      if (c !== n && isFn(c) && !intoFns) return
      if ((ts.isVariableDeclaration(c) || ts.isParameter(c) || ts.isFunctionDeclaration(c) || ts.isClassDeclaration(c) || ts.isBindingElement(c)) && c.name && ts.isIdentifier(c.name) && c.name.text === name) hit = true
      if (ts.isCatchClause(c) && c.variableDeclaration && ts.isIdentifier(c.variableDeclaration.name) && c.variableDeclaration.name.text === name) hit = true
      ts.forEachChild(c, v)
    }
    v(n)
    return hit
  }
  const isValueRef = (id) => {
    const p = id.parent
    if (!p) return false
    if (ts.isPropertyAccessExpression(p) && p.name === id) return false
    if ((ts.isPropertyAssignment(p) || ts.isPropertyDeclaration(p) || ts.isMethodDeclaration(p) || ts.isPropertySignature(p) || ts.isEnumMember(p) || ts.isGetAccessor(p) || ts.isSetAccessor(p)) && p.name === id) return false
    if (ts.isQualifiedName(p) || ts.isLabeledStatement(p) || ts.isBreakOrContinueStatement?.(p) || ts.isBreakStatement(p) || ts.isContinueStatement(p)) return false
    if (ts.isImportSpecifier(p) || ts.isExportSpecifier(p) || ts.isImportClause(p) || ts.isNamespaceImport(p)) return false
    for (let a = p; a; a = a.parent) if (ts.isTypeNode(a) && !ts.isExpressionWithTypeArguments(a)) return false
    return true
  }
  // 局部名称
  if (opts.rename !== false) {
    for (const f of fns) {
      const fn = f.node
      if (ex.noAll.has(f.key) || ex.noCff.has(`rename:${f.key}`) || inStruct(fn) || (ts.getDecorators?.(fn) || []).length) continue
      if (/\barguments\b/.test(fn.getText())) continue
      const names = new Set()
      for (const p of fn.parameters) if (ts.isIdentifier(p.name) && p.name.text !== 'this') names.add(p.name.text)
      for (const st of f.body.statements) {
        if (ts.isVariableStatement(st)) for (const d of st.declarationList.declarations) if (ts.isIdentifier(d.name)) names.add(d.name.text)
        if (ts.isFunctionDeclaration(st) && st.name) names.add(st.name.text)
      }
      for (const name of names) {
        // 嵌套块（非函数）里再次声明同名 → 跳过
        let dup = false
        for (const st of f.body.statements) {
          const own = (ts.isVariableStatement(st) && st.declarationList.declarations.some((d) => ts.isIdentifier(d.name) && d.name.text === name)) || (ts.isFunctionDeclaration(st) && st.name?.text === name)
          if (!own && declares(st, name, false)) dup = true
          if (own && ts.isVariableStatement(st) && st.declarationList.declarations.some((d) => d.initializer && declares(d.initializer, name, false))) dup = true
        }
        if (dup) continue
        const nn = fresh()
        renames[nn] = name
        const edits = []
        const visit = (c, shadowed) => {
          if (c !== fn && isFn(c)) {
            // 嵌套函数：若它自己（参数或体内任意处）声明了同名，内部引用属于它，不改
            const own = c.parameters?.some((p) => ts.isIdentifier(p.name) && p.name.text === name) || (c.body && declares(c.body, name, true))
            if (own) return
          }
          if (ts.isIdentifier(c) && c.text === name) {
            const p = c.parent
            if (ts.isShorthandPropertyAssignment(p) && p.name === c) edits.push({ start: c.getStart(), end: c.end, text: `${name}: ${nn}` })
            else if ((ts.isParameter(p) || ts.isVariableDeclaration(p) || ts.isFunctionDeclaration(p)) && p.name === c) edits.push({ start: c.getStart(), end: c.end, text: nn })
            else if (isValueRef(c)) edits.push({ start: c.getStart(), end: c.end, text: nn })
          }
          ts.forEachChild(c, (x) => visit(x, shadowed))
        }
        for (const p of fn.parameters) visit(p, false)
        visit(f.body, false)
        if (edits.length) {
          stats.renamed++
          for (const e of edits) fine.push({ ...e, rename: f.key })
        }
      }
    }
  }
  // 整数常量
  const constOk = (n) => {
    for (let a = n.parent; a; a = a.parent) {
      if (ts.isDecorator(a) || ts.isEnumDeclaration(a) || ts.isCaseClause(a) || ts.isTypeNode(a) || ts.isImportDeclaration(a) || ts.isExportDeclaration(a)) return false
      if (ts.isPropertyAssignment(a) && a.name === n) return false
      if (a.kind === ts.SyntaxKind.StructDeclaration && false) return false
    }
    if (ts.isPropertyDeclaration(n.parent) && n.parent.name === n) return false
    if (ts.isElementAccessExpression(n.parent) && n.parent.argumentExpression === n && false) return false
    return true
  }
  const taken = (st, en) => fine.some((e) => e.start < en && st < e.end)
  if (opts.numbers !== false) {
    const v = (n) => {
      if (ts.isNumericLiteral(n) && /^(0x[0-9a-f]+|\d+)$/i.test(n.getText())) {
        const val = Number(n.getText())
        const fn = fnOf(n.getStart())
        if (val >= 2 && val < 0x7fffffff && constOk(n) && !(opts.inKey && opts.inKey(n.getStart())) && !(fn && (ex.noAll.has(fn.key) || ex.noCff.has(`num:${fn.key}`))) && !taken(n.getStart(), n.end)) {
          const b = randomBytes(3).readUIntBE(0, 3) | 1
          fine.push({ start: n.getStart(), end: n.end, text: `(${(val ^ b) >>> 0} ^ ${b})`, num: fn?.key || '' })
          stats.numbers++
        }
      }
      ts.forEachChild(n, v)
    }
    v(sf)
  }
  // 位运算 MBA
  if (opts.expressions !== false) {
    const pure = (e) => ts.isIdentifier(e) || ts.isNumericLiteral(e) || (ts.isPropertyAccessExpression(e) && (pure(e.expression) || e.expression.kind === ts.SyntaxKind.ThisKeyword)) || (ts.isParenthesizedExpression(e) && pure(e.expression))
    const v = (n) => {
      if (ts.isBinaryExpression(n) && [ts.SyntaxKind.CaretToken, ts.SyntaxKind.BarToken, ts.SyntaxKind.AmpersandToken].includes(n.operatorToken.kind) && pure(n.left) && pure(n.right)) {
        const fn = fnOf(n.getStart())
        if (!(fn && (ex.noAll.has(fn.key) || ex.noCff.has(`mba:${fn.key}`)))) {
          const sub = (x) => {
            const inner = fine.filter((e) => e.start >= x.getStart() && e.end <= x.end)
            inner.forEach((e) => (e.inComposite = true))
            let out = ''
            let pos = x.getStart()
            for (const e of inner.sort((p, q) => p.start - q.start)) {
              out += src.slice(pos, e.start) + e.text
              pos = e.end
            }
            return `(${out + src.slice(pos, x.end)})`
          }
          const A = sub(n.left)
          const B = sub(n.right)
          const k = n.operatorToken.kind
          const text = k === ts.SyntaxKind.CaretToken ? `((${A} | ${B}) - (${A} & ${B}))` : k === ts.SyntaxKind.BarToken ? `((${A} ^ ${B}) + (${A} & ${B}))` : `((${A} | ${B}) - (${A} ^ ${B}))`
          composite.push({ start: n.getStart(), end: n.end, text, mba: fn?.key || '' })
          stats.mba++
          return
        }
      }
      ts.forEachChild(n, v)
    }
    v(sf)
  }
  // 加减乘（A-10）：只改写两边都能证明是 number 的表达式（+ 可能是字符串拼接，类型不明一律不动）。
  // 改写只用取负，IEEE 754 下逐位精确（含 -0 / NaN / Infinity），且保持 A 先于 B 求值：
  //   A + B → A - (-B) 及其多重取负；A - B → A + (-B) 及其多重取负；A * B → -(A * (-B)) | -((-A) * B) | (-A) * (-B)（乘法符号规则含 ±0 精确）
  if (opts.expressions !== false && opts.arith !== false) {
    const NUM = ts.SyntaxKind.NumberKeyword
    const ARITH = new Set([ts.SyntaxKind.PlusToken, ts.SyntaxKind.MinusToken, ts.SyntaxKind.AsteriskToken])
    const NUMOPS = new Set([ts.SyntaxKind.MinusToken, ts.SyntaxKind.AsteriskToken, ts.SyntaxKind.SlashToken, ts.SyntaxKind.PercentToken, ts.SyntaxKind.AsteriskAsteriskToken])
    const isBlockScope = (a) => ts.isBlock(a) || ts.isSourceFile(a) || ts.isModuleBlock(a) || ts.isCaseClause(a) || ts.isDefaultClause(a)
    // 名称 → 最近的声明（块作用域 / 函数参数 / for 初始化）；找不到返回 null
    const declOf = (id) => {
      const name = id.text
      for (let a = id.parent; a; a = a.parent) {
        if (isFn(a)) {
          const p = a.parameters?.find((x) => ts.isIdentifier(x.name) && x.name.text === name)
          if (p) return p
        }
        if ((ts.isForStatement(a) || ts.isForOfStatement(a) || ts.isForInStatement(a)) && a.initializer && ts.isVariableDeclarationList(a.initializer)) {
          const d = a.initializer.declarations.find((x) => ts.isIdentifier(x.name) && x.name.text === name)
          if (d) return ts.isForStatement(a) ? d : null // for-of / for-in 的变量类型取决于被遍历对象
        }
        if (ts.isCatchClause(a) && a.variableDeclaration && ts.isIdentifier(a.variableDeclaration.name) && a.variableDeclaration.name.text === name) return null
        if (isBlockScope(a)) {
          const list = a.statements || []
          for (const st of list) {
            if (ts.isVariableStatement(st)) {
              const d = st.declarationList.declarations.find((x) => ts.isIdentifier(x.name) && x.name.text === name)
              if (d) return d
            }
            if ((ts.isFunctionDeclaration(st) || ts.isClassDeclaration(st) || ts.isEnumDeclaration(st)) && st.name?.text === name) return null
          }
        }
      }
      return null // 导入、全局对象等：类型未知
    }
    const declNum = (d, depth) => {
      if (!d) return false
      if (ts.isParameter(d)) return !d.questionToken && !d.dotDotDotToken && d.type?.kind === NUM
      if (ts.isVariableDeclaration(d)) {
        if (d.type) return d.type.kind === NUM
        return !!d.initializer && isNum(d.initializer, depth + 1)
      }
      return false
    }
    // this.x：所在类 / struct 里声明为 number 的属性（非可选）
    const thisPropNum = (pa) => {
      const name = pa.name.text
      for (let a = pa.parent; a; a = a.parent) {
        if (ts.isArrowFunction(a)) continue
        if (ts.isClassDeclaration(a) || a.kind === ts.SyntaxKind.StructDeclaration) {
          const m = a.members.find((x) => ts.isPropertyDeclaration(x) && ts.isIdentifier(x.name) && x.name.text === name)
          return !!m && !m.questionToken && (m.type ? m.type.kind === NUM : !!m.initializer && ts.isNumericLiteral(m.initializer))
        }
        if (ts.isFunctionDeclaration(a) || ts.isFunctionExpression(a)) return false // 普通函数里的 this 不是类实例
      }
      return false
    }
    const typed = opts.numeric // 编译器类型检查得出的「数值操作数」位置（start:end）；没有时只用本地推断
    const isNum = (e, depth = 0) => {
      if (depth > 8) return false
      if (typed && typed.has(`${e.getStart()}:${e.end}`)) return true
      if (ts.isNumericLiteral(e)) return true
      if (ts.isParenthesizedExpression(e)) return isNum(e.expression, depth)
      if (ts.isPrefixUnaryExpression(e)) return [ts.SyntaxKind.MinusToken, ts.SyntaxKind.PlusToken].includes(e.operator) && isNum(e.operand, depth)
      if (ts.isBinaryExpression(e)) {
        const k = e.operatorToken.kind
        if (k === ts.SyntaxKind.PlusToken || NUMOPS.has(k)) return isNum(e.left, depth) && isNum(e.right, depth)
        return false
      }
      if (ts.isIdentifier(e)) return declNum(declOf(e), depth)
      if (ts.isPropertyAccessExpression(e) && e.expression.kind === ts.SyntaxKind.ThisKeyword && ts.isIdentifier(e.name)) return thisPropNum(e)
      return false
    }
    // 叶子只允许无副作用、不含字符串的操作数（与位运算同一规则），保证内部只有深度混淆的细粒度编辑
    const blocked = opts.blocked || []
    // 编译器确认是 number 的任意操作数（调用、下标、属性链…）：内部没有字符串加密等编辑、不与其他组合改写重叠即可作为叶子（只出现一次、求值顺序不变）
    const freeTyped = (e) => !!typed && typed.has(`${e.getStart()}:${e.end}`) && !blocked.some(([st, en]) => (st >= e.getStart() && st < e.end) || (en > e.getStart() && en <= e.end) || (st === en && st === e.getStart())) && !composite.some((c) => c.start < e.end && e.getStart() < c.end)
    const leafOk = (e) => freeTyped(e) || ts.isIdentifier(e) || ts.isNumericLiteral(e) || (ts.isPropertyAccessExpression(e) && (e.expression.kind === ts.SyntaxKind.ThisKeyword || leafOk(e.expression))) || (ts.isParenthesizedExpression(e) && treeOk(e.expression)) || (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.MinusToken && leafOk(e.operand))
    const treeOk = (e) => (ts.isBinaryExpression(e) && (ARITH.has(e.operatorToken.kind) || NUMOPS.has(e.operatorToken.kind)) ? treeOk(e.left) && treeOk(e.right) : leafOk(e))
    const banned = (n) => {
      let inArg = false // 是否位于某个调用的参数里（组件构造 / 属性方法的参数是普通表达式）
      for (let c = n, a = n.parent; a; c = a, a = a.parent) {
        if (ts.isDecorator(a) || ts.isEnumDeclaration(a) || ts.isCaseClause(a) || ts.isTypeNode(a) || ts.isParameter(a)) return true
        if (ts.isCallExpression(a) && a.arguments.includes(c)) inArg = true
        // ArkUI 的 build() 与 @Builder / @Styles 等装饰函数：组件声明语法受编译器限制；只改写组件 / 属性调用参数里的表达式
        if ((ts.isMethodDeclaration(a) || ts.isFunctionDeclaration(a)) && ((ts.getDecorators?.(a) || []).length || (a.parent?.kind === ts.SyntaxKind.StructDeclaration && a.name?.getText() === 'build'))) return !(opts.uiArgs !== false && inArg)
      }
      return false
    }
    const overlaps = (s, e) => composite.some((c) => c.start < e && s < c.end)
    const pick = (a) => a[randomBytes(1)[0] % a.length]
    let pending = []
    const splice = (x) => {
      const inner = fine.filter((e) => e.start >= x.getStart() && e.end <= x.end)
      pending.push(...inner) // 改写成功后才标记为已并入（否则这些细粒度编辑会丢失）
      let out = ''
      let pos = x.getStart()
      for (const e of inner.sort((p, q) => p.start - q.start)) {
        out += src.slice(pos, e.start) + e.text
        pos = e.end
      }
      return `(${out + src.slice(pos, x.end)})`
    }
    let count = 0
    // 递归生成改写文本：可改写的二元节点换形式，其余节点原样（并入细粒度编辑）
    const gen = (e) => {
      if (ts.isParenthesizedExpression(e)) return `(${gen(e.expression)})`
      if (ts.isBinaryExpression(e) && ARITH.has(e.operatorToken.kind) && isNum(e.left) && isNum(e.right)) {
        const A = gen(e.left)
        const B = gen(e.right)
        count++
        const k = e.operatorToken.kind
        // 加减只用按定义精确的形式（x - y ≡ x + (-y)，-(-x) ≡ x）；-((-a) - b) 之类在结果为 0 时会得到 -0，不能用
        if (k === ts.SyntaxKind.PlusToken) return pick([`(${A} - (-${B}))`, `((-(-${A})) - (-${B}))`, `(${A} - (-(-(-${B}))))`])
        if (k === ts.SyntaxKind.MinusToken) return pick([`(${A} + (-${B}))`, `((-(-${A})) + (-${B}))`, `(${A} + (-(-(-${B}))))`])
        return pick([`(-(${A} * (-${B})))`, `(-((-${A}) * ${B}))`, `((-${A}) * (-${B}))`])
      }
      if (ts.isBinaryExpression(e)) return `(${gen(e.left)} ${e.operatorToken.getText()} ${gen(e.right)})`
      return splice(e)
    }
    const v = (n) => {
      if (ts.isBinaryExpression(n) && ARITH.has(n.operatorToken.kind) && treeOk(n) && isNum(n.left) && isNum(n.right)) {
        const fn = fnOf(n.getStart())
        const off = fn && (ex.noAll.has(fn.key) || ex.noCff.has(fn.key) || ex.noCff.has(`ari:${fn.key}`))
        if (!off && !banned(n) && !overlaps(n.getStart(), n.end) && !fine.some((e) => e.start < n.end && n.getStart() < e.end && !(e.start >= n.getStart() && e.end <= n.end))) {
          const before = count
          pending = []
          const text = gen(n)
          if (count > before) {
            pending.forEach((e) => (e.inComposite = true))
            composite.push({ start: n.getStart(), end: n.end, text, ari: fn?.key || '' })
            stats.arith = (stats.arith || 0) + (count - before)
          }
          return
        }
      }
      ts.forEachChild(n, v)
    }
    v(sf)
  }
  return { fine, composite, renames }
}

/** 插入一段文本后平移锚点（前后公共部分不变，中间插入的部分归到插入点） */
function shiftAnchors(anchors, before, after) {
  let p = 0
  const max = Math.min(before.length, after.length)
  while (p < max && before[p] === after[p]) p++
  let q = 0
  while (q < max - p && before[before.length - 1 - q] === after[after.length - 1 - q]) q++
  const d = after.length - before.length
  const cut = before.length - q
  return anchors.map(([o, g, x]) => (o >= cut ? [o + d, g, x] : o > p ? [p, g, 0] : [o, g, x]))
}

/** 输出每一行对应的原文行号（1 起） */
function lineMap(src, code, anchors) {
  const lineOf = (() => {
    const starts = [0]
    for (let i = 0; i < src.length; i++) if (src[i] === '\n') starts.push(i + 1)
    return (off) => {
      let lo = 0
      let hi = starts.length - 1
      while (lo < hi) {
        const mid = (lo + hi + 1) >> 1
        if (starts[mid] <= off) lo = mid
        else hi = mid - 1
      }
      return lo + 1
    }
  })()
  const a = anchors.slice().sort((x, y) => x[0] - y[0])
  const out = []
  let k = 0
  let off = 0
  for (const line of code.split('\n')) {
    // 取本行第一个非空字符位置的锚点
    const ws = line.length - line.trimStart().length
    const at = off + ws
    while (k + 1 < a.length && a[k + 1][0] <= at) k++
    const [o, g, x] = a[k] || [0, 0, 0]
    out.push(lineOf(x ? g + (at - o) : g))
    off += line.length + 1
  }
  return out
}

function emitCff(pieces, tag) {
  const stmts = pieces.map((p) => p.out)
  const K = r31()
  const st = stmts.map(() => r31())
  let END = r31()
  while (st.includes(END)) END = r31()
  const v = `slbS${rid()}`
  const cases = stmts.map((s, i) => ({ v: (st[i] ^ K) >>> 0, s, next: i + 1 < stmts.length ? st[i + 1] : END }))
  for (let i = cases.length - 1; i > 0; i--) {
    const j = randomBytes(1)[0] % (i + 1)
    ;[cases[i], cases[j]] = [cases[j], cases[i]]
  }
  // 逐段拼接并记录锚点：调度代码归到第一条语句，每个 case 的语句保留自身锚点
  let text = ''
  const anchors = []
  const add = (t, orig) => {
    anchors.push([text.length, orig, 0])
    text += t
  }
  add(`let ${v}: number = ${st[0]};\n    while (${v} !== ${END}) {\n      switch (${v} ^ ${K}) {\n`, pieces[0].orig)
  cases.forEach((c, i) => {
    const pc = pieces[stmts.indexOf(c.s)]
    add(`${i ? '\n' : ''}        case ${c.v}: {\n          `, pc.orig)
    for (const [o, g, x] of pc.anchors) anchors.push([text.length + o, g, x])
    text += c.s
    // 下一个状态 = 当前状态 ⊕ 差值 + 恒为 0 的数论表达式（运行时变化的状态参与计算，静态分析须先证明其恒为 0）
    const cur = st[stmts.indexOf(c.s)]
    add(tag ? `\n          ${v} = (${v} ^ ${(cur ^ c.next) >>> 0}) + ${tag}.z(${r31()});\n          break;\n        }` : `\n          ${v} = ${c.next};\n          break;\n        }`, pc.orig)
  })
  add(`\n        default: {\n          ${v} = ${END};\n          break;\n        }\n      }\n    }`, pieces[pieces.length - 1].orig)
  return { text, anchors }
}

/** 辅助类放在最后一个 import 之后（class 不提升，必须在模块顶层代码使用之前定义） */
function injectHelper(ts, code, fileName, tag, table, rdb = false) {
  const R = () => randomBytes(4).readUInt32BE(0) & 0x7fffffff
  // 字符串加密（每个文件随机选算法）：每个字符串一条独立密钥流，种子 = (序号+1)×乘数 ⊕ 盐；盐拆成三份、运行时才合成
  const sa = R()
  const sb = R()
  const sc = R()
  const salt = ((sa ^ sb) + Math.imul(sc, 3)) >>> 0
  const mul = R() | 1
  const gen = randomBytes(1)[0] % 3 // 0 xorshift32；1 线性同余（取高 16 位）；2 mulberry32
  const mix = randomBytes(1)[0] % 2 // 0 异或；1 模 65536 加
  const om = R() & 0xfffffff
  const lm = R() & 0xffff
  const step = (x) => {
    if (gen === 0) {
      x ^= x << 13
      x ^= x >>> 17
      x ^= x << 5
      x >>>= 0
      return [x, x & 0xffff]
    }
    if (gen === 1) {
      x = (Math.imul(x, 1664525) + 1013904223) >>> 0
      return [x, x >>> 16]
    }
    x = (x + 0x6d2b79f5) >>> 0
    let t = Math.imul(x ^ (x >>> 15), x | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return [x, ((t ^ (t >>> 14)) >>> 0) & 0xffff]
  }
  const data = []
  const off = []
  const len = []
  table.forEach((t, i) => {
    off.push((data.length ^ om) >>> 0)
    len.push((t.val.length ^ lm) >>> 0)
    let x = (Math.imul(i + 1, mul) ^ salt) >>> 0 || 0x6d2b79f5
    for (let j = 0; j < t.val.length; j++) {
      let k
      ;[x, k] = step(x)
      const c = t.val.charCodeAt(j)
      data.push(mix === 0 ? c ^ k : (c - k) & 0xffff)
    }
  })
  const stepSrc = [
    `x ^= x << 13;\n      x ^= x >>> 17;\n      x ^= x << 5;\n      x = x >>> 0;\n      const k: number = x & 0xffff;`,
    `x = (Math.imul(x, 1664525) + 1013904223) >>> 0;\n      const k: number = x >>> 16;`,
    `x = (x + 0x6d2b79f5) >>> 0;\n      let t: number = Math.imul(x ^ (x >>> 15), x | 1);\n      t = t ^ (t + Math.imul(t ^ (t >>> 7), t | 61));\n      const k: number = ((t ^ (t >>> 14)) >>> 0) & 0xffff;`
  ][gen]
  const mixSrc = mix === 0 ? `${tag}.d[o + j] ^ k` : `(${tag}.d[o + j] + k) & 0xffff`
  // 虚假分支：4 种数论恒等式按调用处轮换（恒为假），判断用的状态每次调用都变化，工具无法当作常量折叠
  const ord = [0, 1, 2, 3].sort(() => randomBytes(1)[0] - 128)
  const preds = [
    `((x * x * x - x) % 3) !== 0`,
    `(7 * y * y - 1) === x * x`,
    `(((x | 1) * (x | 1)) & 7) !== 1`,
    `((x * (x + 1) * (x + 2)) % 6) !== 0`
  ]
  const zeros = [`(x * x * x - x) % 3`, `(x * (x + 1)) & 1`, `(((x | 1) * (x | 1)) & 7) - 1`, `(x * (x + 1) * (x + 2)) % 6`]
  // 垃圾代码：每个文件随机生成一段运算，结果写进无副作用的变量
  const ops = ['a = (Math.imul(a, %d) + %d) & 0x7fffffff;', 'a = a ^ ((a << %s) & 0x7fffffff);', 'a = (a + (a >>> %s) + %d) & 0x7fffffff;', 'b = (b + a * %s) % 2147483647;', 'a = a % %d + b;']
  const junk = Array.from({ length: 3 + (randomBytes(1)[0] % 3) }, () => {
    const o = ops[randomBytes(1)[0] % ops.length]
    return o.replace(/%d/g, () => String((R() % 9973) + 3)).replace(/%s/g, () => String((randomBytes(1)[0] % 11) + 1))
  }).join('\n      ')
  const helper = `
/* SLB-Shield：字符串加密 + 不透明谓词（自动生成，每个文件不同） */
class ${tag} {
  private static d: number[] = [${data.join(', ')}];
  private static o: number[] = [${off.join(', ')}];
  private static l: number[] = [${len.join(', ')}];
  private static p1: number = ${sa};
  private static p2: number = ${sb};
  private static p3: number = ${sc};
  private static q: number = (Date.now() ^ ${R()}) & 0x7fffffff;
  private static w: number = 0;
  private static salt(): number {
    return ((${tag}.p1 ^ ${tag}.p2) + Math.imul(${tag}.p3, 3)) >>> 0;
  }
  static s(i: number): string {
    const o: number = (${tag}.o[i] ^ ${om}) >>> 0;
    const n: number = (${tag}.l[i] ^ ${lm}) >>> 0;
    let x: number = (Math.imul(i + 1, ${mul}) ^ ${tag}.salt()) >>> 0;
    if (x === 0) {
      x = 0x6d2b79f5;
    }
    let r: string = '';
    for (let j: number = 0; j < n; j++) {
      ${stepSrc}
      r += String.fromCharCode(${mixSrc});
    }
    return r;
  }
  private static next(k: number): number {
    ${tag}.q = (Math.imul(${tag}.q, 1103515245) + 12345 + k) & 0x7fffffff;
    return (${tag}.q & 0x3ff) + 2;
  }
  static op(k: number): boolean {
    const x: number = ${tag}.next(k);
    const y: number = x ^ 0x2a5;
    switch (k & 3) {
      case ${ord[0]}:
        return ${preds[0]};
      case ${ord[1]}:
        return ${preds[1]};
      case ${ord[2]}:
        return ${preds[2]};
      default:
        return ${preds[3]};
    }
  }
  static z(k: number): number {
    const x: number = ${tag}.next(k);
    switch (k & 3) {
      case ${ord[1]}:
        return ${zeros[0]};
      case ${ord[2]}:
        return ${zeros[1]};
      case ${ord[3]}:
        return ${zeros[2]};
      default:
        return ${zeros[3]};
    }
  }
${rdb ? `  static rdb(ctx: slbCm${tag}.Context, cfg: slbRs${tag}.StoreConfig): slbRs${tag}.StoreConfig {
    if (cfg.encrypt === undefined) {
      let exists: boolean = false;
      try {
        exists = slbFs${tag}.accessSync(ctx.databaseDir + '/rdb/' + cfg.name);
      } catch (e) {
        exists = false;
      }
      if (!exists) {
        cfg.encrypt = true;
      }
    }
    return cfg;
  }
` : ''}  static junk(k: number): void {
    let a: number = k & 0x7fffffff;
    let b: number = ${tag}.w;
    for (let i: number = 0; i < ((a & 3) + 1); i++) {
      ${junk}
    }
    ${tag}.w = (a ^ b) & 0xffff;
  }
}
`
  const sf = ts.createSourceFile(fileName, code, ts.ScriptTarget.Latest, true)
  let at = 0
  for (const s of sf.statements) if (ts.isImportDeclaration(s) || ts.isImportEqualsDeclaration(s)) at = s.end
  const imports = rdb ? `import slbFs${tag} from '@ohos.file.fs';\nimport slbRs${tag} from '@ohos.data.relationalStore';\nimport slbCm${tag} from '@ohos.app.ability.common';\n` : ''
  return imports + code.slice(0, at) + '\n' + helper + code.slice(at)
}

/**
 * 找硬编码密钥（E-05）。两类来源：
 *   1. 汇点：cryptoFramework 的 convertKey / convertKeySync（对称 / 非对称密钥数据）、HUKS 的 importKeyItem / importWrappedKeyItem（inData）
 *      传进去的数据沿 { data: X }、函数调用参数、本文件的常量 / 类属性回溯，找到字符串字面量或 new Uint8Array([常量…])
 *   2. 命名：名字含 key / secret / salt / token 的常量或属性，值看起来像密钥材料（16 字节以上、无空白、十六进制 / Base64 / 高熵）
 * 返回 [{ node, kind: 's' 字符串 | 'b' 字节数组, bytes: Buffer, why }]
 */
export function findKeyNodes(ts, sf) {
  const out = new Map()
  const SINKS = new Set(['convertKey', 'convertKeySync', 'importKeyItem', 'importWrappedKeyItem'])
  const add = (node, kind, bytes, why) => {
    if (!out.has(node.getStart())) out.set(node.getStart(), { node, kind, bytes, why })
  }
  const bytesOf = (n) => {
    if (!ts.isNewExpression(n) || n.expression.getText() !== 'Uint8Array' || n.arguments?.length !== 1 || !ts.isArrayLiteralExpression(n.arguments[0])) return null
    const els = n.arguments[0].elements
    if (els.length < 8 || els.length > 512) return null
    const v = []
    for (const e of els) {
      if (!ts.isNumericLiteral(e)) return null
      const x = Number(e.text)
      if (!Number.isInteger(x) || x < 0 || x > 255) return null
      v.push(x)
    }
    return Buffer.from(v)
  }
  // 同文件内按名字找常量 / 类属性的初始值
  const decls = new Map()
  const collect = (n) => {
    if ((ts.isVariableDeclaration(n) || ts.isPropertyDeclaration(n)) && n.initializer && n.name && ts.isIdentifier(n.name) && !decls.has(n.name.text)) decls.set(n.name.text, n.initializer)
    ts.forEachChild(n, collect)
  }
  collect(sf)
  const trace = (n, why, depth = 0) => {
    if (!n || depth > 4) return
    if (ts.isParenthesizedExpression(n) || ts.isAsExpression(n) || ts.isNonNullExpression?.(n)) return trace(n.expression, why, depth)
    if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) {
      if (n.text.length >= 8) add(n, 's', Buffer.from(n.text, 'utf8'), why)
      return
    }
    const b = bytesOf(n)
    if (b) return add(n, 'b', b, why)
    if (ts.isObjectLiteralExpression(n)) {
      for (const p of n.properties) if (ts.isPropertyAssignment(p) && /^(data|inData)$/.test(p.name.getText())) trace(p.initializer, why, depth + 1)
      return
    }
    if (ts.isCallExpression(n) || ts.isNewExpression(n)) {
      if (n.arguments?.length) trace(n.arguments[0], why, depth + 1)
      return
    }
    if (ts.isPropertyAccessExpression(n)) {
      // x.buffer / this.KEY / Cls.KEY
      if (decls.has(n.name.text) && (n.expression.kind === ts.SyntaxKind.ThisKeyword || ts.isIdentifier(n.expression))) return trace(decls.get(n.name.text), why, depth + 1)
      return trace(n.expression, why, depth + 1)
    }
    if (ts.isIdentifier(n) && decls.has(n.text)) return trace(decls.get(n.text), why, depth + 1)
  }
  const visit = (n) => {
    if (ts.isCallExpression(n)) {
      const callee = n.expression
      const name = ts.isPropertyAccessExpression(callee) ? callee.name.text : ts.isIdentifier(callee) ? callee.text : ''
      if (SINKS.has(name)) for (const a of n.arguments) trace(a, name)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  // 命名规则
  const KEYNAME = /(^|[_a-z0-9])(key|secret|salt|token)($|[_A-Z0-9])|^(KEY|SECRET|SALT|TOKEN)($|_)|_(KEY|SECRET|SALT|TOKEN)($|_)|(Key|Secret|Salt|Token)$/
  const entropy = (s) => {
    const c = {}
    for (const ch of s) c[ch] = (c[ch] || 0) + 1
    return -Object.values(c).reduce((a, k) => a + (k / s.length) * Math.log2(k / s.length), 0)
  }
  const looksKey = (s) =>
    s.length >= 16 && s.length <= 256 && !/\s/.test(s) && !/^(https?|wss?|file|internal|resource):/i.test(s) && !/^[a-z_.]+$/.test(s) &&
    (/^[0-9a-fA-F]{32,}$/.test(s) || (/^[A-Za-z0-9+/=_-]+$/.test(s) && /\d/.test(s) && /[A-Za-z]/.test(s) && entropy(s) >= 3.3))
  const named = (n) => {
    if ((ts.isVariableDeclaration(n) || ts.isPropertyDeclaration(n)) && n.initializer && n.name && ts.isIdentifier(n.name) && KEYNAME.test(n.name.text)) {
      const init = n.initializer
      if ((ts.isStringLiteral(init) || ts.isNoSubstitutionTemplateLiteral(init)) && looksKey(init.text)) add(init, 's', Buffer.from(init.text, 'utf8'), `name:${n.name.text}`)
      const b = bytesOf(init)
      if (b && [16, 24, 32, 48, 64].includes(b.length)) add(init, 'b', b, `name:${n.name.text}`)
    }
    ts.forEachChild(n, named)
  }
  named(sf)
  return [...out.values()].sort((a, b) => a.node.getStart() - b.node.getStart())
}

export function functionAt(src, fileName, offset) {
  const ts = arkts()
  const sf = ts.createSourceFile(fileName, src, ts.ScriptTarget.Latest, true, fileName.endsWith('.ets') ? (ts.ScriptKind.ETS ?? ts.ScriptKind.TS) : ts.ScriptKind.TS)
  return bodies(ts, sf)
    .filter((f) => offset > f.body.getStart() && offset < f.body.end)
    .sort((a, b) => a.body.end - a.body.getStart() - (b.body.end - b.body.getStart()))[0]
}
