// 成员方法名混淆（A-06 / A-07 补强）：ArkGuard 出于安全会保留两类名字——与系统 API 同名的属性、ArkUI 的 @Builder 方法
// （渲染代码按名字查找）。这里在源码层做保守改名，只改「全工程所有引用都能证明在本类 / 本组件内」的方法：
//   - 引用只能是本类（struct / class）体内的 this.X，或静态方法的 类名.X；任何其他位置出现同名标识符 → 不改
//   - 名字不在任何字符串里（@Watch('x') 等按字符串查找）、不在任何接口 / 类型声明里、不是字段
//   - 不是生命周期 / 框架回调名，也不在 SDK 声明（.d.ts / .d.ets）的名字里（避免实现系统接口、覆写系统类方法）
//   - class：全工程只有一处声明该方法（排除继承覆写）；struct 不能继承，每个 struct 各自独立改名
//   - 库模块（HAR / HSP）里导出的类不改（外部使用方看不到改名）
// 编译出错涉及改名后的名字 → 该名字退回原名重试（由调用方通过 exclude 传入）
import { existsSync, readdirSync, readFileSync, statSync } from 'fs'
import { join } from 'path'
import { randomBytes } from 'crypto'

const LIFECYCLE = new Set([
  'build', 'aboutToAppear', 'aboutToDisappear', 'aboutToReuse', 'aboutToRecycle', 'onPageShow', 'onPageHide', 'onBackPress', 'onDidBuild',
  'onWillApplyTheme', 'onPlaceChildren', 'onMeasureSize', 'pageTransition', 'onFormRecycle', 'onFormRecover', 'onNewParam',
  'onCreate', 'onDestroy', 'onWindowStageCreate', 'onWindowStageDestroy', 'onWindowStageRestore', 'onForeground', 'onBackground',
  'onNewWant', 'onConfigurationUpdate', 'onMemoryLevel', 'onDump', 'onSaveState', 'onShare', 'onPrepareToTerminate', 'onBackup', 'onRestore',
  'onConnect', 'onDisconnect', 'onRequest', 'onAddForm', 'onUpdateForm', 'onRemoveForm', 'onCastToNormalForm', 'onChangeFormVisibility',
  'onFormEvent', 'onAcquireFormState', 'onReceiveEvent', 'constructor', 'toString', 'valueOf', 'toJSON', 'then', 'catch', 'finally'
])

let sdkNames = null
/** SDK 声明里出现过的所有名字（接口方法、组件属性、回调名） */
function loadSdkNames(sdkRoot) {
  if (sdkNames) return sdkNames
  sdkNames = new Set()
  const dirs = ['api', 'component', 'arkts', 'kits'].map((d) => join(sdkRoot, 'default', 'openharmony', 'ets', d)).concat([join(sdkRoot, 'default', 'hms', 'ets', 'api'), join(sdkRoot, 'default', 'hms', 'ets', 'kits')])
  const walk = (d) => {
    if (!existsSync(d)) return
    for (const e of readdirSync(d)) {
      const p = join(d, e)
      const st = statSync(p)
      if (st.isDirectory()) walk(p)
      else if (/\.d\.e?ts$/.test(e)) for (const m of readFileSync(p, 'utf8').matchAll(/\b([A-Za-z_$][\w$]*)\s*\??\s*[(:<]/g)) sdkNames.add(m[1])
    }
  }
  for (const d of dirs) walk(d)
  return sdkNames
}

/**
 * files: [{ path, src, lib }]（lib = 库模块文件）；返回 Map(path → { edits: [{start,end,text}], renames: {新名: 原名} })
 */
export function memberRename(ts, files, { sdkRoot, exclude = new Set(), types = null } = {}) {
  const sdk = loadSdkNames(sdkRoot)
  const parsed = files.map((f) => ({ f, sf: ts.createSourceFile(f.path, f.src, ts.ScriptTarget.Latest, true, f.path.endsWith('.ets') ? (ts.ScriptKind.ETS ?? ts.ScriptKind.TS) : ts.ScriptKind.TS) }))
  const isStruct = (n) => n.kind === ts.SyntaxKind.StructDeclaration
  const isContainer = (n) => ts.isClassDeclaration(n) || isStruct(n)
  const strings = new Set()
  const fieldNames = new Set()
  const sigNames = new Set()
  const decls = new Map() // 名字 → [{ container, method, file }]
  const idents = new Map() // 名字 → [{ node, file }]
  for (const { f, sf } of parsed) {
    const v = (n) => {
      if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) for (const w of n.text.match(/[A-Za-z_$][\w$]*/g) || []) strings.add(w)
      if (ts.isTemplateExpression(n)) for (const s of [n.head, ...n.templateSpans.map((x) => x.literal)]) for (const w of s.text.match(/[A-Za-z_$][\w$]*/g) || []) strings.add(w)
      if ((ts.isPropertyDeclaration(n) || ts.isPropertyAssignment(n) || ts.isShorthandPropertyAssignment(n)) && n.name && ts.isIdentifier(n.name)) fieldNames.add(n.name.text)
      if ((ts.isMethodSignature(n) || ts.isPropertySignature(n)) && n.name && ts.isIdentifier(n.name)) sigNames.add(n.name.text)
      if ((ts.isGetAccessor(n) || ts.isSetAccessor(n)) && n.name && ts.isIdentifier(n.name)) fieldNames.add(n.name.text)
      if (ts.isMethodDeclaration(n) && n.name && ts.isIdentifier(n.name) && n.parent && isContainer(n.parent)) {
        const list = decls.get(n.name.text) || []
        list.push({ container: n.parent, method: n, file: f })
        decls.set(n.name.text, list)
      }
      if (ts.isIdentifier(n)) {
        const list = idents.get(n.text) || []
        list.push({ node: n, file: f })
        idents.set(n.text, list)
      }
      ts.forEachChild(n, v)
    }
    v(sf)
  }
  const containerOf = (n) => {
    for (let a = n.parent; a; a = a.parent) {
      if (isContainer(a)) return a
      // this 不再指向本类：普通函数、类表达式、对象字面量里的方法 / 访问器（对象字面量的属性值、箭头函数里 this 仍是本类）
      if (ts.isFunctionExpression(a) || ts.isFunctionDeclaration(a) || ts.isClassExpression(a)) return null
      if ((ts.isMethodDeclaration(a) || ts.isGetAccessor(a) || ts.isSetAccessor(a)) && a.parent && ts.isObjectLiteralExpression(a.parent)) return null
    }
    return null
  }
  const norm = (p) => p.replace(/\\/g, '/')
  const exported = (c) => (ts.getModifiers?.(c) || c.modifiers || []).some((m) => m.kind === ts.SyntaxKind.ExportKeyword || m.kind === ts.SyntaxKind.DefaultKeyword)
  const result = new Map()
  // 新名字与原名等长（不改变文件里其他位置的偏移，自动回滚记录的位置仍然有效），且不与工程 / SDK 里任何名字重复
  const taken = new Set([...idents.keys(), ...sdk, ...LIFECYCLE])
  const A = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'
  const B = A + '0123456789'
  const fresh = (len) => {
    for (let t = 0; t < 1000; t++) {
      const r = randomBytes(len)
      let x = A[r[0] % A.length]
      for (let i = 1; i < len; i++) x += B[r[i] % B.length]
      if (!taken.has(x) && !ts.isKeyword?.(ts.stringToToken?.(x))) {
        taken.add(x)
        return x
      }
    }
    return null
  }
  let count = 0
  for (const [name, list] of decls) {
    if (name.length < 3 || exclude.has(name) || LIFECYCLE.has(name) || strings.has(name) || fieldNames.has(name) || sigNames.has(name)) continue
    const conts = new Set(list.map((d) => d.container))
    const anyClass = list.some((d) => ts.isClassDeclaration(d.container))
    // 与 SDK 同名：class 的实例可能按结构类型交给系统接口，一律不改；struct（ArkUI 组件）不会作为对象交给系统，
    // 只需避开组件基类（生命周期、属性方法）里的名字——有编译器信息时用组件基类成员名，没有时退回整个 SDK 名字表
    if (anyClass ? sdk.has(name) : types ? types.componentBaseNames.has(name) : sdk.has(name)) continue
    const declKeys = new Map(list.map((d) => [`${norm(d.file.path)}:${d.method.name.getStart()}`, d]))
    if (anyClass && list.length !== 1) continue // class 有多处声明：可能是继承覆写
    if (list.some((d) => d.file.lib && exported(d.container))) continue
    if (list.some((d) => (ts.getModifiers?.(d.method) || d.method.modifiers || []).some((m) => m.kind === ts.SyntaxKind.AbstractKeyword || m.kind === ts.SyntaxKind.OverrideKeyword))) continue
    if (list.some((d) => (ts.getDecorators?.(d.method) || []).some((x) => !/^@(Builder|LocalBuilder)\b/.test(x.getText())))) continue
    if (list.some((d) => ts.isClassDeclaration(d.container) && d.container.heritageClauses?.length)) continue // 继承 / 实现：可能覆写或实现外部接口
    // 全部引用必须是 声明本身 / 本类内的 this.X / 静态方法的 类名.X
    const plan = []
    let ok = true
    for (const { node, file } of idents.get(name) || []) {
      const p = node.parent
      const decl = list.find((d) => d.method.name === node)
      if (decl) {
        plan.push({ node, file, cont: decl.container })
        continue
      }
      if (ts.isPropertyAccessExpression(p) && p.name === node) {
        if (p.expression.kind === ts.SyntaxKind.ThisKeyword) {
          const c = containerOf(p)
          if (c && conts.has(c)) {
            plan.push({ node, file, cont: c })
            continue
          }
        }
        const st = list.length === 1 && (ts.getModifiers?.(list[0].method) || list[0].method.modifiers || []).some((m) => m.kind === ts.SyntaxKind.StaticKeyword)
        if (st && ts.isIdentifier(p.expression) && list[0].container.name && p.expression.text === list[0].container.name.text) {
          plan.push({ node, file, cont: list[0].container })
          continue
        }
        // obj.method()：由编译器解析到本工程这个方法的声明才算本方法的引用
        if (types) {
          const k = types.declOf(file.path, node.getStart())
          const d = k && declKeys.get(norm(k))
          if (d) {
            plan.push({ node, file, cont: d.container })
            continue
          }
        }
      }
      ok = false
      break
    }
    if (!ok || !plan.length) continue
    const newName = new Map()
    for (const c of conts) newName.set(c, fresh(name.length))
    if ([...newName.values()].some((x) => !x)) continue
    for (const { node, file, cont } of plan) {
      const r = result.get(file.path) || { edits: [], renames: {} }
      r.edits.push({ start: node.getStart(), end: node.end, text: newName.get(cont) })
      r.renames[newName.get(cont)] = name
      result.set(file.path, r)
    }
    count += conts.size
  }
  return { result, count }
}

/** 按编辑列表改写文本 */
export function applyEdits(src, edits) {
  let out = ''
  let pos = 0
  for (const e of edits.slice().sort((a, b) => a.start - b.start)) {
    out += src.slice(pos, e.start) + e.text
    pos = e.end
  }
  return out + src.slice(pos)
}
