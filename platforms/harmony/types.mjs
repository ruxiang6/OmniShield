// 编译器类型信息（插件第二步）：用 DevEco SDK 自带的 ArkTS 版 TypeScript 建类型检查程序（工程源码 + SDK 组件 / 接口声明），提供：
//   numeric：两边都是 number 的 + - * 表达式的操作数位置（交给加减乘改写；比本地推断覆盖更多：属性、数组长度、返回值等）
//   declOf(文件, 位置)：该位置的名字由编译器解析到哪个声明（"文件:起点"），用于确认 obj.method() 确实调用的是工程里的那个方法
//   componentBaseNames：ArkUI 自定义组件基类（含属性方法）里的成员名——struct 的方法不能与这些同名
// 程序建在加固前的原文上；成员改名新名与原名等长，位置在改名后的文本里仍然有效。
// 取不到类型（SDK 布局不同、程序建立失败）时返回 null，调用方退回本地规则，不影响加固。
import { createRequire } from 'module'
import { existsSync, readdirSync, readFileSync } from 'fs'
import { join } from 'path'

export function typeInfo(files, sdkRoot) {
  try {
    const SDK = join(sdkRoot, 'default', 'openharmony', 'ets')
    const E = join(SDK, 'build-tools', 'ets-loader')
    if (!existsSync(join(E, 'tsconfig.json'))) return null
    const ts = createRequire(join(E, 'package.json'))('typescript')
    const cfg = ts.readConfigFile(join(E, 'tsconfig.json'), ts.sys.readFile).config
    const comps = readdirSync(join(SDK, 'component')).filter((f) => f.endsWith('.d.ts')).map((f) => join(SDK, 'component', f))
    const options = {
      ...ts.convertCompilerOptionsFromJson(cfg.compilerOptions, E).options,
      noEmit: true,
      skipLibCheck: true,
      types: [],
      baseUrl: SDK,
      paths: { '@ohos.*': ['api/@ohos.*'], '@kit.*': ['kits/@kit.*'], '@arkts.*': ['arkts/@arkts.*'], '*': ['api/*'] }
    }
    const text = new Map(files.map((f) => [f.path, f.src]))
    const host = ts.createCompilerHost(options)
    const getSource = host.getSourceFile.bind(host)
    host.getSourceFile = (name, lang, ...rest) => (text.has(name) ? ts.createSourceFile(name, text.get(name), lang, true, name.endsWith('.ets') ? (ts.ScriptKind.ETS ?? ts.ScriptKind.TS) : ts.ScriptKind.TS) : getSource(name, lang, ...rest))
    const prog = ts.createProgram({ rootNames: [...files.map((f) => f.path), ...comps], options, host })
    const chk = prog.getTypeChecker()

    // 1. 数值操作数
    const NUM = ts.TypeFlags.NumberLike
    const ARITH = new Set([ts.SyntaxKind.PlusToken, ts.SyntaxKind.MinusToken, ts.SyntaxKind.AsteriskToken])
    const numeric = new Map()
    let count = 0
    const isNum = (e) => {
      const t = chk.getTypeAtLocation(e)
      // 只认确定的 number（含数字字面量 / 数值枚举）；联合类型、any、unknown 一律不算
      return !!t && (t.flags & NUM) !== 0 && !(t.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown | ts.TypeFlags.Union))
    }
    for (const f of files) {
      const sf = prog.getSourceFile(f.path)
      if (!sf) continue
      const set = new Set()
      const v = (node) => {
        if (ts.isBinaryExpression(node) && ARITH.has(node.operatorToken.kind) && isNum(node.left) && isNum(node.right)) {
          set.add(`${node.left.getStart()}:${node.left.end}`)
          set.add(`${node.right.getStart()}:${node.right.end}`)
          count++
        }
        ts.forEachChild(node, v)
      }
      v(sf)
      numeric.set(f.path, set)
    }

    // 2. 名字 → 声明
    const nodeAt = (sf, pos) => {
      let hit = null
      const v = (n) => {
        if (pos < n.getStart() || pos >= n.end) return
        if (ts.isIdentifier(n) && n.getStart() === pos) hit = n
        else ts.forEachChild(n, v)
      }
      v(sf)
      return hit
    }
    const declOf = (path, pos) => {
      const sf = prog.getSourceFile(path)
      const id = sf && nodeAt(sf, pos)
      if (!id) return null
      const sym = chk.getSymbolAtLocation(id)
      const d = sym && sym.declarations && sym.declarations.length === 1 ? sym.declarations[0] : null
      return d && d.name ? `${d.getSourceFile().fileName}:${d.name.getStart()}` : null
    }

    // 3. 自定义组件基类成员名（BaseCustomComponent / CustomComponent / CustomComponentV2 及其父类，含 CommonMethod 的全部属性方法）
    const componentBaseNames = new Set()
    const common = join(SDK, 'component', 'common.d.ts')
    if (existsSync(common)) {
      const sf = ts.createSourceFile(common, readFileSync(common, 'utf8'), ts.ScriptTarget.Latest, true)
      const classes = new Map()
      for (const st of sf.statements) if (ts.isClassDeclaration(st) && st.name) classes.set(st.name.text, st)
      const seen = new Set()
      const collect = (name) => {
        const c = classes.get(name)
        if (!c || seen.has(name)) return
        seen.add(name)
        for (const m of c.members) if (m.name && ts.isIdentifier(m.name)) componentBaseNames.add(m.name.text)
        for (const h of c.heritageClauses || []) for (const t of h.types) collect(t.expression.getText())
      }
      for (const n of ['BaseCustomComponent', 'CustomComponent', 'CustomComponentV2']) collect(n)
    }
    return { numeric, count, declOf, componentBaseNames }
  } catch (e) {
    return null
  }
}
