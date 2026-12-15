// 编译器类型信息（插件第二步）：用 DevEco SDK 自带的 ArkTS 版 TypeScript 建类型检查程序（工程源码 + SDK 组件 / 接口声明），
// 找出所有「两边都是 number」的 + - * 表达式的操作数位置，交给加减乘改写使用（比本地推断覆盖更多：属性、数组长度、返回值等）。
// 取不到类型（SDK 布局不同、程序建立失败）时返回 null，调用方退回本地推断，不影响加固。
import { createRequire } from 'module'
import { existsSync, readdirSync } from 'fs'
import { join } from 'path'

export function numericOperands(files, sdkRoot) {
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
    // 用加固前的文本建程序（与变换的输入逐字一致，位置可直接对应）
    const text = new Map(files.map((f) => [f.path, f.src]))
    const host = ts.createCompilerHost(options)
    const getSource = host.getSourceFile.bind(host)
    host.getSourceFile = (name, lang, ...rest) => (text.has(name) ? ts.createSourceFile(name, text.get(name), lang, true, name.endsWith('.ets') ? (ts.ScriptKind.ETS ?? ts.ScriptKind.TS) : ts.ScriptKind.TS) : getSource(name, lang, ...rest))
    const prog = ts.createProgram({ rootNames: [...files.map((f) => f.path), ...comps], options, host })
    const chk = prog.getTypeChecker()
    const NUM = ts.TypeFlags.NumberLike
    const ARITH = new Set([ts.SyntaxKind.PlusToken, ts.SyntaxKind.MinusToken, ts.SyntaxKind.AsteriskToken])
    const out = new Map()
    let n = 0
    for (const f of files) {
      const sf = prog.getSourceFile(f.path)
      if (!sf) continue
      const set = new Set()
      const isNum = (e) => {
        const t = chk.getTypeAtLocation(e)
        // 只认确定的 number（含数字字面量类型）；联合类型、any、unknown 一律不算
        return !!t && (t.flags & NUM) !== 0 && !(t.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown | ts.TypeFlags.Union))
      }
      const v = (node) => {
        if (ts.isBinaryExpression(node) && ARITH.has(node.operatorToken.kind) && isNum(node.left) && isNum(node.right)) {
          set.add(`${node.left.getStart()}:${node.left.end}`)
          set.add(`${node.right.getStart()}:${node.right.end}`)
          n++
        }
        ts.forEachChild(node, v)
      }
      v(sf)
      out.set(f.path, set)
    }
    return { byFile: out, count: n }
  } catch (e) {
    return null
  }
}
