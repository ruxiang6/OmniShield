// H5 / 小程序 JS 代码虚拟化（BK-070 JSVMP）：选中的函数编译成本次加固随机编码的字节码，由插在同一文件里的解释器执行（不用 eval，小程序可用）。
//   · 选择：web.vmp.include（函数名通配）、函数体首句 'use vmp' 指令、web.vmp.all（全部可虚拟化的函数）
//   · 原函数保留位置、名字与 length，函数体换成「调解释器」；外层变量经当场生成的取值 / 赋值闭包访问（闭包、全局、递归语义不变）
//   · 栈式虚拟机：语句（var/let/const、if、for、for-in、for-of、while、do、switch、try/catch/finally、break/continue/return/throw）、
//     表达式（运算、逻辑短路、?? / ?.、赋值与复合赋值、++/--、调用 / new / 展开、对象 / 数组 / 模板字面量、正则、typeof / delete / in /
//     instanceof）、嵌套函数与箭头函数（闭包环境链、各自的 this / arguments）
//   · 不支持（整个函数保持原样）：async / 生成器、class、解构、getter / setter、标签、with、直接 eval、super / new.target、
//     循环里的闭包捕获 let / const
//   · 每个文件独立的随机操作码编号与字节码加密密钥（多态）；解释器随后与业务代码一起再混淆
import { randomBytes } from 'crypto'
import { createRequire } from 'module'
import { join } from 'path'
import { PROJECT_ROOT } from '../../core/util.mjs'

const req = createRequire(join(PROJECT_ROOT, 'package.json'))
const OPS = ['CONST', 'UNDEF', 'POP', 'DUP', 'DUP2', 'LOADL', 'STOREL', 'LOADE', 'STOREE', 'TYPEOFE', 'THIS', 'ARGS', 'GETP', 'SETP', 'DELP', 'CALL', 'CALLT', 'CALLA', 'NEW', 'NEWA', 'BIN', 'UN', 'INC', 'DEC', 'TONUM', 'JMP', 'JF', 'JT', 'JFK', 'JTK', 'JNK', 'OPT', 'OPT2', 'RET', 'THROW', 'ARR', 'APUSH', 'ASPREAD', 'AHOLE', 'OBJ', 'OSET', 'OSPREAD', 'CLOS', 'REGEX', 'TOSTR', 'ITERK', 'ITERO', 'NEXT', 'TRY', 'ENDTRY', 'NOP', 'ROT3', 'UNDER2', 'OPROTO', 'CALLEE']
const BINS = ['+', '-', '*', '/', '%', '**', '==', '!=', '===', '!==', '<', '>', '<=', '>=', '<<', '>>', '>>>', '&', '|', '^', 'in', 'instanceof']
const UNS = ['-', '+', '!', '~', 'typeof', 'void']

class Unsupported extends Error {}
const no = (why) => {
  throw new Unsupported(why)
}

/** 收集函数作用域内（不进嵌套函数）的 var 名与顶层函数声明 */
function hoistVars(body, out = new Set()) {
  const visit = (n) => {
    if (!n || typeof n !== 'object') return
    if (Array.isArray(n)) return n.forEach(visit)
    if (/Function/.test(n.type) || n.type === 'ClassDeclaration' || n.type === 'ClassExpression') return
    if (n.type === 'VariableDeclaration' && n.kind === 'var') for (const d of n.declarations) d.id.type === 'Identifier' ? out.add(d.id.name) : no('解构声明')
    for (const k in n) if (k !== 'type' && k !== 'start' && k !== 'end' && n[k] && typeof n[k] === 'object') visit(n[k])
  }
  visit(body)
  return out
}

/** 一个函数里引用到的名字（含嵌套函数，用于循环闭包检查） */
function namesIn(n, out = new Set()) {
  if (!n || typeof n !== 'object') return out
  if (Array.isArray(n)) {
    n.forEach((x) => namesIn(x, out))
    return out
  }
  if (n.type === 'Identifier') out.add(n.name)
  for (const k in n) {
    if (k === 'type' || k === 'start' || k === 'end') continue
    if ((n.type === 'MemberExpression' && k === 'property' && !n.computed) || (n.type === 'Property' && k === 'key' && !n.computed)) continue
    if (n[k] && typeof n[k] === 'object') namesIn(n[k], out)
  }
  return out
}

class Compiler {
  constructor(opIndex, strict) {
    this.op = opIndex
    this.protos = []
    this.ext = new Map() // 名字 → { i, set, typeOf }
    this.strictRoot = strict
  }

  ext1(name, set) {
    let e = this.ext.get(name)
    if (!e) this.ext.set(name, (e = { i: this.ext.size, set: false }))
    if (set) e.set = true
    return e.i
  }

  /** 编译一个函数（AST 节点）→ 原型序号 */
  fn(node, parent, name) {
    if (node.async || node.generator) no('async / 生成器')
    const isArrow = node.type === 'ArrowFunctionExpression'
    const P = { c: [], k: [], n: 0, l: 0, r: -1, ar: isArrow ? 1 : 0, s: 0, nm: name || (node.id && node.id.name) || '', len: 0, ch: [] }
    const id = this.protos.length
    this.protos.push(P)
    const body = node.body
    const directive = body.type === 'BlockStatement' && body.body.some((s) => s.directive === 'use strict')
    const ctx = { P, parent, scopes: [new Map()], strict: (parent ? parent.strict : this.strictRoot) || directive, loops: [], tries: [], loopDepth: 0, consts: new Map() }
    P.s = ctx.strict ? 1 : 0
    const top = ctx.scopes[0]
    const slot = () => P.l++
    // 参数
    let len = 0
    let sawDefault = false
    node.params.forEach((p, i) => {
      if (p.type === 'Identifier') {
        top.set(p.name, { i: slot() })
        if (!sawDefault) len++
      } else if (p.type === 'AssignmentPattern' && p.left.type === 'Identifier') {
        top.set(p.left.name, { i: slot() })
        sawDefault = true
      } else if (p.type === 'RestElement' && p.argument.type === 'Identifier') {
        top.set(p.argument.name, { i: slot() })
        P.r = i
        sawDefault = true
      } else no('解构参数')
    })
    P.n = node.params.length - (P.r >= 0 ? 1 : 0)
    P.len = len
    // var 与函数声明提升
    this.cur = ctx
    // 命名函数表达式：名字在函数内部指向自己（嵌套函数；最外层由保留下来的原函数名提供）
    if (parent && node.type === 'FunctionExpression' && node.id && !top.has(node.id.name)) {
      const b = { i: slot() }
      top.set(node.id.name, b)
      this.emit('CALLEE')
      this.emit('STOREL', 0, b.i)
      this.emit('POP')
    }
    if (body.type === 'BlockStatement') {
      for (const v of hoistVars(body.body)) if (!top.has(v)) top.set(v, { i: slot(), undef: true })
      for (const s of body.body) if (s.type === 'FunctionDeclaration' && !top.has(s.id.name)) top.set(s.id.name, { i: slot() })
      for (const [nm, b] of this.declareBlock(body.body.filter((x) => x.type !== 'FunctionDeclaration'))) if (!top.has(nm)) top.set(nm, b)
    }
    // 默认值
    node.params.forEach((p) => {
      if (p.type !== 'AssignmentPattern') return
      const b = top.get(p.left.name)
      const skip = this.label()
      this.emit('LOADL', 0, b.i)
      this.emit('UNDEF')
      this.emit('BIN', BINS.indexOf('!=='))
      this.jump('JT', skip)
      this.expr(p.right, p.left.name)
      this.emit('STOREL', 0, b.i)
      this.emit('POP')
      this.place(skip)
    })
    if (body.type === 'BlockStatement') {
      this.hoistFuncs(body.body)
      this.stmts(body.body)
      this.emit('UNDEF')
      this.emit('RET')
    } else {
      this.expr(body)
      this.emit('RET')
    }
    this.cur = parent
    return id
  }

  // ── 发射 ──
  emit(op, ...a) {
    const P = this.cur.P
    P.c.push(this.op[op], ...a)
  }
  label() {
    return { at: -1, refs: [] }
  }
  jump(op, l) {
    const P = this.cur.P
    P.c.push(this.op[op], l.at >= 0 ? l.at : 0)
    if (l.at < 0) l.refs.push([P, P.c.length - 1])
  }
  place(l) {
    l.at = this.cur.P.c.length
    for (const [P, i] of l.refs) P.c[i] = l.at
  }
  konst(v) {
    const P = this.cur.P
    const key = typeof v + ':' + (typeof v === 'number' && Object.is(v, -0) ? '-0' : String(v))
    const m = this.cur.consts
    if (m.has(key)) return m.get(key)
    P.k.push(v)
    m.set(key, P.k.length - 1)
    return P.k.length - 1
  }
  tmp() {
    return this.cur.P.l++
  }

  // ── 作用域 ──
  declareBlock(stmts) {
    const sc = new Map()
    for (const s of stmts) {
      if (s.type === 'VariableDeclaration' && s.kind !== 'var') for (const d of s.declarations) d.id.type === 'Identifier' ? sc.set(d.id.name, { i: this.tmp(), inLoop: this.cur.loopDepth > 0 }) : no('解构声明')
      if (s.type === 'FunctionDeclaration') sc.set(s.id.name, { i: this.tmp() })
      if (s.type === 'ClassDeclaration') no('class')
    }
    return sc
  }
  resolve(name) {
    let depth = 0
    for (let c = this.cur; c; c = c.parent, depth++) {
      for (let s = c.scopes.length - 1; s >= 0; s--) {
        const b = c.scopes[s].get(name)
        if (b) return { depth, i: b.i, b }
      }
    }
    return null
  }
  hoistFuncs(stmts) {
    for (const s of stmts) {
      if (s.type !== 'FunctionDeclaration') continue
      const r = this.resolve(s.id.name)
      this.closure(s, s.id.name)
      this.emit('STOREL', r.depth, r.i)
      this.emit('POP')
    }
  }
  closure(node, name) {
    // 循环里的闭包捕获循环内的 let / const：每轮迭代的独立绑定无法用函数级槽位表达
    if (this.cur.loopDepth > 0) {
      for (const n of namesIn(node)) {
        const r = this.resolve(n)
        if (r && r.b.inLoop) no('循环内闭包捕获 let/const')
      }
    }
    const id = this.fn(node, this.cur, name)
    const P = this.cur.P
    P.ch.push(id)
    this.emit('CLOS', P.ch.length - 1)
  }

  loadName(name) {
    if (name === 'undefined' && !this.resolve(name)) return this.emit('UNDEF')
    if (name === 'arguments' && !this.resolve(name)) {
      // 最近的非箭头函数的 arguments（箭头函数帧继承外层的）；整条链都是箭头函数时 arguments 在虚拟化范围之外
      for (let c = this.cur; c; c = c.parent) if (!c.P.ar) return this.emit('ARGS')
    }
    const r = this.resolve(name)
    if (r) this.emit('LOADL', r.depth, r.i)
    else this.emit('LOADE', this.ext1(name, false))
  }
  storeName(name) {
    const r = this.resolve(name)
    if (r) this.emit('STOREL', r.depth, r.i)
    else this.emit('STOREE', this.ext1(name, true))
  }

  // ── 语句 ──
  stmts(list) {
    for (const s of list) this.stmt(s)
  }
  block(stmts) {
    const sc = this.declareBlock(stmts)
    this.cur.scopes.push(sc)
    this.hoistFuncs(stmts)
    this.stmts(stmts)
    this.cur.scopes.pop()
  }
  stmt(s) {
    switch (s.type) {
      case 'ExpressionStatement':
        this.expr(s.expression)
        this.emit('POP')
        return
      case 'VariableDeclaration':
        for (const d of s.declarations) {
          if (d.id.type !== 'Identifier') no('解构声明')
          if (d.init) {
            this.expr(d.init, d.id.name)
            this.storeName(d.id.name)
            this.emit('POP')
          } else if (s.kind !== 'var') {
            this.emit('UNDEF')
            this.storeName(d.id.name)
            this.emit('POP')
          }
        }
        return
      case 'FunctionDeclaration':
      case 'EmptyStatement':
        return
      case 'DebuggerStatement':
        return this.emit('NOP')
      case 'BlockStatement':
        return this.block(s.body)
      case 'ReturnStatement': {
        if (s.argument) this.expr(s.argument)
        else this.emit('UNDEF')
        if (this.cur.tries.length) {
          const t = this.tmp()
          this.emit('STOREL', 0, t)
          this.emit('POP')
          this.unwind(0)
          this.emit('LOADL', 0, t)
        }
        return this.emit('RET')
      }
      case 'ThrowStatement':
        this.expr(s.argument)
        return this.emit('THROW')
      case 'IfStatement': {
        const els = this.label()
        const end = this.label()
        this.expr(s.test)
        this.jump('JF', els)
        this.stmt(s.consequent)
        if (s.alternate) this.jump('JMP', end)
        this.place(els)
        if (s.alternate) this.stmt(s.alternate)
        this.place(end)
        return
      }
      case 'WhileStatement':
      case 'DoWhileStatement': {
        const top = this.label()
        const cont = this.label()
        const end = this.label()
        if (s.type === 'WhileStatement') {
          this.place(top)
          this.place(cont)
          this.expr(s.test)
          this.jump('JF', end)
          this.loop(s.body, end, cont)
          this.jump('JMP', top)
        } else {
          this.place(top)
          this.loop(s.body, end, cont)
          this.place(cont)
          this.expr(s.test)
          this.jump('JT', top)
        }
        this.place(end)
        return
      }
      case 'ForStatement': {
        const sc = new Map()
        this.cur.loopDepth++
        if (s.init && s.init.type === 'VariableDeclaration' && s.init.kind !== 'var') for (const d of s.init.declarations) d.id.type === 'Identifier' ? sc.set(d.id.name, { i: this.tmp(), inLoop: true }) : no('解构声明')
        this.cur.loopDepth--
        this.cur.scopes.push(sc)
        if (s.init) {
          if (s.init.type === 'VariableDeclaration') this.stmt(s.init)
          else {
            this.expr(s.init)
            this.emit('POP')
          }
        }
        const top = this.label()
        const cont = this.label()
        const end = this.label()
        this.place(top)
        if (s.test) {
          this.expr(s.test)
          this.jump('JF', end)
        }
        this.loop(s.body, end, cont)
        this.place(cont)
        if (s.update) {
          this.expr(s.update)
          this.emit('POP')
        }
        this.jump('JMP', top)
        this.place(end)
        this.cur.scopes.pop()
        return
      }
      case 'ForInStatement':
      case 'ForOfStatement': {
        if (s.await) no('for await')
        const sc = new Map()
        let target = null
        if (s.left.type === 'VariableDeclaration') {
          const d = s.left.declarations[0]
          if (d.id.type !== 'Identifier' || d.init) no('解构 / 带初值的 for-in')
          if (s.left.kind !== 'var') sc.set(d.id.name, { i: this.tmp(), inLoop: true })
          target = { type: 'Identifier', name: d.id.name }
        } else if (s.left.type === 'Identifier' || s.left.type === 'MemberExpression') target = s.left
        else no('解构循环变量')
        this.expr(s.right)
        this.emit(s.type === 'ForInStatement' ? 'ITERK' : 'ITERO')
        const it = this.tmp()
        this.emit('STOREL', 0, it)
        this.emit('POP')
        this.cur.scopes.push(sc)
        const top = this.label()
        const end = this.label()
        this.place(top)
        this.emit('LOADL', 0, it)
        this.jump('NEXT', end)
        this.assignTo(target, () => {})
        this.emit('POP')
        this.loop(s.body, end, top)
        this.jump('JMP', top)
        this.place(end)
        this.cur.scopes.pop()
        return
      }
      case 'BreakStatement':
      case 'ContinueStatement': {
        if (s.label) no('标签')
        const L = [...this.cur.loops].reverse().find((x) => s.type === 'BreakStatement' || x.cont)
        if (!L) no('break 位置')
        this.unwind(L.tries)
        return this.jump('JMP', s.type === 'BreakStatement' ? L.brk : L.cont)
      }
      case 'SwitchStatement': {
        this.expr(s.discriminant)
        const d = this.tmp()
        this.emit('STOREL', 0, d)
        this.emit('POP')
        const sc = this.declareBlock(s.cases.flatMap((c) => c.consequent))
        this.cur.scopes.push(sc)
        const labels = s.cases.map(() => this.label())
        const end = this.label()
        s.cases.forEach((c, i) => {
          if (!c.test) return
          this.emit('LOADL', 0, d)
          this.expr(c.test)
          this.emit('BIN', BINS.indexOf('==='))
          this.jump('JT', labels[i])
        })
        const def = s.cases.findIndex((c) => !c.test)
        this.jump('JMP', def >= 0 ? labels[def] : end)
        this.cur.loops.push({ brk: end, cont: null, tries: this.cur.tries.length })
        this.hoistFuncs(s.cases.flatMap((c) => c.consequent))
        s.cases.forEach((c, i) => {
          this.place(labels[i])
          this.stmts(c.consequent)
        })
        this.cur.loops.pop()
        this.place(end)
        this.cur.scopes.pop()
        return
      }
      case 'TryStatement':
        return this.tryStmt(s)
      case 'LabeledStatement':
        no('标签')
      // eslint-disable-next-line no-fallthrough
      case 'WithStatement':
        no('with')
      // eslint-disable-next-line no-fallthrough
      case 'ClassDeclaration':
        no('class')
      // eslint-disable-next-line no-fallthrough
      default:
        no('语句 ' + s.type)
    }
  }
  loop(body, brk, cont) {
    this.cur.loops.push({ brk, cont, tries: this.cur.tries.length })
    this.cur.loopDepth++
    this.stmt(body)
    this.cur.loopDepth--
    this.cur.loops.pop()
  }
  /** 跳出 try：从内到外依次弹出异常处理并执行 finally（只到第 depth 层） */
  unwind(depth) {
    const tries = this.cur.tries
    for (let i = tries.length - 1; i >= depth; i--) {
      const t = tries[i]
      if (t.inTry) this.emit('ENDTRY')
      if (t.fin) {
        const saved = tries.splice(i)
        this.block(t.fin.body)
        tries.push(...saved)
      }
    }
  }
  tryStmt(s) {
    const tries = this.cur.tries
    const fin = s.finalizer
    const catchL = this.label()
    const end = this.label()
    const entry = { fin, inTry: true }
    this.jump('TRY', catchL)
    tries.push(entry)
    this.block(s.block.body)
    tries.pop()
    this.emit('ENDTRY')
    if (fin) this.block(fin.body)
    this.jump('JMP', end)
    this.place(catchL)
    const rethrow = () => {
      const t = this.tmp()
      this.emit('STOREL', 0, t)
      this.emit('POP')
      if (fin) this.block(fin.body)
      this.emit('LOADL', 0, t)
      this.emit('THROW')
    }
    if (s.handler) {
      const c2 = this.label()
      if (fin) this.jump('TRY', c2)
      const entry2 = { fin, inTry: !!fin }
      tries.push(entry2)
      const sc = new Map()
      if (s.handler.param) {
        if (s.handler.param.type !== 'Identifier') no('解构 catch 参数')
        sc.set(s.handler.param.name, { i: this.tmp(), inLoop: this.cur.loopDepth > 0 })
      }
      this.cur.scopes.push(sc)
      if (s.handler.param) this.emit('STOREL', 0, sc.get(s.handler.param.name).i)
      this.emit('POP')
      this.block(s.handler.body.body)
      this.cur.scopes.pop()
      tries.pop()
      if (fin) {
        this.emit('ENDTRY')
        this.block(fin.body)
        this.jump('JMP', end)
        this.place(c2)
        rethrow()
      }
    } else rethrow()
    this.place(end)
  }

  // ── 表达式（结果压栈） ──
  expr(e, inferName) {
    switch (e.type) {
      case 'Literal':
        if (e.regex) {
          this.emit('REGEX', this.konst(e.regex.pattern), this.konst(e.regex.flags))
          return
        }
        if (e.value === null) return this.emit('CONST', this.konst(null))
        if (e.bigint !== undefined) return this.emit('CONST', this.konst(BigInt(e.bigint)))
        return this.emit('CONST', this.konst(e.value))
      case 'Identifier':
        return this.loadName(e.name)
      case 'ThisExpression':
        return this.emit('THIS')
      case 'TemplateLiteral': {
        this.emit('CONST', this.konst(e.quasis[0].value.cooked))
        e.expressions.forEach((x, i) => {
          this.expr(x)
          this.emit('TOSTR')
          this.emit('BIN', 0)
          this.emit('CONST', this.konst(e.quasis[i + 1].value.cooked))
          this.emit('BIN', 0)
        })
        return
      }
      case 'ArrayExpression': {
        if (e.elements.every((x) => x && x.type !== 'SpreadElement')) {
          for (const x of e.elements) this.expr(x)
          return this.emit('ARR', e.elements.length)
        }
        this.emit('ARR', 0)
        for (const x of e.elements) {
          if (!x) this.emit('AHOLE')
          else if (x.type === 'SpreadElement') {
            this.expr(x.argument)
            this.emit('ASPREAD')
          } else {
            this.expr(x)
            this.emit('APUSH')
          }
        }
        return
      }
      case 'ObjectExpression': {
        this.emit('OBJ')
        for (const p of e.properties) {
          if (p.type === 'SpreadElement') {
            this.expr(p.argument)
            this.emit('OSPREAD')
            continue
          }
          if (p.kind !== 'init') no('getter / setter')
          const nm = p.computed ? '' : p.key.type === 'Identifier' ? p.key.name : String(p.key.value)
          if (p.method && JSON.stringify(p.value).includes('"Super"')) no('super')
          if (!p.computed && !p.shorthand && !p.method && nm === '__proto__') {
            this.expr(p.value)
            this.emit('OPROTO')
            continue
          }
          if (p.computed) this.expr(p.key)
          else this.emit('CONST', this.konst(nm))
          this.expr(p.value, nm)
          this.emit('OSET')
        }
        return
      }
      case 'FunctionExpression':
      case 'ArrowFunctionExpression':
        return this.closure(e, (e.id && e.id.name) || inferName || '')
      case 'UnaryExpression': {
        if (e.operator === 'typeof' && e.argument.type === 'Identifier' && !this.resolve(e.argument.name)) return this.emit('TYPEOFE', this.ext1(e.argument.name, false))
        if (e.operator === 'delete') {
          if (e.argument.type === 'MemberExpression') {
            if (e.argument.optional) no('delete ?.')
            this.expr(e.argument.object)
            this.memberKey(e.argument)
            return this.emit('DELP')
          }
          if (e.argument.type === 'Identifier') no('delete 变量')
          this.expr(e.argument)
          this.emit('POP')
          return this.emit('CONST', this.konst(true))
        }
        this.expr(e.argument)
        return this.emit('UN', UNS.indexOf(e.operator))
      }
      case 'BinaryExpression':
        if (e.left.type === 'PrivateIdentifier') no('私有字段')
        this.expr(e.left)
        this.expr(e.right)
        return this.emit('BIN', BINS.indexOf(e.operator))
      case 'LogicalExpression': {
        const end = this.label()
        this.expr(e.left)
        this.jump(e.operator === '&&' ? 'JFK' : e.operator === '||' ? 'JTK' : 'JNK', end)
        this.expr(e.right)
        this.place(end)
        return
      }
      case 'ConditionalExpression': {
        const els = this.label()
        const end = this.label()
        this.expr(e.test)
        this.jump('JF', els)
        this.expr(e.consequent)
        this.jump('JMP', end)
        this.place(els)
        this.expr(e.alternate)
        this.place(end)
        return
      }
      case 'SequenceExpression':
        e.expressions.forEach((x, i) => {
          this.expr(x)
          if (i < e.expressions.length - 1) this.emit('POP')
        })
        return
      case 'AssignmentExpression': {
        if (e.operator === '&&=' || e.operator === '||=' || e.operator === '??=') no('逻辑赋值')
        const name = e.left.type === 'Identifier' ? e.left.name : ''
        if (e.operator === '=') return this.assignTo(e.left, () => this.expr(e.right, name), true)
        const op = BINS.indexOf(e.operator.slice(0, -1))
        return this.assignTo(
          e.left,
          () => {
            this.expr(e.right)
            this.emit('BIN', op)
          },
          true,
          true
        )
      }
      case 'UpdateExpression':
        return this.update(e)
      case 'MemberExpression':
        if (e.property.type === 'PrivateIdentifier') no('私有字段')
        if (e.object.type === 'Super') no('super')
        this.expr(e.object)
        this.memberKey(e)
        return this.emit('GETP')
      case 'ChainExpression': {
        const end = this.label()
        this.chainEnd = end
        this.chain(e.expression, end)
        this.place(end)
        return
      }
      case 'CallExpression':
        return this.call(e, null)
      case 'NewExpression': {
        this.expr(e.callee)
        if (e.arguments.some((a) => a.type === 'SpreadElement')) {
          this.argArray(e.arguments)
          return this.emit('NEWA')
        }
        for (const a of e.arguments) this.expr(a)
        return this.emit('NEW', e.arguments.length)
      }
      case 'TaggedTemplateExpression':
        no('标签模板')
      // eslint-disable-next-line no-fallthrough
      case 'ClassExpression':
        no('class')
      // eslint-disable-next-line no-fallthrough
      case 'YieldExpression':
      case 'AwaitExpression':
        no('yield / await')
      // eslint-disable-next-line no-fallthrough
      case 'MetaProperty':
        no('new.target / import.meta')
      // eslint-disable-next-line no-fallthrough
      case 'ImportExpression':
        no('import()')
      // eslint-disable-next-line no-fallthrough
      default:
        no('表达式 ' + e.type)
    }
  }
  memberKey(m) {
    if (m.computed) this.expr(m.property)
    else this.emit('CONST', this.konst(m.property.name))
  }
  argArray(args) {
    this.emit('ARR', 0)
    for (const a of args) {
      if (a.type === 'SpreadElement') {
        this.expr(a.argument)
        this.emit('ASPREAD')
      } else {
        this.expr(a)
        this.emit('APUSH')
      }
    }
  }
  /** 调用；end = 可选链出口（?. 短路） */
  call(e, end) {
    if (e.callee.type === 'Super') no('super')
    if (e.callee.type === 'Identifier' && e.callee.name === 'eval' && !this.resolve('eval')) no('直接 eval')
    const spread = e.arguments.some((a) => a.type === 'SpreadElement')
    const callee = e.callee
    if (callee.type === 'MemberExpression') {
      if (callee.property.type === 'PrivateIdentifier') no('私有字段')
      if (callee.object.type === 'Super') no('super')
      if (end) this.chain(callee.object, end)
      else this.expr(callee.object)
      if (callee.optional) this.jump('OPT', end)
      this.emit('DUP')
      this.memberKey(callee)
      this.emit('GETP')
      if (e.optional) this.jump('OPT2', end)
      if (spread) {
        this.argArray(e.arguments)
        return this.emit('CALLA')
      }
      for (const a of e.arguments) this.expr(a)
      return this.emit('CALLT', e.arguments.length)
    }
    this.emit('UNDEF')
    if (end && (callee.type === 'CallExpression' || callee.type === 'MemberExpression')) this.chain(callee, end)
    else this.expr(callee)
    if (e.optional) this.jump('OPT2', end)
    if (spread) {
      this.argArray(e.arguments)
      return this.emit('CALLA')
    }
    for (const a of e.arguments) this.expr(a)
    this.emit('CALLT', e.arguments.length)
  }
  chain(e, end) {
    if (e.type === 'CallExpression') return this.call(e, end)
    if (e.type === 'MemberExpression') {
      if (e.property.type === 'PrivateIdentifier') no('私有字段')
      this.chain(e.object, end)
      if (e.optional) this.jump('OPT', end)
      this.memberKey(e)
      return this.emit('GETP')
    }
    return this.expr(e)
  }
  /** 赋值到目标；value() 压入新值。compound：先读旧值（栈顶）再由 value() 合成 */
  assignTo(t, value, hasValue = true, compound = false) {
    if (t.type === 'Identifier') {
      if (compound) this.loadName(t.name)
      value()
      this.storeName(t.name)
      return
    }
    if (t.type === 'MemberExpression') {
      if (t.optional) no('?. 赋值')
      if (t.object.type === 'Super') no('super')
      if (!hasValue) {
        // for-in / for-of：栈顶已经是要赋的值
        this.expr(t.object)
        this.memberKey(t)
        this.emit('ROT3')
        this.emit('SETP')
        return
      }
      this.expr(t.object)
      this.memberKey(t)
      if (compound) {
        this.emit('DUP2')
        this.emit('GETP')
      }
      value()
      this.emit('SETP')
      return
    }
    no('解构赋值')
  }
  update(e) {
    const inc = e.operator === '++' ? 'INC' : 'DEC'
    const t = e.argument
    if (t.type === 'Identifier') {
      this.loadName(t.name)
      this.emit('TONUM')
      if (e.prefix) {
        this.emit(inc)
        this.storeName(t.name)
      } else {
        this.emit('DUP')
        this.emit(inc)
        this.storeName(t.name)
        this.emit('POP')
      }
      return
    }
    if (t.type === 'MemberExpression') {
      if (t.optional) no('?. 自增')
      this.expr(t.object)
      this.memberKey(t)
      this.emit('DUP2')
      this.emit('GETP')
      this.emit('TONUM')
      if (e.prefix) {
        this.emit(inc)
        this.emit('SETP')
      } else {
        // [obj key old] → 结果 old，写回 old+1
        this.emit('UNDER2')
        this.emit(inc)
        this.emit('SETP')
        this.emit('POP')
      }
      return
    }
    no('自增目标')
  }
}

/** for-in / for-of 赋值：栈顶是值；Identifier 用 store，Member 需要把值移到 obj/key 之后 */
Compiler.prototype.assignTo = (function (orig) {
  return function (t, value, hasValue = true, compound = false) {
    if (value && value.length === 0 && hasValue === true && !compound && arguments.length === 2) {
      // for-in / for-of 目标（value 为空函数）
      if (t.type === 'Identifier') return this.storeName(t.name)
      return orig.call(this, t, value, false, false)
    }
    return orig.call(this, t, value, hasValue, compound)
  }
})(Compiler.prototype.assignTo)

/** 生成解释器源码（每个文件独立的操作码编号） */
function runtime(name, op, key) {
  const c = (o) => op[o]
  return `var ${name} = (function () {
'use strict';
var G = typeof globalThis !== 'undefined' ? globalThis : typeof window !== 'undefined' ? window : typeof self !== 'undefined' ? self : typeof global !== 'undefined' ? global : {};
var K = ${JSON.stringify([...key])}, D = {}, B = {};
function b64(s) {
  var A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/', o = [], buf = 0, bits = 0, i, v;
  for (i = 0; i < s.length; i++) { v = A.indexOf(s.charAt(i)); if (v < 0) continue; buf = (buf << 6) | v; bits += 6; if (bits >= 8) { bits -= 8; o.push(String.fromCharCode((buf >> bits) & 255)); } }
  return o.join('');
}
function dec(s) {
  var raw = b64(s);
  var u = new Array(raw.length), i, x = 0;
  for (i = 0; i < raw.length; i++) { x = (x * 31 + K[i % K.length] + i) & 255; u[i] = String.fromCharCode(raw.charCodeAt(i) ^ x); }
  var t = decodeURIComponent(escape(u.join('')));
  return JSON.parse(t, function (k, v) { if (v && typeof v === 'object' && v.$ !== undefined) { if (v.$ === 'n') return BigInt(v.v); if (v.$ === 'd') return Number(v.v); if (v.$ === 'u') return undefined; } return v; });
}
function bin(o, a, b) {
  switch (o) {
    case 0: return a + b; case 1: return a - b; case 2: return a * b; case 3: return a / b; case 4: return a % b; case 5: if (typeof a === 'bigint') { if (typeof b !== 'bigint') throw new TypeError('Cannot mix BigInt and other types'); if (b < BigInt(0)) throw new RangeError('Exponent must be non-negative'); var r = BigInt(1), j; for (j = BigInt(0); j < b; j++) r *= a; return r; } return Math.pow(a, b);
    case 6: return a == b; case 7: return a != b; case 8: return a === b; case 9: return a !== b; case 10: return a < b; case 11: return a > b; case 12: return a <= b; case 13: return a >= b;
    case 14: return a << b; case 15: return a >> b; case 16: return a >>> b; case 17: return a & b; case 18: return a | b; case 19: return a ^ b; case 20: return a in b; default: return a instanceof b;
  }
}
function un(o, a) { switch (o) { case 0: return -a; case 1: return +a; case 2: return !a; case 3: return ~a; case 4: return typeof a; default: return void 0; } }
function iterk(o) { var ks = [], k; if (o != null) for (k in o) ks.push(k); return { k: ks, i: 0, o: Object(o) }; }
function itero(o) { return { it: o[Symbol.iterator]() }; }
function cons(f, a) {
  if (typeof Reflect !== 'undefined' && Reflect.construct) return Reflect.construct(f, a);
  return new (Function.prototype.bind.apply(f, [null].concat(a)))();
}
function run(P, T, A, args, U, E, Q, C) {
  var L = new Array(P.l), F = { L: L, U: U, T: T, A: A, E: E, Q: Q }, S = [], H = [], pc = 0, c = P.c, k = P.k, i, a, b, f, n;
  if (!P.ar && !P.s) { if (T == null) F.T = G; else if (typeof T !== 'object' && typeof T !== 'function') F.T = Object(T); }
  for (i = 0; i < P.n; i++) L[i] = args[i];
  if (P.r >= 0) L[P.r] = Array.prototype.slice.call(args, P.r);
  for (;;) {
    try {
      for (;;) {
        switch (c[pc++]) {
          case ${c('CONST')}: S.push(k[c[pc++]]); break;
          case ${c('UNDEF')}: S.push(void 0); break;
          case ${c('POP')}: S.pop(); break;
          case ${c('DUP')}: S.push(S[S.length - 1]); break;
          case ${c('DUP2')}: S.push(S[S.length - 2], S[S.length - 1]); break;
          case ${c('ROT3')}: a = S.pop(); b = S.pop(); n = S.pop(); S.push(b, a, n); break;
          case ${c('UNDER2')}: a = S.pop(); b = S.pop(); n = S.pop(); S.push(a, n, b, a); break;
          case ${c('LOADL')}: f = F; for (n = c[pc++]; n > 0; n--) f = f.U; S.push(f.L[c[pc++]]); break;
          case ${c('STOREL')}: f = F; for (n = c[pc++]; n > 0; n--) f = f.U; f.L[c[pc++]] = S[S.length - 1]; break;
          case ${c('LOADE')}: S.push(F.E[c[pc++]][0]()); break;
          case ${c('STOREE')}: F.E[c[pc++]][1](S[S.length - 1]); break;
          case ${c('TYPEOFE')}: i = c[pc++]; try { S.push(typeof F.E[i][0]()); } catch (e) { if (e && e.name === 'ReferenceError') S.push('undefined'); else throw e; } break;
          case ${c('THIS')}: S.push(F.T); break;
          case ${c('ARGS')}: S.push(F.A); break;
          case ${c('GETP')}: b = S.pop(); a = S.pop(); S.push(a[b]); break;
          case ${c('SETP')}: n = S.pop(); b = S.pop(); a = S.pop(); if (a == null) throw new TypeError('Cannot set properties of ' + a); if (P.s) a[b] = n; else Object(a)[b] = n; S.push(n); break;
          case ${c('DELP')}: b = S.pop(); a = S.pop(); if (P.s) { if (!(delete Object(a)[b])) throw new TypeError('Cannot delete property'); S.push(true); } else S.push(delete Object(a)[b]); break;
          case ${c('CALL')}: n = c[pc++]; a = S.splice(S.length - n, n); f = S.pop(); S.push(f.apply(void 0, a)); break;
          case ${c('CALLT')}: n = c[pc++]; a = S.splice(S.length - n, n); f = S.pop(); b = S.pop(); if (typeof f !== 'function') throw new TypeError(typeof f + ' is not a function'); S.push(f.apply(b, a)); break;
          case ${c('CALLA')}: a = S.pop(); f = S.pop(); b = S.pop(); if (typeof f !== 'function') throw new TypeError(typeof f + ' is not a function'); S.push(f.apply(b, a)); break;
          case ${c('NEW')}: n = c[pc++]; a = S.splice(S.length - n, n); f = S.pop(); S.push(cons(f, a)); break;
          case ${c('NEWA')}: a = S.pop(); f = S.pop(); S.push(cons(f, a)); break;
          case ${c('BIN')}: b = S.pop(); a = S.pop(); S.push(bin(c[pc++], a, b)); break;
          case ${c('UN')}: S.push(un(c[pc++], S.pop())); break;
          case ${c('TONUM')}: a = S.pop(); S.push(typeof a === 'bigint' ? a : +a); break;
          case ${c('INC')}: a = S.pop(); S.push(typeof a === 'bigint' ? a + BigInt(1) : a + 1); break;
          case ${c('DEC')}: a = S.pop(); S.push(typeof a === 'bigint' ? a - BigInt(1) : a - 1); break;
          case ${c('JMP')}: pc = c[pc]; break;
          case ${c('JF')}: if (!S.pop()) pc = c[pc]; else pc++; break;
          case ${c('JT')}: if (S.pop()) pc = c[pc]; else pc++; break;
          case ${c('JFK')}: if (!S[S.length - 1]) pc = c[pc]; else { S.pop(); pc++; } break;
          case ${c('JTK')}: if (S[S.length - 1]) pc = c[pc]; else { S.pop(); pc++; } break;
          case ${c('JNK')}: if (S[S.length - 1] != null) pc = c[pc]; else { S.pop(); pc++; } break;
          case ${c('OPT')}: if (S[S.length - 1] == null) { S.pop(); S.push(void 0); pc = c[pc]; } else pc++; break;
          case ${c('OPT2')}: if (S[S.length - 1] == null) { S.pop(); S.pop(); S.push(void 0); pc = c[pc]; } else pc++; break;
          case ${c('RET')}: return S.pop();
          case ${c('THROW')}: throw S.pop();
          case ${c('ARR')}: n = c[pc++]; S.push(S.splice(S.length - n, n)); break;
          case ${c('APUSH')}: a = S.pop(); S[S.length - 1].push(a); break;
          case ${c('ASPREAD')}: a = S.pop(); b = S[S.length - 1]; f = a[Symbol.iterator](); for (n = f.next(); !n.done; n = f.next()) b.push(n.value); break;
          case ${c('AHOLE')}: S[S.length - 1].length++; break;
          case ${c('OBJ')}: S.push({}); break;
          case ${c('OSET')}: n = S.pop(); b = S.pop(); Object.defineProperty(S[S.length - 1], b, { value: n, writable: true, enumerable: true, configurable: true }); break;
          case ${c('OPROTO')}: n = S.pop(); if (n === null || typeof n === 'object' || typeof n === 'function') Object.setPrototypeOf(S[S.length - 1], n); break;
          case ${c('OSPREAD')}: a = S.pop(); if (a != null) { b = S[S.length - 1]; f = Object(a); for (n in f) if (Object.prototype.hasOwnProperty.call(f, n)) b[n] = f[n]; i = Object.getOwnPropertySymbols ? Object.getOwnPropertySymbols(f) : []; for (n = 0; n < i.length; n++) if (Object.prototype.propertyIsEnumerable.call(f, i[n])) b[i[n]] = f[i[n]]; } break;
          case ${c('CLOS')}: S.push(mk(P.ch[c[pc++]], F)); break;
          case ${c('REGEX')}: a = k[c[pc++]]; b = k[c[pc++]]; S.push(new RegExp(a, b)); break;
          case ${c('TOSTR')}: a = S.pop(); if (typeof a === 'symbol') throw new TypeError('Cannot convert a Symbol value to a string'); S.push(String(a)); break;
          case ${c('ITERK')}: S.push(iterk(S.pop())); break;
          case ${c('ITERO')}: S.push(itero(S.pop())); break;
          case ${c('NEXT')}: a = S.pop(); if (a.it) { b = a.it.next(); if (b.done) pc = c[pc]; else { S.push(b.value); pc++; } } else { while (a.i < a.k.length && !(a.k[a.i] in a.o)) a.i++; if (a.i >= a.k.length) pc = c[pc]; else { S.push(a.k[a.i++]); pc++; } } break;
          case ${c('TRY')}: H.push([c[pc++], S.length]); break;
          case ${c('ENDTRY')}: H.pop(); break;
          case ${c('NOP')}: break;
          case ${c('CALLEE')}: S.push(C); break;
          default: throw new Error('vm');
        }
      }
    } catch (e) {
      if (!H.length) throw e;
      a = H.pop(); S.length = a[1]; S.push(e); pc = a[0];
    }
  }
}
function mk(id, up) {
  var P = up.Q[id], fn;
  if (P.ar) fn = function () { if (this instanceof fn) throw new TypeError((P.nm || 'anonymous') + ' is not a constructor'); return run(P, up.T, up.A, arguments, up, up.E, up.Q, fn); };
  else fn = function () { return run(P, this, arguments, arguments, up, up.E, up.Q, fn); };
  try { Object.defineProperty(fn, 'length', { value: P.len }); Object.defineProperty(fn, 'name', { value: P.nm }); } catch (e) {}
  if (P.ar) try { delete fn.prototype; } catch (e) {}
  return fn;
}
return function (id, T, A, E) {
  var Q = D[id] || (D[id] = dec(B[id]));
  return run(Q[0], T, A, A, null, E, Q);
};
})();
`
}

/** 编码一组原型（函数及其嵌套函数） */
function encode(protos, key) {
  const json = JSON.stringify(protos, (k, v) => {
    if (typeof v === 'bigint') return { $: 'n', v: String(v) }
    if (typeof v === 'number' && (!Number.isFinite(v) || Object.is(v, -0))) return { $: 'd', v: Object.is(v, -0) ? '-0' : String(v) }
    if (v === undefined) return { $: 'u' }
    return v
  })
  const raw = Buffer.from(json, 'utf8')
  let x = 0
  for (let i = 0; i < raw.length; i++) {
    x = (x * 31 + key[i % key.length] + i) & 255
    raw[i] ^= x
  }
  return raw.toString('base64')
}

const glob = (p) => new RegExp('^' + String(p).replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$')

/**
 * 虚拟化一个 JS 文件。opts：include（函数名通配数组）、all（全部可虚拟化）、module（ES 模块）
 * 返回 { code, funcs: [最外层被虚拟化的函数名], skipped: [{ name, reason }], protos: 编译的函数总数（含嵌套） }
 */
export function virtualizeJs(code, opts = {}) {
  const acorn = req('acorn')
  const isModule = !!opts.module
  let ast
  try {
    ast = acorn.parse(code, { ecmaVersion: 'latest', sourceType: isModule ? 'module' : 'script', allowHashBang: true, allowReturnOutsideFunction: false })
  } catch (e) {
    return { code, funcs: [], skipped: [{ name: '(文件)', reason: '解析失败 ' + e.message }] }
  }
  const pats = (opts.include || []).map(glob)
  const progStrict = isModule || ast.body.some((s) => s.directive === 'use strict')
  // 找候选函数（只取最外层被选中的）
  const picks = []
  const visit = (n, parent, strict, inClass) => {
    if (!n || typeof n !== 'object') return
    if (Array.isArray(n)) return n.forEach((x) => visit(x, parent, strict, inClass))
    if (n.type === 'FunctionDeclaration' || n.type === 'FunctionExpression' || n.type === 'ArrowFunctionExpression') {
      let name = n.id ? n.id.name : ''
      if (!name && parent) {
        if (parent.type === 'VariableDeclarator' && parent.id.type === 'Identifier') name = parent.id.name
        else if (parent.type === 'AssignmentExpression') name = parent.left.type === 'Identifier' ? parent.left.name : parent.left.type === 'MemberExpression' && !parent.left.computed ? parent.left.property.name : ''
        else if (parent.type === 'Property' && !parent.computed) name = parent.key.name || String(parent.key.value)
      }
      const body = n.body
      const dir = body.type === 'BlockStatement' && body.body.some((s) => s.directive === 'use vmp')
      const fstrict = strict || inClass || (body.type === 'BlockStatement' && body.body.some((s) => s.directive === 'use strict'))
      const isMethodProp = parent && parent.type === 'Property' && (parent.method || parent.kind !== 'init')
      const isClassMethod = parent && parent.type === 'MethodDefinition'
      if (!isClassMethod && (dir || opts.all || (name && pats.some((g) => g.test(name))))) {
        if (parent && parent.type === 'Property' && parent.kind !== 'init') return
        picks.push({ n, name, strict: fstrict, method: isMethodProp })
        return
      }
      visit(n.params, n, fstrict, inClass)
      visit(n.body, n, fstrict, inClass)
      return
    }
    const cls = n.type === 'ClassBody' || inClass
    for (const k in n) if (k !== 'type' && k !== 'start' && k !== 'end' && n[k] && typeof n[k] === 'object') visit(n[k], n, strict, cls)
  }
  visit(ast.body, ast, progStrict, false)
  if (!picks.length) return { code, funcs: [], skipped: [] }
  // 操作码随机编号
  const nums = [...Array(200).keys()].map((x) => x + 1).sort(() => randomBytes(1)[0] - 128)
  const op = {}
  OPS.forEach((o, i) => (op[o] = nums[i]))
  const key = randomBytes(16)
  const V = '__v' + randomBytes(4).toString('hex')
  const blobs = []
  const edits = []
  let protos = 0
  const funcs = []
  const skipped = []
  for (let pi = 0; pi < picks.length; pi++) {
    const p = picks[pi]
    const C = new Compiler(op, p.strict)
    try {
      const n = p.n
      const id = C.fn(n, null, p.name)
      // 原型树：每个原型带上同组原型表引用（运行时 Q），嵌套函数按 ch 序号查
      const list = C.protos.map((P) => ({ ...P, ch: P.ch }))
      // 嵌套函数在运行时用 up.Q[ch[i]]：ch 直接存原型在 Q 里的序号
      if (id !== 0) throw new Error('原型序号')
      const bid = blobs.length
      blobs.push(encode(list, key))
      const ext = [...C.ext.entries()].sort((a, b) => a[1].i - b[1].i)
      const getter = (nm, setv) => (n.type === 'ArrowFunctionExpression' ? `[() => ${nm}${setv ? `, (__x) => ${nm} = __x` : ''}]` : `[function () { return ${nm}; }${setv ? `, function (__x) { ${nm} = __x; }` : ''}]`)
      const E = `[${ext.map(([nm, e]) => getter(nm, e.set)).join(', ')}]`
      const len = C.protos[0].len
      const params = Array.from({ length: len }, (_, i) => `__a${i}`).join(', ')
      let text
      if (n.type === 'ArrowFunctionExpression') text = `(...__r) => ${V}(${bid}, this, __r, ${E})`
      else {
        const head = p.method ? '' : `function${n.id ? ' ' + n.id.name : ''}`
        text = `${head}(${params}) { return ${V}(${bid}, this, arguments, ${E}); }`
      }
      edits.push([n.start, n.end, text, p])
      protos += C.protos.length
      funcs.push(p.name || '(匿名)')
    } catch (e) {
      if (!(e instanceof Unsupported)) throw e
      skipped.push({ name: p.name || '(匿名)', reason: e.message })
      // 全量模式：外层函数含不支持的结构时，退一步虚拟化它里面的函数
      if (opts.all) {
        const before = picks.length
        visit(p.n.params, p.n, p.strict, false)
        visit(p.n.body, p.n, p.strict, false)
        void before
      }
    }
  }
  if (!edits.length) return { code, funcs, skipped, protos }
  // 方法简写的节点范围从参数括号开始（acorn），直接替换即可
  let out = code
  for (const [s, e, t] of edits.sort((a, b) => b[0] - a[0])) out = out.slice(0, s) + t + out.slice(e)
  // 解释器插在指令序言（'use strict' 等）之后
  let at = 0
  const prog = acorn.parse(code, { ecmaVersion: 'latest', sourceType: isModule ? 'module' : 'script', allowHashBang: true })
  for (const s of prog.body) {
    if (s.directive) at = s.end
    else break
  }
  if (at === 0 && code.startsWith('#!')) at = code.indexOf('\n') + 1
  const rt = runtime(V, op, key).replace('var K =', `var B = ${JSON.stringify(blobs)}, K =`).replace(', D = {}, B = {};', ', D = {};')
  out = out.slice(0, at) + (at ? '\n' : '') + rt + out.slice(at)
  return { code: out, funcs, skipped, protos }
}
