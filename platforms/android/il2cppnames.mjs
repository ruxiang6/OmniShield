// IL2CPP 元数据名称混淆（GM-021，android.unity.obfuscateNames，默认关）——保守版：
//   元数据已整包加密（内存里才解密）；这一层针对「从内存 dump 出元数据再用 Il2CppDumper 还原符号」。Unity 运行时大量按名字查找
//   （场景里的脚本引用按类名、序列化字段按字段名、Start / Update 等消息与 SendMessage / Invoke / 动画事件按方法名、JSON 按属性名），
//   所以默认只改「确定不会被按名字查找」的名字：
//     · 编译器生成的名字（以 '<' 开头）：lambda / 闭包 / 迭代器 / async 状态机的类型名（<Run>d__5、<>c__DisplayClass3_0）、方法名（<Start>b__3_0）、
//       字段名（<>4__this、<i>5__2 —— 局部变量名会从这里泄露）。自动属性的 <X>k__BackingField 不改（Unity 可序列化它），<Module>、<PrivateImplementationDetails> 不改；
//     · 参数名（params = true 时，默认开；用反射按参数名构造对象的代码会受影响时关掉）；
//     · 用户明确列出的命名空间 / 类（include：'MyGame.Crypto.*'、'MyGame.Net.Signer'）：其中的方法名、字段名（类型名本身不改：场景按类名引用脚本）。
//       由用户保证这些类不是 MonoBehaviour / ScriptableObject、字段不被序列化、方法不被按名字调用。
//   做法：新名字追加到新的字符串区（同名字符串是共享的，不能原地改），对应条目的 nameIndex 改指新名字；文件头里字符串区的偏移 / 大小随之更新。
//   各版本（24.x / 27 / 29 / 31）结构体大小不同：按「首字段 = 合法名字偏移、某一固定位置是对应 token」从候选大小里推断，推断不出就整体放弃。
import { randomBytes } from 'crypto'

const MAGIC = 0xfab11baf
// 文件头里（偏移, 大小）对的位置：所有版本前面这些相同
const H = { strings: 24, methods: 48, parameters: 88, fields: 96, typeDefs: 160 }
const TOKEN = { methods: 0x06, parameters: 0x08, fields: 0x04, typeDefs: 0x02 }
const SIZES = { methods: [56, 52, 48, 44, 40, 36, 32], parameters: [16, 12], fields: [16, 12], typeDefs: [132, 128, 120, 116, 112, 108, 104, 100, 96, 92, 88, 84, 80] }

export function parseMetadata(buf) {
  if (buf.length < 256 || buf.readUInt32LE(0) !== MAGIC) return null
  const version = buf.readInt32LE(4)
  const sec = (o) => ({ off: buf.readInt32LE(o), size: buf.readInt32LE(o + 4) })
  const str = sec(H.strings)
  const strs = buf.subarray(str.off, str.off + str.size)
  const validName = (v) => v >= 0 && v < str.size && (v === 0 || strs[v - 1] === 0)
  const nameAt = (v) => {
    let e = v
    while (e < strs.length && strs[e] !== 0) e++
    return strs.toString('utf8', v, e)
  }
  const tables = {}
  for (const t of ['methods', 'parameters', 'fields', 'typeDefs']) {
    const s = sec(H[t])
    let pick = null
    for (const k of SIZES[t]) {
      if (s.size % k || s.size === 0) continue
      const n = s.size / k
      let ok = true
      for (let i = 0; i < n && ok; i++) ok = validName(buf.readInt32LE(s.off + i * k))
      if (!ok) continue
      // token 的位置：所有条目在同一偏移处高字节都是该表的 token 类型
      let tpos = -1
      for (let p = 4; p + 4 <= k && tpos < 0; p += 4) {
        let all = true
        for (let i = 0; i < n && all; i++) all = buf.readUInt32LE(s.off + i * k + p) >>> 24 === TOKEN[t]
        if (all) tpos = p
      }
      if (tpos < 0) continue
      if (pick) return { version, error: `${t} 结构体大小推断出多个候选（${pick.k} / ${k}）` }
      pick = { k, n, off: s.off, tpos }
    }
    if (!pick) return { version, error: `${t} 结构体大小推断失败` }
    tables[t] = pick
  }
  return { version, str, strs, nameAt, tables }
}

const KEEP_TYPES = new Set(['<Module>', '<PrivateImplementationDetails>'])
const compilerGen = (n) => n.startsWith('<') && !/k__BackingField$/.test(n) && !KEEP_TYPES.has(n) && !n.startsWith('<PrivateImplementationDetails>')

/**
 * 返回 { buf, stats, map: { 新名字: 原名字 } }；opts = { params: true, include: ['命名空间.*' | '命名空间.类'] }
 * 推断不出结构时返回 { buf: 原文件, error }
 */
export function obfuscateNames(buf, opts = {}) {
  const md = parseMetadata(buf)
  if (!md || md.error) return { buf, error: md ? md.error : '不是 IL2CPP 元数据' }
  const { tables, nameAt } = md
  const inc = (opts.include || []).map((p) => new RegExp('^' + p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$'))
  const used = new Set()
  const fresh = () => {
    for (;;) {
      const n = '_' + randomBytes(5).toString('base64').replace(/[^A-Za-z0-9]/g, '').slice(0, 6)
      if (!used.has(n)) return used.add(n), n
    }
  }
  const edits = [] // [条目偏移, 新名字]
  const map = {}
  const stats = { version: md.version, types: 0, methods: 0, fields: 0, params: 0 }
  const rd = (t, i) => buf.readInt32LE(tables[t].off + i * tables[t].k)
  // 类型：只改编译器生成的；记下每个类型的方法 / 字段范围，用于 include
  const T = tables.typeDefs
  // typeDef 里 fieldStart / methodStart 等的位置因版本而异，这里只按名字处理类型自身；方法 / 字段按 include 时用 declaringType（方法表第 2 个字段）
  const typeFull = []
  for (let i = 0; i < T.n; i++) {
    const nm = nameAt(rd('typeDefs', i))
    const ns = nameAt(buf.readInt32LE(T.off + i * T.k + 4))
    typeFull.push(ns ? `${ns}.${nm}` : nm)
    if (compilerGen(nm)) {
      const n = fresh()
      edits.push([T.off + i * T.k, n])
      map[n] = nm
      stats.types++
    }
  }
  const typeMatch = (ti) => ti >= 0 && ti < typeFull.length && inc.some((r) => r.test(typeFull[ti]))
  // 方法：第 2 个字段是 declaringType（类型定义下标），所有版本相同
  const M = tables.methods
  const UNITY_MSG = /^(Awake|Start|Update|LateUpdate|FixedUpdate|OnEnable|OnDisable|OnDestroy|On[A-Z]\w*|Reset|OnValidate|\.ctor|\.cctor|Invoke|BeginInvoke|EndInvoke|MoveNext|Dispose|get_\w+|set_\w+|add_\w+|remove_\w+|op_\w+|ToString|Equals|GetHashCode|Finalize|CompareTo|GetEnumerator)$/
  for (let i = 0; i < M.n; i++) {
    const nm = nameAt(rd('methods', i))
    const decl = buf.readInt32LE(M.off + i * M.k + 4)
    if (compilerGen(nm) || (typeMatch(decl) && !UNITY_MSG.test(nm) && !nm.includes('.'))) {
      const n = fresh()
      edits.push([M.off + i * M.k, n])
      map[n] = nm
      stats.methods++
    }
  }
  // 字段：编译器生成的（闭包 / 状态机里的 <>4__this、<x>5__2 等）；include 的类型里的字段需要知道所属类型——字段表没有 declaringType，
  // 按类型定义里的 fieldStart / field_count 才能对应，各版本位置不同：保守起见 include 只改方法名
  const F = tables.fields
  for (let i = 0; i < F.n; i++) {
    const nm = nameAt(rd('fields', i))
    if (compilerGen(nm)) {
      const n = fresh()
      edits.push([F.off + i * F.k, n])
      map[n] = nm
      stats.fields++
    }
  }
  if (opts.params !== false) {
    const P = tables.parameters
    for (let i = 0; i < P.n; i++) {
      const nm = nameAt(rd('parameters', i))
      if (!nm) continue
      const n = fresh()
      edits.push([P.off + i * P.k, n])
      stats.params++
    }
  }
  if (!edits.length) return { buf, stats, map }
  // 新字符串区 = 原字符串区 + 新名字（追加到文件末尾，4 字节对齐）
  const add = []
  let cur = md.str.size
  const idx = new Map()
  for (const [, n] of edits) {
    if (idx.has(n)) continue
    idx.set(n, cur)
    const b = Buffer.from(n + '\0', 'utf8')
    add.push(b)
    cur += b.length
  }
  const pad = (4 - (buf.length % 4)) % 4
  const newStrOff = buf.length + pad
  const out = Buffer.concat([buf, Buffer.alloc(pad), md.strs, ...add])
  for (const [pos, n] of edits) out.writeInt32LE(idx.get(n), pos)
  out.writeInt32LE(newStrOff, H.strings)
  out.writeInt32LE(cur, H.strings + 4)
  // 旧字符串区已无引用（所有引用都相对文件头里的字符串区偏移）：清零，原名字不留在文件里
  out.fill(0, md.str.off, md.str.off + md.str.size)
  // 新区里已改名的编译器生成名字（<LoadKey>b__2 等）：等长随机字母覆盖，不留孤立的原名
  const gone = new Set(Object.values(map).filter((n) => n.startsWith('<')))
  const ns = out.subarray(newStrOff, newStrOff + md.str.size)
  for (let p = 0; p < ns.length; ) {
    let e = p
    while (e < ns.length && ns[e] !== 0) e++
    if (e > p && ns[p] === 0x3c && gone.has(ns.toString('utf8', p, e))) for (let q = p; q < e; q++) ns[q] = 97 + (randomBytes(1)[0] % 26)
    p = e + 1
  }
  stats.wiped = gone.size
  // 自检：重新解析，所有表仍能推断、名字与预期一致
  const chk = parseMetadata(out)
  if (!chk || chk.error) return { buf, error: `改写后自检失败：${chk?.error || '无法解析'}` }
  for (const [pos, n] of edits.slice(0, 2000)) if (chk.nameAt(out.readInt32LE(pos)) !== n) return { buf, error: '改写后自检失败：名字不符' }
  return { buf: out, stats, map }
}
