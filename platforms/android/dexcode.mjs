// DEX 代码读取（只读，不依赖外部工具）：按方法列出它调用的方法、读取的静态字段、引用的字符串常量。
//   用于隐私合规检测等「谁调用了什么系统接口」类分析。按 Dalvik 指令格式逐条走指令（含 switch / 数组数据载荷），不做反编译。

const uleb = (b, o) => {
  let r = 0
  let s = 0
  let x
  do {
    x = b[o.p++]
    r |= (x & 0x7f) << s
    s += 7
  } while (x & 0x80 && s < 35)
  return r >>> 0
}

/** 各操作码占用的 16 位代码单元数（Dalvik 字节码格式表） */
const W = new Uint8Array(256).fill(1)
const set = (from, to, w) => {
  for (let i = from; i <= to; i++) W[i] = w
}
set(0x02, 0x02, 2); set(0x03, 0x03, 3); set(0x05, 0x05, 2); set(0x06, 0x06, 3); set(0x08, 0x08, 2); set(0x09, 0x09, 3)
set(0x13, 0x13, 2); set(0x14, 0x14, 3); set(0x15, 0x16, 2); set(0x17, 0x17, 3); set(0x18, 0x18, 5); set(0x19, 0x1a, 2); set(0x1b, 0x1b, 3)
set(0x1c, 0x1c, 2); set(0x1f, 0x20, 2); set(0x22, 0x23, 2); set(0x24, 0x26, 3); set(0x29, 0x29, 2); set(0x2a, 0x2c, 3)
set(0x2d, 0x3d, 2); set(0x44, 0x6d, 2); set(0x6e, 0x72, 3); set(0x74, 0x78, 3); set(0x90, 0xaf, 2); set(0xd0, 0xe2, 2)
set(0xfa, 0xfb, 4); set(0xfc, 0xfd, 3); set(0xfe, 0xff, 2)

/**
 * 解析一个 DEX：返回 [{ cls: 'Lcom/x/Y;', name, sig, invokes: Set('Lcls;->name'), sgets: Set('Lcls;->field'), strings: Set }]
 * 另返回 classes: Map(类名 → { superclass })
 */
export function readDexCode(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf)
  if (b.toString('latin1', 0, 4) !== 'dex\n') throw new Error('不是 DEX')
  const u32 = (o) => b.readUInt32LE(o)
  const strSize = u32(0x38)
  const strOff = u32(0x3c)
  const typeOff = u32(0x44)
  const protoOff = u32(0x4c)
  const fieldOff = u32(0x54)
  const methOff = u32(0x5c)
  const classSize = u32(0x60)
  const classOff = u32(0x64)
  const strCache = new Array(strSize)
  const str = (i) => {
    if (strCache[i] !== undefined) return strCache[i]
    const o = { p: u32(strOff + i * 4) }
    const len = uleb(b, o)
    // MUTF-8：常见 ASCII 直接解码即可（含中文的按 UTF-8 解，代理对差异不影响本分析）
    let end = o.p
    while (b[end] !== 0 && end - o.p < len * 3 + 4) end++
    return (strCache[i] = b.toString('utf8', o.p, end))
  }
  const type = (i) => str(u32(typeOff + i * 4))
  const fieldRef = (i) => {
    const o = fieldOff + i * 8
    return `${type(b.readUInt16LE(o))}->${str(u32(o + 4))}`
  }
  const methRef = (i) => {
    const o = methOff + i * 8
    return `${type(b.readUInt16LE(o))}->${str(u32(o + 4))}`
  }
  const protoSig = (i) => {
    const o = methOff + i * 8
    const p = protoOff + b.readUInt16LE(o + 2) * 12
    return type(u32(p + 4))
  }
  const methods = []
  const classes = new Map()
  let bad = 0 // 指令走读没有恰好落在代码末尾的方法数（应为 0；非 0 说明格式表或载荷处理有误）
  for (let c = 0; c < classSize; c++) {
    const co = classOff + c * 32
    const cls = type(u32(co))
    const sup = u32(co + 8)
    classes.set(cls, { superclass: sup === 0xffffffff ? null : type(sup) })
    const dataOff = u32(co + 24)
    if (!dataOff) continue
    const o = { p: dataOff }
    const sf = uleb(b, o)
    const inf = uleb(b, o)
    const dm = uleb(b, o)
    const vm = uleb(b, o)
    for (let i = 0; i < sf + inf; i++) {
      uleb(b, o)
      uleb(b, o)
    }
    for (const n of [dm, vm]) {
      let idx = 0
      for (let i = 0; i < n; i++) {
        idx += uleb(b, o)
        uleb(b, o)
        const codeOff = uleb(b, o)
        const mName = str(u32(methOff + idx * 8 + 4))
        const m = { cls, name: mName, ret: protoSig(idx), invokes: new Set(), sgets: new Set(), strings: new Set() }
        methods.push(m)
        if (!codeOff) continue
        const insns = u32(codeOff + 12)
        const base = codeOff + 16
        let pc = 0
        while (pc < insns) {
          const at = base + pc * 2
          const unit = b.readUInt16LE(at)
          const op = unit & 0xff
          if (op === 0 && unit !== 0) {
            // 载荷伪指令
            if (unit === 0x0100) pc += 4 + b.readUInt16LE(at + 2) * 2
            else if (unit === 0x0200) pc += 2 + b.readUInt16LE(at + 2) * 4
            else if (unit === 0x0300) pc += 4 + Math.ceil((b.readUInt16LE(at + 2) * u32(at + 4)) / 2)
            else pc += 1
            continue
          }
          if ((op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78) || op === 0xfa || op === 0xfb) m.invokes.add(methRef(b.readUInt16LE(at + 2)))
          else if (op >= 0x60 && op <= 0x66) m.sgets.add(fieldRef(b.readUInt16LE(at + 2)))
          else if (op === 0x1a) m.strings.add(str(b.readUInt16LE(at + 2)))
          else if (op === 0x1b) m.strings.add(str(u32(at + 2)))
          pc += W[op]
        }
        if (pc !== insns) bad++
      }
    }
  }
  return { methods, classes, bad }
}
