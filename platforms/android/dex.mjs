// 读取 DEX 字符串表（string_ids → string_data_item：uleb128 长度 + MUTF-8），用于敏感字符串扫描与复检
export function dexStrings(buf) {
  if (buf.toString('latin1', 0, 4) !== 'dex\n') return []
  const size = buf.readUInt32LE(0x38)
  const off = buf.readUInt32LE(0x3c)
  const out = []
  for (let i = 0; i < size; i++) {
    let p = buf.readUInt32LE(off + i * 4)
    // 跳过 uleb128 长度
    while (buf[p] & 0x80) p++
    p++
    const end = buf.indexOf(0, p)
    out.push(buf.toString('utf8', p, end))
  }
  return out
}
