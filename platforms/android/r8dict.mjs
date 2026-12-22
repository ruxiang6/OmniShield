// R8 改名字典（动态混淆）：R8 默认按固定顺序出名字（a、b、c…），同一输入每次改名结果都一样。
// 每次加固生成一份随机打乱的字典交给 R8（-obfuscationdictionary / -classobfuscationdictionary / -packageobfuscationdictionary），
// 改名结果随之每次不同。类名 / 包名只用小写字母：避免在不区分大小写的文件系统上解出 jar / class 时同名冲突。
import { randomBytes } from 'crypto'
import { writeFileSync } from 'fs'
import { join } from 'path'

const JAVA_RESERVED = new Set('abstract assert boolean break byte case catch char class const continue default do double else enum extends final finally float for goto if implements import instanceof int interface long native new package private protected public return short static strictfp super switch synchronized this throw throws transient try void volatile while true false null var yield record'.split(' '))
const LOWER = 'abcdefghijklmnopqrstuvwxyz'
const MIXED = LOWER + LOWER.toUpperCase()

function shuffle(a) {
  for (let i = a.length - 1; i > 0; i--) {
    const j = randomBytes(4).readUInt32LE(0) % (i + 1)
    ;[a[i], a[j]] = [a[j], a[i]]
  }
  return a
}

/** 生成 count 个互不相同、随机打乱的标识符：2 字符组合全部用上，其余用随机 3～4 字符补足 */
function names(alphabet, count) {
  const set = new Set()
  for (const x of alphabet) for (const y of alphabet) set.add(x + y)
  while (set.size < count) {
    const len = 3 + (randomBytes(1)[0] & 1)
    let s = ''
    for (const b of randomBytes(len)) s += alphabet[b % alphabet.length]
    set.add(s)
  }
  return shuffle([...set].filter((s) => !JAVA_RESERVED.has(s)))
}

/** 在 dir 下写三份字典，返回要加进 R8 规则文件的行 */
export function r8DictionaryRules(dir) {
  const files = { m: names(MIXED, 6000), c: names(LOWER, 3000), p: names(LOWER, 1000) }
  for (const [k, v] of Object.entries(files)) writeFileSync(join(dir, `r8dict-${k}.txt`), v.join('\n') + '\n')
  return [
    `-obfuscationdictionary '${join(dir, 'r8dict-m.txt')}'`,
    `-classobfuscationdictionary '${join(dir, 'r8dict-c.txt')}'`,
    `-packageobfuscationdictionary '${join(dir, 'r8dict-p.txt')}'`
  ]
}
