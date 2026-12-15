class Acc {
  total: number = 0
  name: string = 'acc'
  rate?: number
  add(x: number, y: number): number {
    this.total = this.total + x * y - 3
    return this.total
  }
  label(n: number): string {
    return this.name + n + 1          // 字符串拼接：不能改
  }
}
function calc(a: number, b: number, s: string): string {
  const c = a * b + a - b
  let d = c * 2 + 7
  const t = s + a                    // 字符串
  const u = a + s                    // 字符串
  let r: number = (a - b) * (a + b) - -d
  {
    const a = 'shadow'               // 遮蔽：块内的 a 是字符串
    r = r + 1
    const z = a + b                  // 字符串拼接
    d = d - z.length
  }
  const negz = -0 * a + 0 * -1
  const inf = a / 0 + b
  const nan = (0 / 0) + a
  const big = 0.1 + 0.2 - 0.3
  const m = a * -b
  return [c, d, t, u, r, negz, Object.is(negz, -0), inf, nan, big, m, 1 / (-0 + -0), (a ^ b) + 1].join('|')
}
function loopy(n: number): number {
  let acc = 0
  for (let i = 0; i < n; i++) acc = acc + i * i - 1
  return acc
}
const out: string[] = []
for (const [a, b] of [[3, 4], [-2.5, 7], [0, -0], [1e308, 1e308], [-0, 5], [0.1, 0.2]]) out.push(calc(a, b, 'x'))
const k = new Acc()
out.push(String(k.add(2, 3)), String(k.add(-1.5, 2)), k.label(4), String(loopy(10)))
console.log(out.join('\n'))
// 零与符号：a + b 结果为 0 时必须是 +0（曾经的错误改写会得到 -0）
const zs: string[] = []
for (const [p, q] of [[1, -1], [0, -0], [-0, 0], [2.5, -2.5], [-0, -0]]) {
  const s1 = p + q
  const s2 = p - (-q)
  const s3 = p * q
  zs.push(`${Object.is(s1, -0)},${Object.is(s2, -0)},${Object.is(s3, -0)},${1 / (p - p)}`)
}
console.log(zs.join(';'))
// 字符串（加密后必须原样还原）：中文、emoji、控制字符、长串
console.log(['中文字符串', 'emoji😀', 'a\u0000b', '长字符串'.repeat(30), ''].join('|'))
// 控制流平坦化：嵌套代码块、提前返回、break / continue（含标签）、switch、try / finally、箭头函数体、this 修改
class Flow {
  log: string[] = []
  total: number = 0
  step(n: number): number {
    this.log.push('s' + n)
    this.total += n
    if (n > 3) {
      this.log.push('big')
      this.total *= 2
      if (n > 6) {
        this.log.push('huge')
        this.total -= 1
        return this.total
      }
    } else {
      this.log.push('small')
      this.total += 10
    }
    for (let i = 0; i < n; i++) {
      this.total += i
      this.log.push('i' + i)
      if (i === 2) {
        this.log.push('two')
        continue
      }
      this.total ^= 1
    }
    outer: for (let a = 0; a < 3; a++) {
      for (let b = 0; b < 3; b++) {
        this.total += a * b
        this.log.push(`${a}${b}`)
        if (a + b === 3) {
          this.log.push('brk')
          break outer
        }
      }
    }
    let w = 0
    while (w < 4) {
      w++
      this.total += w
      this.log.push('w' + w)
    }
    do {
      w--
      this.log.push('d' + w)
    } while (w > 2)
    switch (n % 3) {
      case 0:
        this.log.push('c0')
        this.total += 100
        break
      case 1:
        this.log.push('c1')
        this.total += 200
      default:
        this.log.push('cd')
        this.total += 300
    }
    try {
      this.log.push('try')
      if (n === 5) {
        throw new Error('boom' + n)
      }
      this.log.push('ok')
    } catch (e) {
      this.log.push('catch:' + (e as Error).message)
      this.total += 7
    } finally {
      this.log.push('fin')
      this.total += 1
    }
    const fx = (x: number): number => {
      this.log.push('arrow' + x)
      this.total += x
      return this.total * 2
    }
    this.log.push('end')
    return fx(n)
  }
}
const fl = new Flow()
const fr: number[] = []
for (const n of [0, 1, 2, 3, 4, 5, 7, 9]) fr.push(fl.step(n))
console.log(fr.join(',') + '|' + fl.total + '|' + fl.log.join(','))
