// iOS 模拟器选择（测试共用）：`xcrun simctl list devices available` 的输出 → iOS min 及以上、版本最高的 iPhone 的 UDID；没有返回 null。
// 不写死版本号：Xcode 升级后旧运行时会消失，写死会让测试在没有设备时空跑出「通过」。
export function pickIphone(list, min = 17) {
  const secs = [...list.matchAll(/-- iOS ([\d.]+) --\n([\s\S]*?)(?=\n-- |$)/g)]
    .map((m) => ({ v: m[1].split('.').map(Number), body: m[2] }))
    .filter((x) => x.v[0] >= min)
    .sort((a, b) => b.v[0] - a.v[0] || (b.v[1] || 0) - (a.v[1] || 0))
  for (const x of secs) {
    const id = (/iPhone[^\n]*\(([0-9A-F-]{36})\)/.exec(x.body) || [])[1]
    if (id) return id
  }
  return null
}
