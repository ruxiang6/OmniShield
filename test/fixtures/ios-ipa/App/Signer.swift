import Foundation
// IPA 模式代码虚拟化的测试样本（@inline(never)：保证这些函数在 Release 里独立存在，才能分别测到各种调用约定）：覆盖 Swift 调用约定的各种情况（静态函数、带 self 的实例方法、抛错、4 个字段的结构体返回、闭包、可选值）
enum Signer {
  static let secret = "SWIFT-SECRET-7781"
  static func sign(_ order: String, _ amount: Double) -> String {
    var h: UInt32 = 2166136261
    for b in (secret + "|" + order + "|" + String(Int(amount * 100))).utf8 { h = (h ^ UInt32(b)) &* 16777619 }
    return String(format: "%08x", h)
  }
}
struct Quad { var a: Int; var b: Int; var c: Int; var d: Int }
enum VaultError: Error { case tooShort(Int) }
final class Vault {
  var salt: UInt64
  var log: [String] = []
  init(salt: UInt64) { self.salt = salt }
  // 实例方法（self 经 x20 传入）
  @inline(never) func sealToken(_ s: String) -> String {
    var h = salt
    for b in s.utf8 { h = (h &* 1099511628211) ^ UInt64(b) }
    log.append("seal:\(s.count)")
    return String(h, radix: 16)
  }
  // 抛错（错误经 x21 返回）
  @inline(never) func verifyPin(_ pin: String) throws -> Int {
    if pin.count < 4 { throw VaultError.tooShort(pin.count) }
    return pin.utf8.reduce(0) { $0 &* 31 &+ Int($1) }
  }
  // 4 个字段的结构体（x0-x3 返回）
  @inline(never) func deriveKeys(_ n: Int) -> Quad { Quad(a: n &* 3, b: n ^ 0x55, c: Int(salt & 0xffff) &+ n, d: log.count) }
  // 闭包与可选值
  @inline(never) func authCheck(_ list: [Int], _ limit: Int) -> Int? {
    let f: (Int) -> Bool = { $0 > limit }
    let r = list.filter(f).map { $0 &* 2 }.reduce(0, &+)
    return r == 0 ? nil : r
  }
}
func runVault() -> String {
  let v = Vault(salt: 0xC0FFEE)
  let t = v.sealToken("ORD-1|199.99")
  var e1 = "ok"
  do { _ = try v.verifyPin("12") } catch VaultError.tooShort(let n) { e1 = "short\(n)" } catch { e1 = "other" }
  let p = (try? v.verifyPin("123456")) ?? -1
  let q = v.deriveKeys(77)
  let a = v.authCheck([1, 5, 9, 12], 4).map(String.init) ?? "nil"
  let b = v.authCheck([1, 2], 9).map(String.init) ?? "nil"
  return "tok=\(t) e=\(e1) pin=\(p) q=\(q.a),\(q.b),\(q.c),\(q.d) auth=\(a)/\(b)"
}
