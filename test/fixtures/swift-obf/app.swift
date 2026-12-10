// Swift 编译器级混淆回归样本：泛型 / 协议 / 关联值枚举 / throws / async-await / 类继承 / 闭包 / 集合 / 字符串
import Foundation
protocol Shape { var area: Double { get }; func name() -> String }
struct Rect: Shape { let w, h: Double; var area: Double { w * h }; func name() -> String { "rect" } }
struct Circle: Shape { let r: Double; var area: Double { 3.14159 * r * r }; func name() -> String { "circle" } }
enum Op { case add(Int, Int), neg(Int), concat(String, String) }
enum CalcError: Error { case overflow(Int), bad(String) }
class Animal { func speak() -> String { "..." } }
final class Dog: Animal { override func speak() -> String { "woof" } }
final class Cat: Animal { override func speak() -> String { "meow" } }
func eval(_ op: Op) throws -> String {
  switch op {
  case let .add(a, b): let (r, o) = a.addingReportingOverflow(b); if o { throw CalcError.overflow(a) }; return String(r)
  case let .neg(a): if a == Int.min { throw CalcError.bad("min") }; return String(-a)
  case let .concat(a, b): return a + b
  }
}
func top<T: Comparable>(_ xs: [T], _ k: Int) -> [T] { Array(xs.sorted(by: >).prefix(k)) }
func crc(_ s: String) -> UInt32 { var c: UInt32 = 0xffffffff; for b in s.utf8 { c ^= UInt32(b); for _ in 0..<8 { c = (c >> 1) ^ (0xEDB88320 & (0 &- (c & 1))) } }; return ~c }
func work(_ n: Int) async -> Int { var s = 0; for i in 0..<n { s = s &+ i &* i }; return s }
func asyncSum() async -> Int { async let a = work(1000); async let b = work(2000); return await a &+ b }
let shapes: [Shape] = [Rect(w: 2, h: 3), Circle(r: 1.5), Rect(w: 0.5, h: 8)]
var out: [String] = []
out.append(shapes.map { "\($0.name()):\(String(format: "%.3f", $0.area))" }.joined(separator: ","))
for op in [Op.add(2, 40), .add(Int.max, 1), .neg(Int.min), .neg(7), .concat("ab", "cd")] {
  do { out.append(try eval(op)) } catch CalcError.overflow(let v) { out.append("ovf\(v % 1000)") } catch { out.append("err:\(error)") }
}
out.append(top([5, 9, 1, 7, 3, 9], 3).map(String.init).joined(separator: "/"))
out.append(top(["pear", "fig", "apple"], 2).joined(separator: "/"))
out.append(([Dog(), Cat(), Animal()] as [Animal]).map { $0.speak() }.joined())
out.append(String(crc("The quick brown fox"), radix: 16))
var freq: [Character: Int] = [:]; for ch in "mississippi" { freq[ch, default: 0] += 1 }
out.append(freq.sorted { $0.key < $1.key }.map { "\($0.key)\($0.value)" }.joined())
let adders = (1...4).map { k in { (x: Int) in x * k + 1 } }
out.append(String(adders.reduce(0) { $0 + $1(10) }))
let sem = DispatchSemaphore(value: 0); var asyncResult = 0
Task { asyncResult = await asyncSum(); sem.signal() }
sem.wait()
out.append(String(asyncResult))
print(out.joined(separator: " | "))
