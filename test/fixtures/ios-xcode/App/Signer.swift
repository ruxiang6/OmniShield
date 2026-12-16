import Foundation
enum Signer {
  static let secret = "SWIFT-SECRET-7781"
  static func sign(_ order: String, _ amount: Double) -> String {
    var h: UInt32 = 2166136261
    for b in (secret + "|" + order + "|" + String(Int(amount * 100))).utf8 { h = (h ^ UInt32(b)) &* 16777619 }
    return String(format: "%08x", h)
  }
}
