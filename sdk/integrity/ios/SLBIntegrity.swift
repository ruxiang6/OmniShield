// SLB-Shield 应用完整性令牌 · iOS / macOS 业务接口（Swift，拷进工程即可，不需要链接任何库）。
// 加固后防护库里提供 SLBIntegrity 类，这里按类名动态调用；未加固时 available 为 false、headers 返回空字典。
//   let h = SLBIntegrityClient.headers(method: "POST", url: url, body: body)   // 不要在主线程调用
//   for (k, v) in h { request.setValue(v, forHTTPHeaderField: k) }
import Foundation

@objc private protocol SLBIntegrityAPI {
    static func token() -> String?
    static func headers(forMethod method: String, url: URL, body: Data) -> [String: String]
}

public enum SLBIntegrityClient {
    private static var cls: AnyObject? { NSClassFromString("SLBIntegrity") }
    public static var available: Bool { cls != nil }
    public static var token: String? {
        guard let c = cls, c.responds(to: NSSelectorFromString("token")) else { return nil }
        return unsafeBitCast(c, to: SLBIntegrityAPI.Type.self).token()
    }
    public static func headers(method: String, url: URL, body: Data?) -> [String: String] {
        guard let c = cls, c.responds(to: NSSelectorFromString("headersForMethod:url:body:")) else { return [:] }
        return unsafeBitCast(c, to: SLBIntegrityAPI.Type.self).headers(forMethod: method, url: url, body: body ?? Data())
    }
}
