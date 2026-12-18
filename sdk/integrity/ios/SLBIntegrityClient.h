// SLB-Shield 应用完整性令牌 · iOS / macOS 业务接口（Objective-C，只有头文件，拷进工程即可）。
// 加固（安装包模式，integrityToken.enable）后防护库里提供 SLBIntegrity 类；这里按类名动态调用，不需要链接任何库。
// 未加固时找不到类：SLBIntegrityAvailable() 为 NO，SLBIntegrityHeaders() 返回空字典。
//   NSDictionary *h = SLBIntegrityHeaders(@"POST", url, body);   // 不要在主线程调用（没有令牌时最多等几秒申领）
//   [h enumerateKeysAndObjectsUsingBlock:^(NSString *k, NSString *v, BOOL *stop) { [req setValue:v forHTTPHeaderField:k]; }];
#import <Foundation/Foundation.h>
#import <objc/message.h>

static inline BOOL SLBIntegrityAvailable(void) {
    return NSClassFromString(@"SLBIntegrity") != nil;
}

static inline NSString *SLBIntegrityToken(void) {
    Class c = NSClassFromString(@"SLBIntegrity");
    return c ? ((NSString * (*)(id, SEL))objc_msgSend)(c, NSSelectorFromString(@"token")) : nil;
}

static inline NSDictionary<NSString *, NSString *> *SLBIntegrityHeaders(NSString *method, NSURL *url, NSData *body) {
    Class c = NSClassFromString(@"SLBIntegrity");
    if (!c) return @{};
    NSDictionary *h = ((NSDictionary * (*)(id, SEL, NSString *, NSURL *, NSData *))objc_msgSend)(c, NSSelectorFromString(@"headersForMethod:url:body:"), method, url, body ?: [NSData data]);
    return h ?: @{};
}
