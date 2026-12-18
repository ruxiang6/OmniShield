// 资产识别样本（iOS）：类名 / 方法名不带语义，靠调用了哪些导入函数识别
//   核心：Q（AES，CCCrypt）、R（HMAC 请求签名，CCHmac）、L（授权摘要比对，CC_SHA256）；重要：K（钥匙串）、R 的其他方法（与核心同类）；基础：F（界面格式化）
#import <UIKit/UIKit.h>
#import <CommonCrypto/CommonCrypto.h>
#import <Security/Security.h>

static NSString *hex(const uint8_t *b, size_t n) {
    NSMutableString *s = [NSMutableString string];
    for (size_t i = 0; i < n; i++) [s appendFormat:@"%02x", b[i]];
    return s;
}

@interface Q : NSObject
+ (NSString *)a:(NSString *)in;
@end
@implementation Q
+ (NSString *)a:(NSString *)in {
    const char key[] = "9f3b7c1d2e4a6b8c9f3b7c1d2e4a6b8c";
    uint8_t iv[16] = {0}, out[64];
    size_t moved = 0;
    NSData *d = [in dataUsingEncoding:NSUTF8StringEncoding];
    CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key, 32, iv, d.bytes, d.length, out, sizeof(out), &moved);
    return [hex(out, moved) substringToIndex:16];
}
@end

@interface R : NSObject
+ (NSString *)h:(NSString *)path ts:(long long)ts;
+ (NSString *)url:(NSString *)host path:(NSString *)path;
@end
@implementation R
+ (NSString *)h:(NSString *)path ts:(long long)ts {
    NSString *s = [NSString stringWithFormat:@"%@\ntimestamp=%lld&nonce=n0nce", path, ts];
    uint8_t mac[32];
    CCHmac(kCCHmacAlgSHA256, "fake-app-secret-for-hmac-2026", 29, s.UTF8String, strlen(s.UTF8String), mac);
    return [hex(mac, 32) substringToIndex:16];
}
+ (NSString *)url:(NSString *)host path:(NSString *)path {
    return [NSString stringWithFormat:@"https://%@%@", host, path];
}
@end

@interface L : NSObject
+ (BOOL)c:(NSString *)code device:(NSString *)dev;
@end
@implementation L
+ (BOOL)c:(NSString *)code device:(NSString *)dev {
    NSString *s = [dev stringByAppendingString:@"|bank-license"];
    uint8_t d[32];
    CC_SHA256(s.UTF8String, (CC_LONG)strlen(s.UTF8String), d);
    return [hex(d, 32) hasPrefix:code.lowercaseString];
}
@end

@interface K : NSObject
+ (NSString *)load;
@end
@implementation K
+ (NSString *)load {
    NSDictionary *q = @{(__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword, (__bridge id)kSecAttrService : @"bank", (__bridge id)kSecReturnData : @YES};
    CFTypeRef r = NULL;
    OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)q, &r);
    if (r) CFRelease(r);
    return [NSString stringWithFormat:@"%d", (int)st];
}
@end

@interface F : NSObject
+ (NSString *)pad:(NSString *)s n:(NSInteger)n;
@end
@implementation F
+ (NSString *)pad:(NSString *)s n:(NSInteger)n {
    NSMutableString *b = [s mutableCopy];
    while ((NSInteger)b.length < n) [b appendString:@"."];
    return b;
}
@end

@interface AppDelegate : UIResponder <UIApplicationDelegate>
@property (strong, nonatomic) UIWindow *window;
@end
@implementation AppDelegate
- (BOOL)application:(UIApplication *)app didFinishLaunchingWithOptions:(NSDictionary *)o {
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.rootViewController = [UIViewController new];
    [self.window makeKeyAndVisible];
    NSLog(@"ASSETS aes=%@ sig=%@ lic=%d url=%@ kc=%@ ui=%@", [Q a:@"hello"], [R h:@"/v1/pay" ts:1797000000000LL], [L c:@"0" device:@"dev-1"], [R url:@"api.bank" path:@"/x"], [K load], [F pad:@"x" n:3]);
    return YES;
}
@end
int main(int argc, char *argv[]) {
    @autoreleasepool { return UIApplicationMain(argc, argv, nil, NSStringFromClass(AppDelegate.class)); }
}
