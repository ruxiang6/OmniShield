// iOS / macOS 运行时防护代码生成（Objective-C 与 Swift 两版，检测项与处置动作一致）。
// 生成的代码会先合并进宿主文件，再与业务代码一起做字符串加密 / 平坦化，所以防护代码里的字符串（检测特征）同样不以明文出现。
import { randomBytes } from 'crypto'
import { existsSync, readFileSync } from 'fs'

const ACTIONS = { ignore: 0, log: 1, report: 2, warn: 3, block: 4, exit: 5 }
const DETS = ['debugger', 'injection', 'jailbreak', 'fridaPort', 'resign', 'screenCapture', 'hook', 'swizzle', 'proxy', 'screenshot', 'mirror', 'mockLocation', 'integrity', 'attest', 'memoryTool', 'speedHack']
// 常见的 iOS 虚拟定位插件（越狱 / 重签注入）
const LOC_LIBS = ['locsim', 'locationfaker', 'fakelocation', 'relocate', 'ispoofer', 'gpsspoof', 'fakegps', 'locationchanger', 'anywhere']
// 内存修改器（GM-090，检测项 memoryTool，与安卓 D21 同名）：越狱插件形式注入游戏进程的修改器 / 作弊菜单（动态库名特征），以及越狱插件目录里的修改器文件
const MEM_LIBS = ['igameguardian', 'igamegod', 'h5gg', 'gamegem', 'gameguardian', 'bamenshenqi', 'gamekiller', 'gameplayer', 'iosgods', 'cheatmenu', 'igcheat', 'memoryeditor']
const MEM_FILES = [
  ...['iGameGuardian', 'iGameGod', 'H5GG', 'GameGem', 'GameGuardian', 'bamenshenqi', 'GameKiller'].flatMap((n) => [`/Library/MobileSubstrate/DynamicLibraries/${n}.dylib`, `/var/jb/Library/MobileSubstrate/DynamicLibraries/${n}.dylib`, `/var/jb/usr/lib/TweakInject/${n}.dylib`]),
  ...['iGameGuardian', 'GameGem', 'H5GG', 'iGameGod', 'GameKiller'].flatMap((n) => [`/Applications/${n}.app`, `/var/jb/Applications/${n}.app`])
]
const INJECT_LIBS = ['frida', 'fridagadget', 'gum-js', 'cycript', 'mobilesubstrate', 'substrate', 'substitute', 'libhooker', 'tweakinject', 'ellekit', 'sslkillswitch', 'flexloader', 'revealserver', 'libsparkappl', 'rocketbootstrap', 'shadow.dylib']
const JB_PATHS = ['/Applications/Cydia.app', '/Applications/Sileo.app', '/Applications/Zebra.app', '/Library/MobileSubstrate/MobileSubstrate.dylib', '/bin/bash', '/usr/sbin/sshd', '/etc/apt', '/private/var/lib/apt/', '/var/jb', '/private/preboot/jb', '/var/binpack', '/usr/lib/TweakInject', '/var/lib/cydia', '/private/var/stash']

// speedHack：老版本策略里叫 speed（当时未实现），兼容读取
const acts = (policy) => DETS.map((d) => ACTIONS[policy.ios?.detections?.[d]?.action ?? (d === 'speedHack' ? policy.ios?.detections?.speed?.action : undefined) ?? 'report'] ?? 2)
const msgs = (policy) => policy.runtime.messages

/** React Native 包解密（iOS 安装包模式）：替换 RCTJavaScriptLoader 读本地包的方法，读占位文件时从加密资源解出明文交给 RN */
function rnGuard(id, rn) {
  const mask = randomBytes(64)
  const km = Buffer.concat([rn.ek, rn.mk]).map((b, i) => b ^ mask[i])
  const arr = (b) => [...b].map((x) => '0x' + x.toString(16)).join(',')
  const names = Object.entries(rn.map).map(([n, b]) => `  if ([name isEqualToString:@${JSON.stringify(n)}]) blob = @${JSON.stringify(b)};`).join('\n')
  return `
static NSData *__slbg_rnopen_${id}(NSString *path) {
  NSString *name = path.lastPathComponent, *blob = nil;
${names}
  if (!blob) return nil;
  NSData *d = [NSData dataWithContentsOfFile:[[path stringByDeletingLastPathComponent] stringByAppendingPathComponent:blob]];
  if (d.length < 61) return nil;
  const uint8_t *p = (const uint8_t *)d.bytes;
  if (memcmp(p, "SLBR1", 5) != 0) return nil;
  static const uint8_t km[64] = {${arr(km)}}, mm[64] = {${arr(mask)}};
  uint8_t k[64], mac[32], diff = 0;
  for (int i = 0; i < 64; i++) k[i] = km[i] ^ mm[i];
  CCHmacContext hc;
  CCHmacInit(&hc, kCCHmacAlgSHA256, k + 32, 32);
  CCHmacUpdate(&hc, p + 5, 24);
  CCHmacUpdate(&hc, p + 61, d.length - 61);
  CCHmacFinal(&hc, mac);
  for (int i = 0; i < 32; i++) diff |= mac[i] ^ p[29 + i];
  if (diff) { memset(k, 0, sizeof(k)); __slbg_hit_${id}(12, @"rn-bundle"); return nil; }
  size_t n = d.length - 61, moved = 0;
  NSMutableData *z = [NSMutableData dataWithLength:n];
  CCCryptorRef c = NULL;
  CCCryptorStatus st = CCCryptorCreateWithMode(kCCDecrypt, kCCModeCTR, kCCAlgorithmAES, ccNoPadding, p + 5, k, 32, NULL, 0, 0, kCCModeOptionCTR_BE, &c);
  memset(k, 0, sizeof(k));
  if (st != kCCSuccess) return nil;
  CCCryptorUpdate(c, p + 61, n, z.mutableBytes, n, &moved);
  CCCryptorRelease(c);
  uint64_t olen = 0;
  for (int i = 7; i >= 0; i--) olen = (olen << 8) | p[21 + i];
  NSMutableData *out = [NSMutableData dataWithLength:(NSUInteger)olen];
  size_t got = compression_decode_buffer((uint8_t *)out.mutableBytes, (size_t)olen, (const uint8_t *)z.bytes, moved, NULL, COMPRESSION_ZLIB);
  memset(z.mutableBytes, 0, z.length);
  return got == olen ? out : nil;
}
static void __slbg_rn_${id}(void) {
  Class c = NSClassFromString(@"RCTJavaScriptLoader");
  SEL s = NSSelectorFromString(@"attemptSynchronousLoadOfBundleAtURL:sourceLength:error:");
  Method m = c ? class_getClassMethod(c, s) : NULL;
  if (!m) return;
  IMP orig = method_getImplementation(m);
  method_setImplementation(m, imp_implementationWithBlock(^NSData *(id me, NSURL *url, int64_t *len, NSError **err) {
    if (url.isFileURL) {
      NSData *d = __slbg_rnopen_${id}(url.path);
      if (d) { if (len) *len = (int64_t)d.length; return d; }
    }
    return ((NSData * (*)(id, SEL, NSURL *, int64_t *, NSError **))orig)(me, s, url, len, err);
  }));
}
`
}

/**
 * 应用完整性令牌（iOS / macOS 安装包模式）：向风控服务器申领令牌，业务经 SLBIntegrity 类（按类名动态查找，不用链接）取请求头。
 * P-256 ECDH（Security 框架）收会话密钥（服务端用 AES-256-CTR + HMAC 包装：Objective-C 没有公开的 AES-GCM）
 */
function tokenGuard(id) {
  return `
static NSString *__slbg_ittok_${id};
static NSData *__slbg_itsk_${id};
static long long __slbg_itexp_${id}, __slbg_itlast_${id};
static NSObject *__slbg_itlock_${id};
static NSData *__slbg_hkdf_${id}(NSData *ikm, NSData *salt, NSString *info) {
  uint8_t prk[32], out[32];
  CCHmac(kCCHmacAlgSHA256, salt.bytes, salt.length, ikm.bytes, ikm.length, prk);
  NSMutableData *t = [[info dataUsingEncoding:NSUTF8StringEncoding] mutableCopy];
  uint8_t one = 1;
  [t appendBytes:&one length:1];
  CCHmac(kCCHmacAlgSHA256, prk, 32, t.bytes, t.length, out);
  return [NSData dataWithBytes:out length:32];
}
static NSData *__slbg_b64u_${id}(NSString *s) {
  NSString *t = [[s stringByReplacingOccurrencesOfString:@"-" withString:@"+"] stringByReplacingOccurrencesOfString:@"_" withString:@"/"];
  while (t.length % 4) t = [t stringByAppendingString:@"="];
  return [[NSData alloc] initWithBase64EncodedString:t options:0];
}
static BOOL __slbg_itfetch_${id}(void) {
  @synchronized(__slbg_itlock_${id}) {
    long long now = (long long)([NSDate date].timeIntervalSince1970 * 1000);
    if (__slbg_ittok_${id} && now < __slbg_itexp_${id} - (__slbg_itexp_${id} - __slbg_itlast_${id}) / 5) return YES;
    NSDictionary *ka = @{(__bridge id)kSecAttrKeyType : (__bridge id)kSecAttrKeyTypeECSECPrimeRandom, (__bridge id)kSecAttrKeySizeInBits : @256};
    SecKeyRef priv = SecKeyCreateRandomKey((__bridge CFDictionaryRef)ka, NULL);
    if (!priv) return NO;
    SecKeyRef pub = SecKeyCopyPublicKey(priv);
    NSData *raw = CFBridgingRelease(SecKeyCopyExternalRepresentation(pub, NULL));
    CFRelease(pub);
    /* P-256 公钥：SPKI DER = 固定前缀 + 04|X|Y */
    static const uint8_t spki[26] = {0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00};
    NSMutableData *der = [NSMutableData dataWithBytes:spki length:26];
    [der appendData:raw];
    NSMutableArray *risks = [NSMutableArray array];
    @synchronized(__slbg_fired_${id}) {
      for (NSString *k in __slbg_fired_${id}) [risks addObject:[NSString stringWithFormat:@"I%02d", [[k componentsSeparatedByString:@"|"].firstObject intValue]]];
    }
    NSDictionary *r = __slbg_call_${id}(@"/api/v1/token", @{@"eph" : [der base64EncodedStringWithOptions:0], @"wrap" : @"ctr-hmac", @"risks" : risks}, 10);
    if (![r[@"ok"] boolValue]) { CFRelease(priv); return NO; }
    NSString *tok = r[@"token"];
    NSArray *parts = [tok componentsSeparatedByString:@"."];
    NSDictionary *cl = parts.count == 3 ? [NSJSONSerialization JSONObjectWithData:__slbg_b64u_${id}(parts[1]) options:0 error:nil] : nil;
    NSString *jti = cl[@"jti"];
    NSData *sder = [[NSData alloc] initWithBase64EncodedString:r[@"eph"] ?: @"" options:0];
    NSData *blob = [[NSData alloc] initWithBase64EncodedString:r[@"sk"] ?: @"" options:0];
    if (!jti || sder.length < 65 || blob.length != 16 + 32 + 32) { CFRelease(priv); return NO; }
    NSDictionary *pa = @{(__bridge id)kSecAttrKeyType : (__bridge id)kSecAttrKeyTypeECSECPrimeRandom, (__bridge id)kSecAttrKeyClass : (__bridge id)kSecAttrKeyClassPublic, (__bridge id)kSecAttrKeySizeInBits : @256};
    SecKeyRef spub = SecKeyCreateWithData((__bridge CFDataRef)[sder subdataWithRange:NSMakeRange(sder.length - 65, 65)], (__bridge CFDictionaryRef)pa, NULL);
    NSData *shared = spub ? CFBridgingRelease(SecKeyCopyKeyExchangeResult(priv, kSecKeyAlgorithmECDHKeyExchangeStandard, spub, (__bridge CFDictionaryRef)@{}, NULL)) : nil;
    if (spub) CFRelease(spub);
    CFRelease(priv);
    if (shared.length != 32) return NO;
    NSData *salt = [jti dataUsingEncoding:NSUTF8StringEncoding];
    NSData *ek = __slbg_hkdf_${id}(shared, salt, @"slb-token/wrap-ctr-e"), *mk = __slbg_hkdf_${id}(shared, salt, @"slb-token/wrap-ctr-m");
    const uint8_t *b = blob.bytes;
    uint8_t mac[32], diff = 0;
    CCHmacContext hc;
    CCHmacInit(&hc, kCCHmacAlgSHA256, mk.bytes, 32);
    CCHmacUpdate(&hc, b, 16);
    CCHmacUpdate(&hc, b + 48, 32);
    CCHmacFinal(&hc, mac);
    for (int i = 0; i < 32; i++) diff |= mac[i] ^ b[16 + i];
    if (diff) return NO;
    uint8_t sk[32];
    size_t moved = 0;
    CCCryptorRef c = NULL;
    if (CCCryptorCreateWithMode(kCCDecrypt, kCCModeCTR, kCCAlgorithmAES, ccNoPadding, b, ek.bytes, 32, NULL, 0, 0, kCCModeOptionCTR_BE, &c) != kCCSuccess) return NO;
    CCCryptorUpdate(c, b + 48, 32, sk, 32, &moved);
    CCCryptorRelease(c);
    __slbg_itsk_${id} = [NSData dataWithBytes:sk length:32];
    memset(sk, 0, 32);
    __slbg_ittok_${id} = tok;
    __slbg_itlast_${id} = (long long)([NSDate date].timeIntervalSince1970 * 1000);
    __slbg_itexp_${id} = [r[@"exp"] longLongValue] ?: __slbg_itlast_${id} + 600000;
    return YES;
  }
}
/** 业务接口（类名固定，业务代码用 NSClassFromString(@"SLBIntegrity") 动态调用，未加固时找不到类即返回空） */
@interface SLBIntegrity : NSObject
@end
@implementation SLBIntegrity
+ (BOOL)available { return YES; }
+ (NSString *)token {
  long long now = (long long)([NSDate date].timeIntervalSince1970 * 1000);
  if (!__slbg_ittok_${id} || now > __slbg_itexp_${id} - (__slbg_itexp_${id} - __slbg_itlast_${id}) / 5)
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{ __slbg_itfetch_${id}(); });
  return __slbg_ittok_${id} && now < __slbg_itexp_${id} ? __slbg_ittok_${id} : nil;
}
+ (NSDictionary *)headersForMethod:(NSString *)method url:(NSURL *)url body:(NSData *)body {
  NSString *tok = [self token];
  if (!tok && !NSThread.isMainThread) {
    __slbg_itfetch_${id}();
    long long now = (long long)([NSDate date].timeIntervalSince1970 * 1000);
    tok = __slbg_ittok_${id} && now < __slbg_itexp_${id} ? __slbg_ittok_${id} : nil;
  }
  NSData *sk = __slbg_itsk_${id};
  if (!tok || !sk) return @{};
  NSString *path = url.path.length ? url.path : @"/";
  NSString *q = url.query;
  if (q.length) path = [path stringByAppendingFormat:@"?%@", q];
  long long ts = (long long)([NSDate date].timeIntervalSince1970 * 1000);
  uint8_t h[32];
  CC_SHA256(body.bytes, (CC_LONG)body.length, h);
  NSMutableString *hx = [NSMutableString string];
  for (int i = 0; i < 32; i++) [hx appendFormat:@"%02x", h[i]];
  NSString *base = [NSString stringWithFormat:@"%lld\\n%@\\n%@\\n%@", ts, method.uppercaseString, path, hx];
  NSData *bd = [base dataUsingEncoding:NSUTF8StringEncoding];
  uint8_t mac[32];
  CCHmac(kCCHmacAlgSHA256, sk.bytes, sk.length, bd.bytes, bd.length, mac);
  NSString *sig = [[[[NSData dataWithBytes:mac length:32] base64EncodedStringWithOptions:0] stringByReplacingOccurrencesOfString:@"+" withString:@"-"] stringByReplacingOccurrencesOfString:@"/" withString:@"_"];
  sig = [sig stringByReplacingOccurrencesOfString:@"=" withString:@""];
  return @{@"X-SLB-Integrity" : tok, @"X-SLB-Integrity-Sig" : [NSString stringWithFormat:@"%lld.%@", ts, sig]};
}
@end
`
}

export function objcGuard(policy, buildId, extra = {}) {
  const id = randomBytes(3).toString('hex')
  const BLUR = policy.ios?.backgroundBlur === false ? 0 : 1
  // 防截屏 / 录屏（BK-058）：默认关（会让用户自己也截不了图），ios.screenProtect = true 开启
  const PROTECT = policy.ios?.screenProtect === true ? 1 : 0
  const a = acts(policy)
  const m = msgs(policy)
  const team = policy.ios?.teamId || ''
  const interval = policy.runtime.intervalSeconds || 15
  const q = (s) => JSON.stringify(s)
  const ecB = Buffer.from(policy.server?.serverEcPublicKey || '', 'base64')
  // 双向认证（E-08）：客户端证书（PKCS12）、口令、只信任的服务端 CA（DER），用随机掩码打散成字节数组写进代码
  const mt = (() => {
    const c = policy.server?.clientCert
    const p12 = c?.p12 && existsSync(c.p12) ? readFileSync(c.p12) : null
    const caPem = policy.server?.ca && existsSync(policy.server.ca) ? readFileSync(policy.server.ca, 'utf8') : ''
    const caDer = caPem ? Buffer.from((caPem.match(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/) || ['', ''])[1].replace(/\s+/g, ''), 'base64') : Buffer.alloc(0)
    const k = randomBytes(1)[0] | 1
    const arr = (b) => (b.length ? [...b].map((x) => '0x' + (x ^ k).toString(16)).join(',') : '0')
    return { k, p12: p12 ? arr(p12) : '0', p12n: p12 ? p12.length : 0, pw: arr(Buffer.from(p12 ? c.pass || '' : '')), pwn: p12 ? Buffer.byteLength(c.pass || '') : 0, ca: arr(caDer), can: caDer.length }
  })()
  const srv = policy.server?.url && ecB.length >= 65 ? { url: policy.server.url.replace(/\/$/, ''), ecRaw: [...ecB.subarray(ecB.length - 65)].map((x) => '0x' + x.toString(16)).join(','), buildId } : {}
  // 平台官方设备证明（Apple App Attest）：开启且配了风控服务器时生成
  const attest = !!srv.url && (policy.attest?.ios ?? policy.attest?.enable) === true
  return `

/* ── SLB-Shield 运行时防护（自动生成，build ${buildId}） ── */
#import <Foundation/Foundation.h>
#include <sys/sysctl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <mach/clock.h>
#include <mach/mach_time.h>
#include <sys/time.h>
#include <time.h>
#include <dlfcn.h>
#include <math.h>
#include <unistd.h>
#include <TargetConditionals.h>
#include <objc/runtime.h>
#include <objc/message.h>
#include <mach-o/getsect.h>
#include <crt_externs.h>
#include <CommonCrypto/CommonDigest.h>
${extra.rn || (extra.token && srv.url) ? '#include <CommonCrypto/CommonCrypto.h>\n' : ''}${extra.rn ? '#include <compression.h>\n' : ''}#import <Security/Security.h>
#if TARGET_OS_IPHONE
#import <UIKit/UIKit.h>
#else
#import <AppKit/AppKit.h>
#endif

static int __slbg_acts_${id}[] = {${a.join(',')}};
static NSArray *__slbg_names_${id}(void) { return @[${DETS.map((d) => '@' + q(d)).join(', ')}]; }
static NSArray *__slbg_siglibs_${id};
static NSArray *__slbg_sigfiles_${id};
static void __slbg_enqueue_${id}(int det, NSString *detail, int act);
static void __slbg_flush_${id}(BOOL sync);
static NSMutableSet *__slbg_fired_${id};
static NSString *__slbg_msg_${id}(NSString *kind, int code) {
  NSString *lang = [[NSLocale preferredLanguages] firstObject] ?: @"zh";
  NSString *t;
  if ([lang hasPrefix:@"zh"]) t = [kind isEqualToString:@"block"] ? ${'@' + q(m.zh.block)} : ([kind isEqualToString:@"title"] ? ${'@' + q(m.zh.title)} : ${'@' + q(m.zh.warn)});
  else t = [kind isEqualToString:@"block"] ? ${'@' + q(m.en.block)} : ([kind isEqualToString:@"title"] ? ${'@' + q(m.en.title)} : ${'@' + q(m.en.warn)});
  return [t stringByReplacingOccurrencesOfString:@"{code}" withString:[NSString stringWithFormat:@"I%02d", code]];
}
static void __slbg_alert_${id}(int code, BOOL quit) {
  dispatch_async(dispatch_get_main_queue(), ^{
#if TARGET_OS_IPHONE
    UIWindow *w = nil;
    if (@available(iOS 13.0, *)) {
      for (UIScene *s in UIApplication.sharedApplication.connectedScenes)
        if ([s isKindOfClass:UIWindowScene.class]) for (UIWindow *x in ((UIWindowScene *)s).windows) if (x.isKeyWindow) w = x;
    }
    if (!w) w = UIApplication.sharedApplication.windows.firstObject;
    UIViewController *vc = w.rootViewController;
    while (vc.presentedViewController) vc = vc.presentedViewController;
    if (!vc) { if (quit) exit(77); return; }
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:__slbg_msg_${id}(@"title", code) message:__slbg_msg_${id}(quit ? @"block" : @"warn", code) preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) { if (quit) exit(77); }]];
    [vc presentViewController:ac animated:YES completion:nil];
#else
    NSAlert *al = [NSAlert new];
    al.messageText = __slbg_msg_${id}(@"title", code);
    al.informativeText = __slbg_msg_${id}(quit ? @"block" : @"warn", code);
    [NSApp activateIgnoringOtherApps:YES];
    [al runModal];
    if (quit) exit(77);
#endif
  });
  if (quit) dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(60 * NSEC_PER_SEC)), dispatch_get_global_queue(0, 0), ^{ exit(77); });
}
${srv.url ? `/* ── 风控服务端（BK-080 / 081）：风险上报、策略与特征库拉取；响应 ECDSA P-256 验签 + 随机数回显，验签通过才采信 ── */
static const uint8_t __slbg_ec_${id}[65] = {${srv.ecRaw}};
static NSMutableArray *__slbg_queue_${id};
static NSString *__slbg_dev_${id}(void) {
  static NSString *dev;
  if (dev) return dev;
  NSString *raw = nil;
#if TARGET_OS_IPHONE
  raw = UIDevice.currentDevice.identifierForVendor.UUIDString;
#else
  char u[64] = {0};
  size_t n = sizeof(u);
  if (sysctlbyname([@"kern.uuid" UTF8String], u, &n, NULL, 0) == 0) raw = [NSString stringWithUTF8String:u];
#endif
  NSData *d = [[@"slb-shield-dev|" stringByAppendingString:raw ?: @"-"] dataUsingEncoding:NSUTF8StringEncoding];
  uint8_t h[32];
  CC_SHA256(d.bytes, (CC_LONG)d.length, h);
  NSMutableString *x = [NSMutableString string];
  for (int i = 0; i < 16; i++) [x appendFormat:@"%02x", h[i]];
  return dev = x;
}
/* 风控通道 TLS（E-08）：配了服务端 CA 时只信任它；配了客户端证书时出示（双向认证）。都没配用系统默认 */
static const uint8_t __slbg_p12_${id}[] = {${mt.p12}}, __slbg_pw_${id}[] = {${mt.pw}}, __slbg_ca_${id}[] = {${mt.ca}};
static NSData *__slbg_unmask_${id}(const uint8_t *b, size_t n) {
  NSMutableData *d = [NSMutableData dataWithLength:n];
  uint8_t *o = d.mutableBytes;
  for (size_t i = 0; i < n; i++) o[i] = b[i] ^ ${mt.k};
  return d;
}
@interface __SlbTls_${id} : NSObject <NSURLSessionDelegate>
@end
@implementation __SlbTls_${id}
- (void)URLSession:(NSURLSession *)s didReceiveChallenge:(NSURLAuthenticationChallenge *)c completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential *))done {
  NSString *m = c.protectionSpace.authenticationMethod;
  if ([m isEqualToString:NSURLAuthenticationMethodServerTrust] && ${mt.can} > 0) {
    SecTrustRef t = c.protectionSpace.serverTrust;
    SecCertificateRef ca = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)__slbg_unmask_${id}(__slbg_ca_${id}, ${mt.can}));
    bool ok = false;
    if (ca && t) {
      SecTrustSetAnchorCertificates(t, (__bridge CFArrayRef)@[ (__bridge id)ca ]);
      SecTrustSetAnchorCertificatesOnly(t, true);
      ok = SecTrustEvaluateWithError(t, NULL);
    }
    if (ca) CFRelease(ca);
    if (ok) done(NSURLSessionAuthChallengeUseCredential, [NSURLCredential credentialForTrust:t]);
    else done(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
    return;
  }
  if ([m isEqualToString:NSURLAuthenticationMethodClientCertificate] && ${mt.p12n} > 0) {
    NSString *pw = [[NSString alloc] initWithData:__slbg_unmask_${id}(__slbg_pw_${id}, ${mt.pwn}) encoding:NSUTF8StringEncoding];
    CFArrayRef items = NULL;
    OSStatus st = SecPKCS12Import((__bridge CFDataRef)__slbg_unmask_${id}(__slbg_p12_${id}, ${mt.p12n}), (__bridge CFDictionaryRef)@{(__bridge id)kSecImportExportPassphrase : pw ?: @""}, &items);
    if (st == errSecSuccess && items && CFArrayGetCount(items) > 0) {
      NSDictionary *it = ((__bridge NSArray *)items)[0];
      SecIdentityRef idn = (__bridge SecIdentityRef)it[(__bridge id)kSecImportItemIdentity];
      NSURLCredential *cr = idn ? [NSURLCredential credentialWithIdentity:idn certificates:nil persistence:NSURLCredentialPersistenceNone] : nil;
      CFRelease(items);
      if (cr) {
        done(NSURLSessionAuthChallengeUseCredential, cr);
        return;
      }
    } else if (items) CFRelease(items);
  }
  done(NSURLSessionAuthChallengePerformDefaultHandling, nil);
}
@end
static NSDictionary *__slbg_call_${id}(NSString *api, NSDictionary *extra, double timeout) {
  uint8_t r[16];
  arc4random_buf(r, 16);
  NSMutableString *nonce = [NSMutableString string];
  for (int i = 0; i < 16; i++) [nonce appendFormat:@"%02x", r[i]];
  NSMutableDictionary *b = [extra mutableCopy];
#if TARGET_OS_IPHONE
  NSString *plat = @"ios";
#else
  NSString *plat = @"macos";
#endif
  [b addEntriesFromDictionary:@{@"buildId" : ${'@' + q(srv.buildId)}, @"nonce" : nonce, @"ts" : @((long long)([NSDate date].timeIntervalSince1970 * 1000)), @"device" : __slbg_dev_${id}(), @"platform" : plat,
                                @"appVersion" : [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @""}];
  NSMutableURLRequest *q = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:[${'@' + q(srv.url)} stringByAppendingString:api]]];
  q.HTTPMethod = @"POST";
  q.timeoutInterval = timeout;
  [q setValue:@"application/json" forHTTPHeaderField:@"content-type"];
  q.HTTPBody = [NSJSONSerialization dataWithJSONObject:b options:0 error:nil];
  __block NSData *out = nil;
  dispatch_semaphore_t sem = dispatch_semaphore_create(0);
  NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
  cfg.connectionProxyDictionary = @{}; /* 不走系统代理 */
  NSURLSession *ss = (${mt.p12n} > 0 || ${mt.can} > 0) ? [NSURLSession sessionWithConfiguration:cfg delegate:[__SlbTls_${id} new] delegateQueue:nil] : [NSURLSession sessionWithConfiguration:cfg];
  [[ss dataTaskWithRequest:q completionHandler:^(NSData *d, NSURLResponse *rs, NSError *e) { out = d; dispatch_semaphore_signal(sem); }] resume];
  dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeout * NSEC_PER_SEC)));
  [ss finishTasksAndInvalidate];
  if (!out) return nil;
  NSDictionary *resp = [NSJSONSerialization JSONObjectWithData:out options:0 error:nil];
  NSString *raw = [resp isKindOfClass:NSDictionary.class] ? resp[@"raw"] : nil;
  NSData *sig = [resp isKindOfClass:NSDictionary.class] && resp[@"sigEc"] ? [[NSData alloc] initWithBase64EncodedString:resp[@"sigEc"] options:0] : nil;
  if (![raw isKindOfClass:NSString.class] || !sig) return nil;
  NSDictionary *attr = @{(__bridge id)kSecAttrKeyType : (__bridge id)kSecAttrKeyTypeECSECPrimeRandom, (__bridge id)kSecAttrKeyClass : (__bridge id)kSecAttrKeyClassPublic, (__bridge id)kSecAttrKeySizeInBits : @256};
  SecKeyRef k = SecKeyCreateWithData((__bridge CFDataRef)[NSData dataWithBytes:__slbg_ec_${id} length:65], (__bridge CFDictionaryRef)attr, NULL);
  if (!k) return nil;
  NSData *rawData = [raw dataUsingEncoding:NSUTF8StringEncoding];
  BOOL ok = SecKeyVerifySignature(k, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, (__bridge CFDataRef)rawData, (__bridge CFDataRef)sig, NULL);
  CFRelease(k);
  if (!ok) return nil;
  NSDictionary *data = [NSJSONSerialization JSONObjectWithData:rawData options:0 error:nil];
  return [data isKindOfClass:NSDictionary.class] && [data[@"nonce"] isEqual:nonce] ? data : nil;
}
static void __slbg_enqueue_${id}(int det, NSString *detail, int act) {
  NSArray *acts = @[@"ignore", @"log", @"report", @"warn", @"block", @"exit"];
  @synchronized(__slbg_queue_${id}) {
    if (__slbg_queue_${id}.count < 200) [__slbg_queue_${id} addObject:@{@"code" : [NSString stringWithFormat:@"I%02d", det], @"name" : __slbg_names_${id}()[det], @"detail" : detail.length > 200 ? [detail substringToIndex:200] : detail, @"action" : acts[act]}];
  }
}
static void __slbg_flush_${id}(BOOL sync) {
  void (^go)(void) = ^{
    NSArray *evs;
    @synchronized(__slbg_queue_${id}) {
      if (!__slbg_queue_${id}.count) return;
      evs = [__slbg_queue_${id} copy];
    }
    if (__slbg_call_${id}(@"/api/v1/risk", @{@"events" : evs}, sync ? 2 : 8)) @synchronized(__slbg_queue_${id}) { [__slbg_queue_${id} removeObjectsInArray:evs]; }
  };
  if (sync) go();
  else dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), go);
}
static NSString *__slbg_sigpath_${id}(void) { return [NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES).firstObject stringByAppendingPathComponent:@".slbsig"]; }
static void __slbg_applysigs_${id}(NSDictionary *sg) {
  if (![sg isKindOfClass:NSDictionary.class]) return;
  __slbg_siglibs_${id} = [sg[@"inject"] isKindOfClass:NSArray.class] ? sg[@"inject"] : @[];
  __slbg_sigfiles_${id} = [sg[@"jbfiles"] isKindOfClass:NSArray.class] ? sg[@"jbfiles"] : @[];
}
static void __slbg_pull_${id}(void) {
  NSDictionary *d = __slbg_call_${id}(@"/api/v1/policy", @{}, 8);
  NSDictionary *p = [d[@"policy"] isKindOfClass:NSDictionary.class] ? d[@"policy"] : nil;
  if (!p) return;
  NSDictionary *det = [p[@"detections"] isKindOfClass:NSDictionary.class] ? p[@"detections"] : @{};
  NSArray *names = __slbg_names_${id}();
  NSArray *acts = @[@"ignore", @"log", @"report", @"warn", @"block", @"exit"];
  for (NSString *k in det) {
    NSUInteger i = [names indexOfObject:k];
    NSDictionary *v = [det[k] isKindOfClass:NSDictionary.class] ? det[k] : nil;
    NSUInteger a = v ? [acts indexOfObject:v[@"action"]] : NSNotFound;
    if (i != NSNotFound && a != NSNotFound) __slbg_acts_${id}[i] = (int)a;
  }
  NSDictionary *sg = [p[@"sigs"] isKindOfClass:NSDictionary.class] ? p[@"sigs"] : nil;
  if (sg) {
    __slbg_applysigs_${id}(sg);
    [[NSJSONSerialization dataWithJSONObject:sg options:0 error:nil] writeToFile:__slbg_sigpath_${id}() atomically:YES];
  }
  if ([p[@"revoked"] boolValue]) { __slbg_enqueue_${id}(12, @"revoked", 4); __slbg_flush_${id}(YES); __slbg_alert_${id}(12, YES); }
}
${attest ? `/* 平台官方设备证明（Apple App Attest）：服务端一次性挑战 → DCAppAttestService 生成密钥并证明（clientDataHash = SHA256(挑战)）→
   服务端按 Apple App Attestation 根证书校验证书链、nonce、keyId、App ID、计数器与环境。每次安装证明一次（成功后不再重复生成密钥，
   符合 Apple 建议）；失败由服务端计 D23 风险，处置为提示 / 阻断 / 退出时本地同时执行；设备不支持（模拟器、iOS 14 以下）如实上报「不可用」。
   DeviceCheck 用 dlopen 按需加载（客户工程不用加链接设置）；「已证明」标记写文件（不用 UserDefaults，免隐私清单申报） */
static void __slbg_hit_${id}(int det, NSString *detail);
static NSString *__slbg_aapath_${id}(void) { return [NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES).firstObject stringByAppendingPathComponent:@".slbaa"]; }
static void __slbg_attest_${id}(void) {
  if ([[NSFileManager defaultManager] fileExistsAtPath:__slbg_aapath_${id}()]) return;
  NSString *bid = NSBundle.mainBundle.bundleIdentifier ?: @"";
  NSDictionary *c = __slbg_call_${id}(@"/api/v1/challenge", @{}, 8);
  NSString *ch = [c[@"challenge"] isKindOfClass:NSString.class] ? c[@"challenge"] : nil;
  if (!ch) return;
  dlopen("/System/Library/Frameworks/DeviceCheck.framework/DeviceCheck", RTLD_LAZY);
  Class S = NSClassFromString(@"DCAppAttestService");
  id svc = S ? ((id (*)(id, SEL))objc_msgSend)(S, NSSelectorFromString(@"sharedService")) : nil;
  BOOL sup = svc && ((BOOL (*)(id, SEL))objc_msgSend)(svc, NSSelectorFromString(@"isSupported"));
  NSString *why = !S ? @"no-devicecheck" : !sup ? @"unsupported" : nil;
  __block NSString *kid = nil;
  __block NSData *att = nil;
  __block NSError *err = nil;
  if (!why) {
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    ((void (*)(id, SEL, id))objc_msgSend)(svc, NSSelectorFromString(@"generateKeyWithCompletionHandler:"), ^(NSString *k, NSError *e) { kid = k; err = e; dispatch_semaphore_signal(sem); });
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(20 * NSEC_PER_SEC)));
    if (kid) {
      NSData *raw = [ch dataUsingEncoding:NSUTF8StringEncoding];
      uint8_t h[CC_SHA256_DIGEST_LENGTH];
      CC_SHA256(raw.bytes, (CC_LONG)raw.length, h);
      dispatch_semaphore_t s2 = dispatch_semaphore_create(0);
      ((void (*)(id, SEL, id, id, id))objc_msgSend)(svc, NSSelectorFromString(@"attestKey:clientDataHash:completionHandler:"), kid, [NSData dataWithBytes:h length:sizeof(h)], ^(NSData *a, NSError *e) { att = a; err = e; dispatch_semaphore_signal(s2); });
      dispatch_semaphore_wait(s2, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(30 * NSEC_PER_SEC)));
    }
    if (!att) why = [NSString stringWithFormat:@"error:%ld", (long)(err ? err.code : -1)];
  }
  NSDictionary *v = why ? __slbg_call_${id}(@"/api/v1/platform-attest", @{@"app" : bid, @"unavailable" : why}, 8)
                        : __slbg_call_${id}(@"/api/v1/platform-attest", @{@"app" : bid, @"challenge" : ch, @"keyId" : kid, @"attestation" : [att base64EncodedStringWithOptions:0]}, 15);
  if (!why && [v[@"ok"] boolValue]) [@"1" writeToFile:__slbg_aapath_${id}() atomically:YES encoding:NSUTF8StringEncoding error:nil];
  else if (!why && v && ![v[@"ok"] boolValue] && __slbg_acts_${id}[13] >= 3) __slbg_hit_${id}(13, [@"attest:" stringByAppendingString:v[@"reason"] ?: @""]);
}
` : ''}` : `static void __slbg_enqueue_${id}(int det, NSString *detail, int act) {}
static void __slbg_flush_${id}(BOOL sync) {}
`}static void __slbg_hit_${id}(int det, NSString *detail) {
  int act = __slbg_acts_${id}[det];
  if (act == 0) return;
  BOOL first;
  @synchronized(__slbg_fired_${id}) {
    NSString *k = [NSString stringWithFormat:@"%d|%@", det, detail];
    first = ![__slbg_fired_${id} containsObject:k];
    [__slbg_fired_${id} addObject:k];
  }
  if (first && act >= 2) {
    __slbg_enqueue_${id}(det, detail, act);
    __slbg_flush_${id}(act >= 4);
  }
  if (act == 5) exit(77);
  if (act == 4) __slbg_alert_${id}(det, YES);
  else if (act == 3 && first) __slbg_alert_${id}(det, NO);
}
/* 变速器（GM-092，speedHack，与安卓 D12 / 桌面同名）：应用层时钟（mach_absolute_time、clock_gettime_nsec_np、gettimeofday，变速插件接管的对象）
   与 Mach 内核时钟服务（clock_get_time，经内核 IPC，不经这些函数）同类比走速：开机时间比 SYSTEM_CLOCK、墙上时间比 CALENDAR_CLOCK，
   改系统时间、休眠两边同步变化不误报；窗口至少 2 秒，连续两个窗口偏差超过 8% 才判定 */
static double __slbg_sp_${id}[5];
static int __slbg_spinit_${id}, __slbg_spbad_${id};
static double __slbg_mclk_${id}(clock_id_t which) {
  clock_serv_t c;
  mach_timespec_t t;
  if (host_get_clock_service(mach_host_self(), which, &c) != KERN_SUCCESS) return -1;
  kern_return_t r = clock_get_time(c, &t);
  mach_port_deallocate(mach_task_self(), c);
  return r == KERN_SUCCESS ? t.tv_sec + t.tv_nsec / 1e9 : -1;
}
static void __slbg_speed_${id}(void) {
  static mach_timebase_info_data_t tb;
  if (!tb.denom) mach_timebase_info(&tb);
  double now[5];
  struct timeval tv;
  now[0] = (double)mach_absolute_time() * tb.numer / tb.denom / 1e9;
  now[1] = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1e9;
  gettimeofday(&tv, NULL);
  now[2] = tv.tv_sec + tv.tv_usec / 1e6;
  now[3] = __slbg_mclk_${id}(SYSTEM_CLOCK);
  now[4] = __slbg_mclk_${id}(CALENDAR_CLOCK);
  if (now[3] < 0 || now[4] < 0) return;
  if (!__slbg_spinit_${id}) { memcpy(__slbg_sp_${id}, now, sizeof(now)); __slbg_spinit_${id} = 1; return; }
  double ds = now[3] - __slbg_sp_${id}[3], dc = now[4] - __slbg_sp_${id}[4];
  if (ds < 2) return; /* 窗口太短：保留上一次采样 */
  const char *which = NULL;
  double ratio = 1;
  double r0 = (now[0] - __slbg_sp_${id}[0]) / ds, r1 = (now[1] - __slbg_sp_${id}[1]) / ds, r2 = dc > 1 ? (now[2] - __slbg_sp_${id}[2]) / dc : 1;
  if (fabs(r0 - 1) > 0.08) { which = "mach_absolute_time"; ratio = r0; }
  else if (fabs(r1 - 1) > 0.08) { which = "clock_gettime"; ratio = r1; }
  else if (fabs(r2 - 1) > 0.08) { which = "gettimeofday"; ratio = r2; }
  memcpy(__slbg_sp_${id}, now, sizeof(now));
  if (!which) { __slbg_spbad_${id} = 0; return; }
  if (++__slbg_spbad_${id} >= 2) __slbg_hit_${id}(15, [NSString stringWithFormat:@"%s:x%.2f", which, ratio]);
}
static void __slbg_checks_${id}(void) {
  __slbg_speed_${id}();
  struct kinfo_proc info;
  size_t sz = sizeof(info);
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
  memset(&info, 0, sizeof(info));
  if (sysctl(mib, 4, &info, &sz, NULL, 0) == 0 && (info.kp_proc.p_flag & P_TRACED)) __slbg_hit_${id}(0, @"traced");
  NSArray *bad = @[${INJECT_LIBS.map((s) => '@' + q(s)).join(', ')}];
  uint32_t n = _dyld_image_count();
  for (uint32_t i = 0; i < n; i++) {
    const char *nm = _dyld_get_image_name(i);
    if (!nm) continue;
    NSString *s = [[NSString stringWithUTF8String:nm] lowercaseString];
    for (NSString *b in bad) if ([s.lastPathComponent containsString:b]) { __slbg_hit_${id}(1, s.lastPathComponent); break; }
    for (NSString *b in __slbg_siglibs_${id}) if ([b isKindOfClass:NSString.class] && b.length && [s.lastPathComponent containsString:b.lowercaseString]) { __slbg_hit_${id}(1, s.lastPathComponent); break; }
    for (NSString *b in @[${LOC_LIBS.map((x) => '@' + q(x)).join(', ')}]) if ([s.lastPathComponent containsString:b]) { __slbg_hit_${id}(11, s.lastPathComponent); break; }
    for (NSString *b in @[${MEM_LIBS.map((x) => '@' + q(x)).join(', ')}]) if ([s.lastPathComponent containsString:b]) { __slbg_hit_${id}(14, s.lastPathComponent); break; }
  }
  if (getenv([@"DYLD_INSERT_LIBRARIES" UTF8String])) __slbg_hit_${id}(1, @"env");
  /* 内存修改器文件（只判断是否存在；模拟器上这些路径不存在，不会误报） */
  for (NSString *p in @[${[...MEM_FILES, ...(extra.testMemFiles || [])].map((x) => '@' + q(x)).join(', ')}]) {
    if (access(p.fileSystemRepresentation, F_OK) == 0) { __slbg_hit_${id}(14, [@"file:" stringByAppendingString:p.lastPathComponent]); break; }
  }
#if TARGET_OS_IPHONE && !TARGET_OS_SIMULATOR
  for (NSString *p in [@[${JB_PATHS.map((s) => '@' + q(s)).join(', ')}] arrayByAddingObjectsFromArray:__slbg_sigfiles_${id} ?: @[]]) {
    /* 只判断是否存在：access() 不属于苹果隐私清单的「需声明原因的 API」（stat 属于文件时间戳类，越狱检测不在允许的原因里） */
    if (access(p.UTF8String, F_OK) == 0) { __slbg_hit_${id}(2, p); break; }
  }
  NSString *probe = [@"/private/" stringByAppendingString:[[NSUUID UUID] UUIDString]];
  if ([@"x" writeToFile:probe atomically:NO encoding:NSUTF8StringEncoding error:nil]) { [[NSFileManager defaultManager] removeItemAtPath:probe error:nil]; __slbg_hit_${id}(2, @"sandbox"); }
#endif
}
static void __slbg_frida_${id}(void) {
  int ports[2] = {27042, 27043};
  for (int i = 0; i < 2; i++) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) continue;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)ports[i]);
    a.sin_addr.s_addr = inet_addr([@"127.0.0.1" UTF8String]);
    struct timeval tv = {0, 300000};
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) == 0) __slbg_hit_${id}(3, [NSString stringWithFormat:@"%d", ports[i]]);
    close(s);
  }
}
/* fishhook：本模块导入表里的函数地址 ≠ 系统里的真实地址（dlsym 读导出表，不受 fishhook 影响） */
static void __slbg_hooks_${id}(void) {
  /* 逐个运行时读取导入表：写成常量数组初始化时，编译器会把地址放进单独的常量区（fishhook 只改导入表，检测不到） */
  void *volatile got[6];
  got[0] = (void *)&sysctl; got[1] = (void *)&getenv; got[2] = (void *)&dlsym;
  got[3] = (void *)&stat; got[4] = (void *)&_dyld_get_image_name; got[5] = (void *)&dladdr;
  NSArray *names = @[@"sysctl", @"getenv", @"dlsym", @"stat", @"_dyld_get_image_name", @"dladdr"];
  /* Rosetta 转译运行（Apple 芯片上的 x86_64 程序）：转译层会接管部分系统函数，导入表地址与 dlsym 天然不同，跳过此项 */
  int translated = 0;
  size_t tsz = sizeof(translated);
  if (sysctlbyname("sysctl.proc_translated", &translated, &tsz, NULL, 0) != 0) translated = 0;
  for (NSUInteger i = 0; !translated && i < names.count; i++) {
    void *real = dlsym(RTLD_DEFAULT, [names[i] UTF8String]);
    if (real && got[i] && real != got[i]) { __slbg_hit_${id}(6, names[i]); break; }
  }
  /* 方法交换：网络关键方法的实现必须在系统框架里（SSL 抓包绕过、请求篡改工具常用这一手） */
  Class cls = NSClassFromString(@"NSURLSession");
  SEL sels[] = {@selector(dataTaskWithRequest:completionHandler:), @selector(dataTaskWithURL:completionHandler:), @selector(uploadTaskWithRequest:fromData:completionHandler:)};
  for (int i = 0; cls && i < 3; i++) {
    Method m = class_getInstanceMethod(cls, sels[i]);
    Dl_info di;
    if (m && dladdr((const void *)method_getImplementation(m), &di) && di.dli_fname) {
      NSString *img = [[NSString stringWithUTF8String:di.dli_fname] lastPathComponent];
      if (![img isEqualToString:@"CFNetwork"] && ![img isEqualToString:@"Foundation"] && ![img hasPrefix:@"libsystem"]) { __slbg_hit_${id}(7, img); break; }
    }
  }
  /* 代理 / VPN：系统代理设置 + 隧道类网卡（tap / tun / ppp / ipsec；utun 是系统自用，不算） */
  typedef CFDictionaryRef (*proxy_t)(void);
  proxy_t cp = (proxy_t)dlsym(RTLD_DEFAULT, [@"CFNetworkCopySystemProxySettings" UTF8String]);
  if (cp) {
    NSDictionary *d = (__bridge_transfer NSDictionary *)cp();
    if ([d[@"HTTPProxy"] length] || [d[@"HTTPSProxy"] length]) __slbg_hit_${id}(8, @"http-proxy");
    for (NSString *k in [d[@"__SCOPED__"] allKeys])
      if ([k hasPrefix:@"tap"] || [k hasPrefix:@"tun"] || [k hasPrefix:@"ppp"] || [k hasPrefix:@"ipsec"]) { __slbg_hit_${id}(8, k); break; }
  }
}
/* 完整性（IPA 模式加固时生成清单）：主程序各架构代码段 __TEXT,__text 的 SHA-256（重签名不改代码段）+ 包内资源文件 SHA-256。
   代码被打补丁、资源被替换 / 删除 / 加入，都按 integrity 处置 */
static NSString *__slbg_hex_${id}(const void *p, size_t n) {
  unsigned char h[CC_SHA256_DIGEST_LENGTH];
  CC_SHA256(p, (CC_LONG)n, h);
  NSMutableString *s = [NSMutableString string];
  for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) [s appendFormat:@"%02x", h[i]];
  return s;
}
static void __slbg_integrity_${id}(void) {
  NSString *js = ${extra.integrity ? '@' + JSON.stringify(JSON.stringify(extra.integrity)) : 'nil'};
  if (!js || __slbg_acts_${id}[12] == 0) return;
  NSDictionary *m = [NSJSONSerialization JSONObjectWithData:[js dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
  if (![m isKindOfClass:[NSDictionary class]]) return;
  /* 1. 代码段：主程序镜像（_NSGetMachExecuteHeader；不按「第一个 MH_EXECUTE」找——Rosetta 下它可能是转译运行时） */
  for (int once = 0; once < 1; once++) {
    const struct mach_header_64 *h = (const struct mach_header_64 *)_NSGetMachExecuteHeader();
    if (!h || h->filetype != 2 /* MH_EXECUTE */) continue;
    unsigned long size = 0;
    uint8_t *text = getsectiondata(h, "__TEXT", "__text", &size);
    NSString *want = m[@"text"][[NSString stringWithFormat:@"%d", h->cputype]];
    if (text && size && want && ![__slbg_hex_${id}(text, size) isEqualToString:want]) { __slbg_hit_${id}(12, @"text"); return; }
    break;
  }
  /* 2. 资源文件：逐个比对，并检查有没有多出来的文件（单独的命令行程序只校验代码段：所在目录不是它的包） */
  if ([m[@"bare"] boolValue]) return;
  NSString *root = [[NSBundle mainBundle] bundlePath];
  NSDictionary *files = m[@"files"];
  for (NSString *rel in files) {
    NSArray *e = files[rel];
    NSString *p = [root stringByAppendingPathComponent:rel];
    NSDictionary *at = [[NSFileManager defaultManager] attributesOfItemAtPath:p error:nil];
    if (!at) { __slbg_hit_${id}(12, [@"removed:" stringByAppendingString:rel]); return; }
    if ([at fileSize] != [e[0] unsignedLongLongValue]) { __slbg_hit_${id}(12, [@"changed:" stringByAppendingString:rel]); return; }
    if ([e count] > 1) {
      NSData *d = [NSData dataWithContentsOfFile:p options:NSDataReadingMappedIfSafe error:nil];
      if (!d || ![__slbg_hex_${id}(d.bytes, d.length) isEqualToString:e[1]]) { __slbg_hit_${id}(12, [@"hash:" stringByAppendingString:rel]); return; }
    }
  }
  NSArray *skip = m[@"skip"];
  NSDirectoryEnumerator *en = [[NSFileManager defaultManager] enumeratorAtPath:root];
  for (NSString *rel in en) {
    BOOL dir = NO;
    [[NSFileManager defaultManager] fileExistsAtPath:[root stringByAppendingPathComponent:rel] isDirectory:&dir];
    if (dir || files[rel] || [rel containsString:@"_CodeSignature"] || [rel containsString:@"SC_Info"] || [rel.lastPathComponent isEqualToString:@"embedded.mobileprovision"]) continue;
    BOOL ok = NO;
    for (NSString *x in skip) if ([rel isEqualToString:x] || [rel hasPrefix:[x stringByAppendingString:@"/"]]) ok = YES;
    if (!ok) { __slbg_hit_${id}(12, [@"added:" stringByAppendingString:rel]); return; }
  }
}
static void __slbg_resign_${id}(void) {
  NSString *want = @${q(team)};
  NSString *p = [[NSBundle mainBundle] pathForResource:@"embedded" ofType:@"mobileprovision"];
  /* 分发方式（GM-101）：声明为 App Store 分发时，包里不应有 embedded.mobileprovision（App Store / TestFlight 下发的包没有）；
     出现即为企业签 / 开发签 / Ad Hoc 重新分发（破解包、二次分发常见），按描述文件类型标出 */
  if (${policy.ios?.distribution === 'appstore' ? 1 : 0} && p) {
    NSString *ps = [[NSString alloc] initWithData:[NSData dataWithContentsOfFile:p] encoding:NSISOLatin1StringEncoding] ?: @"";
    NSString *kind = [ps containsString:@"<key>ProvisionsAllDevices</key>"] ? @"enterprise" : [ps rangeOfString:@"<key>get-task-allow</key>\\\\s*<true/>" options:NSRegularExpressionSearch].location != NSNotFound ? @"development" : [ps containsString:@"<key>ProvisionedDevices</key>"] ? @"adhoc" : @"provisioned";
    __slbg_hit_${id}(4, [@"dist:" stringByAppendingString:kind]);
  }
  if (want.length == 0) return;
  if (!p) return;
  NSString *s = [[NSString alloc] initWithData:[NSData dataWithContentsOfFile:p] encoding:NSISOLatin1StringEncoding];
  NSRange r = [s rangeOfString:@"<key>TeamIdentifier</key>"];
  if (r.location == NSNotFound) return;
  NSString *rest = [s substringFromIndex:r.location];
  NSRange a = [rest rangeOfString:@"<string>"], b = [rest rangeOfString:@"</string>"];
  if (a.location == NSNotFound || b.location == NSNotFound) return;
  NSString *team = [rest substringWithRange:NSMakeRange(a.location + a.length, b.location - a.location - a.length)];
  if (![team isEqualToString:want]) __slbg_hit_${id}(4, team);
}
/* 虚拟定位（BK-060 / F7）：免改源码，不链接 CoreLocation（不用定位的 App 不受影响）
   · 接管 -[CLLocation coordinate]：业务从任何接口拿到位置（代理回调、manager.location、iOS 17 CLLocationUpdate、MapKit…）
     真正读坐标时先检查，同一个位置对象只查一次
   · iOS 15+：位置来源 isSimulatedBySoftware；所有版本：瞬移（两次定位扣除精度误差后速度超过客机、距离超过 5 公里）；
     首次读坐标时扫一遍虚拟定位插件特征（已加载动态库名 / 插件文件，覆盖 iOS 15 以下）
   · 另外接管 CLLocationManager.setDelegate:，给定位回调包一层（业务不读坐标也能发现） */
typedef struct { double lat, lon; } __slbg_coord_t;
static NSMutableSet *__slbg_wrapped_${id};
static __slbg_coord_t (*__slbg_coordimp_${id})(id, SEL);
/* 去重按内容（时间戳 + 经纬度），不按对象地址：CLLocation 释放后地址会被新对象复用（iOS 26 实测），按地址去重会漏掉下一次定位 */
static double __slbg_lastkey_${id}[3];
static double __slbg_last_${id}[4]; /* 纬度、经度、时间、精度（上一次精度可信的定位） */
static int __slbg_plugscan_${id};
static int __slbg_nosim_${id} = ${extra.testNoSim ? 1 : 0}; /* 只用于测试：跳过系统来源字段，单独验证瞬移 / 插件判断 */
static void __slbg_plugins_${id}(void) {
  const char *names[] = {"locationfaker", "locsim", "relocate", "locationhandle", "fakelocation", "fakegps", "gpsfaker", "anygo", "locationchanger", "locationspoofer", "locationsimulator", "gpscheat", NULL};
  for (uint32_t i = 0; i < _dyld_image_count(); i++) {
    const char *p = _dyld_get_image_name(i);
    const char *b = p ? strrchr(p, '/') : NULL;
    NSString *base = [[NSString stringWithUTF8String:b ? b + 1 : (p ?: "")] lowercaseString];
    for (int k = 0; names[k]; k++)
      if ([base hasPrefix:[NSString stringWithUTF8String:names[k]]]) { __slbg_hit_${id}(11, [@"plugin:" stringByAppendingString:base]); return; }
  }
  NSArray *files = @[@"/Library/MobileSubstrate/DynamicLibraries/LocationFaker.dylib", @"/Library/MobileSubstrate/DynamicLibraries/Relocate.dylib", @"/Library/MobileSubstrate/DynamicLibraries/LocSim.dylib",
                     @"/Library/MobileSubstrate/DynamicLibraries/LocationHandle.dylib", @"/var/jb/Library/MobileSubstrate/DynamicLibraries/LocationFaker.dylib", @"/var/jb/Library/MobileSubstrate/DynamicLibraries/Relocate.dylib",
                     @"/var/jb/Library/MobileSubstrate/DynamicLibraries/LocSim.dylib", @"/Applications/LocationFaker.app", @"/Applications/Relocate.app", @"/Applications/LocSim.app"];
  for (NSString *f in files) {
    if (access(f.fileSystemRepresentation, F_OK) == 0) { __slbg_hit_${id}(11, [@"plugin:" stringByAppendingString:f.lastPathComponent]); return; }
  }
}
static void __slbg_loc1_${id}(id l, __slbg_coord_t c) {
  if (!l) return;
  @synchronized(__slbg_wrapped_${id}) {
    id ts0 = ((id (*)(id, SEL))objc_msgSend)(l, NSSelectorFromString(@"timestamp"));
    double t0 = ts0 ? [ts0 timeIntervalSince1970] : 0;
    if (t0 == __slbg_lastkey_${id}[0] && c.lat == __slbg_lastkey_${id}[1] && c.lon == __slbg_lastkey_${id}[2]) return;
    __slbg_lastkey_${id}[0] = t0; __slbg_lastkey_${id}[1] = c.lat; __slbg_lastkey_${id}[2] = c.lon;
    if (!__slbg_plugscan_${id}) { __slbg_plugscan_${id} = 1; __slbg_plugins_${id}(); }
    SEL si = NSSelectorFromString(@"sourceInformation"), sim = NSSelectorFromString(@"isSimulatedBySoftware");
    if (!__slbg_nosim_${id} && [l respondsToSelector:si]) {
      id info = ((id (*)(id, SEL))objc_msgSend)(l, si);
      if (info && [info respondsToSelector:sim] && ((BOOL (*)(id, SEL))objc_msgSend)(info, sim)) { __slbg_hit_${id}(11, @"simulated"); return; }
    }
    /* 瞬移 */
    double acc = ((double (*)(id, SEL))objc_msgSend)(l, NSSelectorFromString(@"horizontalAccuracy"));
    id ts = ((id (*)(id, SEL))objc_msgSend)(l, NSSelectorFromString(@"timestamp"));
    double t = ts ? [ts timeIntervalSince1970] : 0;
    if (acc < 0 || acc > 200 || t <= 0 || fabs(c.lat) > 90) return;
    if (__slbg_last_${id}[2] > 0 && t > __slbg_last_${id}[2]) {
      double r = M_PI / 180, dlat = (c.lat - __slbg_last_${id}[0]) * r, dlon = (c.lon - __slbg_last_${id}[1]) * r;
      double h = sin(dlat / 2) * sin(dlat / 2) + cos(c.lat * r) * cos(__slbg_last_${id}[0] * r) * sin(dlon / 2) * sin(dlon / 2);
      double dist = 6371000.0 * 2 * atan2(sqrt(h), sqrt(1 - h)) - acc - __slbg_last_${id}[3], dt = t - __slbg_last_${id}[2];
      if (dist > 5000 && dist / dt > 340) __slbg_hit_${id}(11, [NSString stringWithFormat:@"teleport:%.0fkm/%.0fs", dist / 1000, dt]);
    }
    __slbg_last_${id}[0] = c.lat; __slbg_last_${id}[1] = c.lon; __slbg_last_${id}[2] = t; __slbg_last_${id}[3] = acc;
  }
}
static void __slbg_locs_${id}(NSArray *locs) {
  SEL cs = NSSelectorFromString(@"coordinate");
  for (id l in locs) if (__slbg_coordimp_${id} && [l respondsToSelector:cs]) __slbg_loc1_${id}(l, __slbg_coordimp_${id}(l, cs));
}
static void __slbg_wrap_${id}(id delegate) {
  SEL s = NSSelectorFromString(@"locationManager:didUpdateLocations:");
  Method m = class_getInstanceMethod(object_getClass(delegate), s);
  if (!m) return;
  NSValue *key = [NSValue valueWithPointer:m];
  @synchronized(__slbg_wrapped_${id}) {
    if ([__slbg_wrapped_${id} containsObject:key]) return;
    [__slbg_wrapped_${id} addObject:key];
  }
  IMP orig = method_getImplementation(m);
  method_setImplementation(m, imp_implementationWithBlock(^(id me, id mgr, NSArray *locs) {
    __slbg_locs_${id}(locs);
    ((void (*)(id, SEL, id, id))orig)(me, s, mgr, locs);
  }));
}
static void __slbg_location_${id}(void) {
  __slbg_wrapped_${id} = [NSMutableSet set];
  Class lc = NSClassFromString(@"CLLocation");
  SEL cs = NSSelectorFromString(@"coordinate");
  Method cm = lc ? class_getInstanceMethod(lc, cs) : NULL;
  if (cm) {
    __slbg_coordimp_${id} = (__slbg_coord_t (*)(id, SEL))method_getImplementation(cm);
    method_setImplementation(cm, imp_implementationWithBlock(^__slbg_coord_t(id me) {
      __slbg_coord_t c = __slbg_coordimp_${id}(me, cs);
      __slbg_loc1_${id}(me, c);
      return c;
    }));
  }
  Class c = NSClassFromString(@"CLLocationManager");
  SEL s = NSSelectorFromString(@"setDelegate:");
  Method m = c ? class_getInstanceMethod(c, s) : NULL;
  if (!m) return;
  IMP orig = method_getImplementation(m);
  method_setImplementation(m, imp_implementationWithBlock(^(id me, id d) {
    if (d) __slbg_wrap_${id}(d);
    ((void (*)(id, SEL, id))orig)(me, s, d);
  }));
}
${extra.rn ? rnGuard(id, extra.rn) : ''}${extra.token && srv.url ? tokenGuard(id) : ''}__attribute__((constructor)) static void __slbg_boot_${id}(void) {
  __slbg_fired_${id} = [NSMutableSet set];
${extra.rn ? `  __slbg_rn_${id}();\n` : ''}${extra.token && srv.url ? `  __slbg_itlock_${id} = [NSObject new];\n  dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)), dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{ __slbg_itfetch_${id}(); });\n` : ''}${srv.url ? `  __slbg_queue_${id} = [NSMutableArray array];
  @try { __slbg_applysigs_${id}([NSJSONSerialization JSONObjectWithData:[NSData dataWithContentsOfFile:__slbg_sigpath_${id}()] ?: [NSData data] options:0 error:nil]); } @catch (id e) {}
  dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)), dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{ @autoreleasepool { __slbg_pull_${id}(); __slbg_flush_${id}(NO);${attest ? ` __slbg_attest_${id}();` : ''} } });` : ''}
  if (__slbg_acts_${id}[0] >= 4) {
    typedef int (*ptrace_t)(int, pid_t, caddr_t, int);
    ptrace_t pt = (ptrace_t)dlsym(RTLD_DEFAULT, [@"ptrace" UTF8String]);
    if (pt) pt(31, 0, 0, 0); /* PT_DENY_ATTACH */
  }
  __slbg_checks_${id}();
  __slbg_hooks_${id}();
  __slbg_resign_${id}();
  if (__slbg_acts_${id}[11] > 0) __slbg_location_${id}();
  ${extra.syncIntegrity ? `@autoreleasepool { __slbg_integrity_${id}(); } /* 桌面程序可能很快退出：加载时同步校验 */` : `dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)), dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{ @autoreleasepool { __slbg_integrity_${id}(); } });`}
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{ __slbg_frida_${id}(); });
  static dispatch_source_t timer;
  timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_global_queue(QOS_CLASS_UTILITY, 0));
  dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, (int64_t)${interval} * NSEC_PER_SEC), (uint64_t)${interval} * NSEC_PER_SEC, NSEC_PER_SEC);
  dispatch_source_set_event_handler(timer, ^{
    static int tick = 0;
    tick++;
    __slbg_checks_${id}(); __slbg_hooks_${id}(); __slbg_frida_${id}();
${srv.url ? `    __slbg_flush_${id}(NO);
    if (tick % 40 == 0) __slbg_pull_${id}();` : ''}
  });
  dispatch_resume(timer);
#if TARGET_OS_IPHONE
  NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
  /* 录屏 / 屏幕镜像（isCaptured 覆盖系统录屏、AirPlay 镜像、QuickTime 采集） */
  if (__slbg_acts_${id}[5] > 0)
    [nc addObserverForName:UIScreenCapturedDidChangeNotification object:nil queue:nil usingBlock:^(NSNotification *note) {
      if (UIScreen.mainScreen.isCaptured) __slbg_hit_${id}(5, @"captured");
    }];
  /* 截屏（iOS 只能事后得知，按策略提示 / 上报 / 阻断） */
  if (__slbg_acts_${id}[9] > 0)
    [nc addObserverForName:UIApplicationUserDidTakeScreenshotNotification object:nil queue:nil usingBlock:^(NSNotification *note) { __slbg_hit_${id}(9, @"screenshot"); }];
  /* AirPlay / 外接屏幕投屏 */
  if (__slbg_acts_${id}[10] > 0) {
    [nc addObserverForName:UIScreenDidConnectNotification object:nil queue:nil usingBlock:^(NSNotification *note) { __slbg_hit_${id}(10, @"screen-connect"); }];
    dispatch_async(dispatch_get_main_queue(), ^{ if (UIScreen.screens.count > 1 || UIScreen.mainScreen.isCaptured) __slbg_hit_${id}(10, @"mirror"); });
  }
  /* 防截屏 / 录屏（ios.screenProtect，默认关）：窗口图层放进系统安全输入框（secureTextEntry）的容器，
     系统截屏、录屏、AirPlay 投屏时这部分内容为黑；屏幕上照常显示与操作（视图层级与触摸不变）。键盘等系统窗口不处理 */
  if (${PROTECT}) {
    static char slbSecureKey;
    void (^secureWin)(UIWindow *) = ^(UIWindow *w) {
      if (!w || objc_getAssociatedObject(w, &slbSecureKey)) return;
      NSString *cn = NSStringFromClass(w.class);
      if ([cn hasPrefix:@"UIText"] || [cn hasPrefix:@"UIRemote"] || [cn hasPrefix:@"_"]) return;
      CALayer *sup = w.layer.superlayer;
      if (!sup) return;
      UITextField *f = [[UITextField alloc] init];
      f.secureTextEntry = YES;
      f.userInteractionEnabled = NO;
      [w addSubview:f];
      [f layoutIfNeeded];
      CALayer *box = nil;
      for (UIView *v in f.subviews) if ([NSStringFromClass(v.class) containsString:@"CanvasView"]) box = v.layer;
      if (!box) box = f.layer.sublayers.firstObject;
      if (!box) { [f removeFromSuperview]; return; }
      [sup addSublayer:f.layer];
      [box addSublayer:w.layer];
      objc_setAssociatedObject(w, &slbSecureKey, f, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    };
    [nc addObserverForName:UIWindowDidBecomeKeyNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification *note) { secureWin(note.object); }];
    [nc addObserverForName:UIWindowDidBecomeVisibleNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification *note) { secureWin(note.object); }];
    [nc addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification *note) { for (UIWindow *w in UIApplication.sharedApplication.windows) secureWin(w); }];
    dispatch_async(dispatch_get_main_queue(), ^{ for (UIWindow *w in UIApplication.sharedApplication.windows) secureWin(w); });
  }
  /* 后台模糊：进入多任务界面前盖一层模糊，预览截图里看不到账户信息（JR/T 0092 5.5.6.2） */
  if (${BLUR}) {
    [nc addObserverForName:UIApplicationWillResignActiveNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification *note) {
      for (UIWindow *w in UIApplication.sharedApplication.windows) {
        if ([w viewWithTag:0x51B]) continue;
        UIVisualEffectView *v = [[UIVisualEffectView alloc] initWithEffect:[UIBlurEffect effectWithStyle:UIBlurEffectStyleRegular]];
        v.frame = w.bounds;
        v.tag = 0x51B;
        v.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        [w addSubview:v];
      }
    }];
    [nc addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification *note) {
      for (UIWindow *w in UIApplication.sharedApplication.windows) [[w viewWithTag:0x51B] removeFromSuperview];
    }];
  }
#endif
}
`
}

export function swiftGuard(policy, buildId, extra = {}) {
  const id = randomBytes(3).toString('hex')
  const BLUR = policy.ios?.backgroundBlur === false ? 'false' : 'true'
  const PROTECT = policy.ios?.screenProtect === true ? 'true' : 'false'
  const a = acts(policy)
  const m = msgs(policy)
  const team = policy.ios?.teamId || ''
  const interval = policy.runtime.intervalSeconds || 15
  const q = (s) => JSON.stringify(s)
  const name = `_SLBGuard_${id}`
  return {
    start: `${name}.start()`,
    code: `

// ── SLB-Shield 运行时防护（自动生成，build ${buildId}） ──
import Foundation
import Darwin
import MachO
import ObjectiveC
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif
#if canImport(CoreLocation)
import CoreLocation
#endif

fileprivate final class ${name}_State: @unchecked Sendable {
    let lock = NSLock()
    var fired = Set<String>()
    var wrapped = Set<UnsafeMutableRawPointer>()
    let locLock = NSLock()
    var lastKey: (Double, Double, Double)? // 去重按内容（时间戳 + 经纬度），不按对象标识：对象释放后标识会被复用
    var last: (lat: Double, lon: Double, t: Double, acc: Double)?
    var plugScanned = false
}

enum ${name} {
    fileprivate static let acts: [Int] = [${a.join(', ')}]
    fileprivate static let state = ${name}_State()
    fileprivate static let timer: DispatchSourceTimer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))

    static func start() {
        if acts[0] >= 4, let h = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "ptrace") {
            typealias PT = @convention(c) (CInt, pid_t, UnsafeMutableRawPointer?, CInt) -> CInt
            _ = unsafeBitCast(h, to: PT.self)(31, 0, nil, 0)
        }
        checks()
        hooks()
        resign()
        if acts[11] > 0 { location() }
        DispatchQueue.global(qos: .utility).async { frida() }
        timer.schedule(deadline: .now() + .seconds(${interval}), repeating: .seconds(${interval}))
        timer.setEventHandler { checks(); hooks(); frida() }
        timer.resume()
        #if os(iOS)
        let nc = NotificationCenter.default
        if acts[5] > 0 {
            nc.addObserver(forName: UIScreen.capturedDidChangeNotification, object: nil, queue: nil) { _ in
                if UIScreen.main.isCaptured { hit(5, "captured") }
            }
        }
        if acts[9] > 0 {
            nc.addObserver(forName: UIApplication.userDidTakeScreenshotNotification, object: nil, queue: nil) { _ in hit(9, "screenshot") }
        }
        if acts[10] > 0 {
            nc.addObserver(forName: UIScreen.didConnectNotification, object: nil, queue: nil) { _ in hit(10, "screen-connect") }
            DispatchQueue.main.async { if UIScreen.screens.count > 1 || UIScreen.main.isCaptured { hit(10, "mirror") } }
        }
        // 防截屏 / 录屏（ios.screenProtect，默认关）：窗口图层放进系统安全输入框的容器，系统截屏、录屏、投屏时为黑，屏幕上照常
        if ${PROTECT} {
            let secureWin: (UIWindow?) -> Void = { w in
                guard let w = w, w.viewWithTag(0x51C) == nil, let sup = w.layer.superlayer else { return }
                let cn = NSStringFromClass(type(of: w))
                if cn.hasPrefix("UIText") || cn.hasPrefix("UIRemote") || cn.hasPrefix("_") { return }
                let f = UITextField()
                f.isSecureTextEntry = true
                f.isUserInteractionEnabled = false
                f.tag = 0x51C
                w.addSubview(f)
                f.layoutIfNeeded()
                guard let box = f.subviews.first(where: { NSStringFromClass(type(of: $0)).contains("CanvasView") })?.layer ?? f.layer.sublayers?.first else { f.removeFromSuperview(); return }
                sup.addSublayer(f.layer)
                box.addSublayer(w.layer)
            }
            for n in [UIWindow.didBecomeKeyNotification, UIWindow.didBecomeVisibleNotification] {
                nc.addObserver(forName: n, object: nil, queue: .main) { secureWin($0.object as? UIWindow) }
            }
            nc.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main) { _ in UIApplication.shared.windows.forEach { secureWin($0) } }
            DispatchQueue.main.async { UIApplication.shared.windows.forEach { secureWin($0) } }
        }
        if ${BLUR} {
            nc.addObserver(forName: UIApplication.willResignActiveNotification, object: nil, queue: .main) { _ in
                for w in UIApplication.shared.windows where w.viewWithTag(0x51B) == nil {
                    let v = UIVisualEffectView(effect: UIBlurEffect(style: .regular))
                    v.frame = w.bounds
                    v.tag = 0x51B
                    v.autoresizingMask = [.flexibleWidth, .flexibleHeight]
                    w.addSubview(v)
                }
            }
            nc.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main) { _ in
                for w in UIApplication.shared.windows { w.viewWithTag(0x51B)?.removeFromSuperview() }
            }
        }
        #endif
    }

    /// fishhook：本模块导入表里的函数地址 ≠ 系统真实地址；方法交换：网络关键方法的实现必须在系统框架里；代理 / VPN
    fileprivate static func hooks() {
        typealias SysctlF = @convention(c) (UnsafeMutablePointer<Int32>?, u_int, UnsafeMutableRawPointer?, UnsafeMutablePointer<Int>?, UnsafeMutableRawPointer?, Int) -> Int32
        typealias GetenvF = @convention(c) (UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>?
        let got: [(UnsafeRawPointer, String)] = [(unsafeBitCast(sysctl as SysctlF, to: UnsafeRawPointer.self), "sysctl"), (unsafeBitCast(getenv as GetenvF, to: UnsafeRawPointer.self), "getenv")]
        for (p, n) in got {
            if let real = dlsym(UnsafeMutableRawPointer(bitPattern: -2), n), UnsafeRawPointer(real) != p { hit(6, n); break }
        }
        if let cls = NSClassFromString("NSURLSession") {
            let sels = [NSSelectorFromString("dataTaskWithRequest:completionHandler:"), NSSelectorFromString("dataTaskWithURL:completionHandler:")]
            for sel in sels {
                guard let m = class_getInstanceMethod(cls, sel) else { continue }
                var info = Dl_info()
                if dladdr(unsafeBitCast(method_getImplementation(m), to: UnsafeRawPointer.self), &info) != 0, let f = info.dli_fname {
                    let img = (String(cString: f) as NSString).lastPathComponent
                    if img != "CFNetwork" && img != "Foundation" && !img.hasPrefix("libsystem") { hit(7, img); break }
                }
            }
        }
        typealias ProxyF = @convention(c) () -> Unmanaged<CFDictionary>?
        if let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "CFNetworkCopySystemProxySettings"),
           let d = unsafeBitCast(sym, to: ProxyF.self)()?.takeRetainedValue() as? [String: Any] {
            if let h = d["HTTPProxy"] as? String, !h.isEmpty { hit(8, "http-proxy") }
            else if let h = d["HTTPSProxy"] as? String, !h.isEmpty { hit(8, "http-proxy") }
            if let scoped = d["__SCOPED__"] as? [String: Any] {
                for k in scoped.keys where k.hasPrefix("tap") || k.hasPrefix("tun") || k.hasPrefix("ppp") || k.hasPrefix("ipsec") { hit(8, k); break }
            }
        }
    }

    fileprivate static func msg(_ kind: String, _ code: Int) -> String {
        let zh = (Locale.preferredLanguages.first ?? "zh").hasPrefix("zh")
        let t: String
        if zh { t = kind == "block" ? ${q(m.zh.block)} : kind == "title" ? ${q(m.zh.title)} : ${q(m.zh.warn)} }
        else { t = kind == "block" ? ${q(m.en.block)} : kind == "title" ? ${q(m.en.title)} : ${q(m.en.warn)} }
        return t.replacingOccurrences(of: "{code}", with: String(format: "I%02d", code))
    }

    fileprivate static func alert(_ code: Int, quit: Bool) {
        DispatchQueue.main.async {
            #if canImport(UIKit)
            var vc: UIViewController?
            if #available(iOS 13.0, *) {
                vc = UIApplication.shared.connectedScenes.compactMap { ($0 as? UIWindowScene)?.windows.first { $0.isKeyWindow } }.first?.rootViewController
            } else {
                vc = UIApplication.shared.keyWindow?.rootViewController
            }
            while let p = vc?.presentedViewController { vc = p }
            guard let host = vc else { if quit { exit(77) }; return }
            let ac = UIAlertController(title: msg("title", code), message: msg(quit ? "block" : "warn", code), preferredStyle: .alert)
            ac.addAction(UIAlertAction(title: "OK", style: .default) { _ in if quit { exit(77) } })
            host.present(ac, animated: true)
            #elseif canImport(AppKit)
            let al = NSAlert()
            al.messageText = msg("title", code)
            al.informativeText = msg(quit ? "block" : "warn", code)
            NSApp.activate(ignoringOtherApps: true)
            al.runModal()
            if quit { exit(77) }
            #endif
        }
        if quit { DispatchQueue.global().asyncAfter(deadline: .now() + 60) { exit(77) } }
    }

    fileprivate static func hit(_ det: Int, _ detail: String) {
        let act = acts[det]
        if act == 0 { return }
        state.lock.lock()
        let first = state.fired.insert("\\(det)|\\(detail)").inserted
        state.lock.unlock()
        if act == 5 { exit(77) }
        if act == 4 { alert(det, quit: true) } else if act == 3 && first { alert(det, quit: false) }
    }

    /// 虚拟定位（BK-060 / F7）：接管 -[CLLocation coordinate]（任何接口拿到的位置读坐标时都先检查：代理回调、manager.location、
    /// iOS 17 CLLocationUpdate、MapKit…）+ CLLocationManager.setDelegate:；判断：iOS 15+ 来源字段、瞬移、虚拟定位插件特征
    fileprivate static let noSim = ${extra.testNoSim ? 'true' : 'false'} // 只用于测试：跳过系统来源字段
    #if canImport(CoreLocation)
    fileprivate static var coordImp: (@convention(c) (AnyObject, Selector) -> CLLocationCoordinate2D)?
    #endif
    fileprivate static func location() {
        #if canImport(CoreLocation)
        let cs = NSSelectorFromString("coordinate")
        if let lc = NSClassFromString("CLLocation"), let cm = class_getInstanceMethod(lc, cs) {
            typealias Get = @convention(c) (AnyObject, Selector) -> CLLocationCoordinate2D
            let orig = unsafeBitCast(method_getImplementation(cm), to: Get.self)
            coordImp = orig
            let blk: @convention(block) (AnyObject) -> CLLocationCoordinate2D = { me in
                let c = orig(me, cs)
                checkLocation(me, c.latitude, c.longitude)
                return c
            }
            method_setImplementation(cm, imp_implementationWithBlock(blk))
        }
        #endif
        let s = NSSelectorFromString("setDelegate:")
        guard let c = NSClassFromString("CLLocationManager"), let m = class_getInstanceMethod(c, s) else { return }
        typealias SetD = @convention(c) (AnyObject, Selector, AnyObject?) -> Void
        let orig = unsafeBitCast(method_getImplementation(m), to: SetD.self)
        let blk: @convention(block) (AnyObject, AnyObject?) -> Void = { me, d in
            if let d = d { wrapLocation(d) }
            orig(me, s, d)
        }
        method_setImplementation(m, imp_implementationWithBlock(blk))
    }

    fileprivate static func locationPlugins() {
        let names = ["locationfaker", "locsim", "relocate", "locationhandle", "fakelocation", "fakegps", "gpsfaker", "anygo", "locationchanger", "locationspoofer", "locationsimulator", "gpscheat"]
        for i in 0..<_dyld_image_count() {
            guard let p = _dyld_get_image_name(i) else { continue }
            let base = (String(cString: p) as NSString).lastPathComponent.lowercased()
            if let n = names.first(where: { base.hasPrefix($0) }) { hit(11, "plugin:" + n); return }
        }
        let files = ["/Library/MobileSubstrate/DynamicLibraries/LocationFaker.dylib", "/Library/MobileSubstrate/DynamicLibraries/Relocate.dylib", "/Library/MobileSubstrate/DynamicLibraries/LocSim.dylib",
                     "/Library/MobileSubstrate/DynamicLibraries/LocationHandle.dylib", "/var/jb/Library/MobileSubstrate/DynamicLibraries/LocationFaker.dylib", "/var/jb/Library/MobileSubstrate/DynamicLibraries/Relocate.dylib",
                     "/var/jb/Library/MobileSubstrate/DynamicLibraries/LocSim.dylib", "/Applications/LocationFaker.app", "/Applications/Relocate.app", "/Applications/LocSim.app"]
        for f in files where access(f, F_OK) == 0 { hit(11, "plugin:" + (f as NSString).lastPathComponent); return }
    }

    fileprivate static func checkLocation(_ l: AnyObject, _ lat: Double, _ lon: Double) {
        state.locLock.lock()
        defer { state.locLock.unlock() }
        let t0 = (l.value(forKey: "timestamp") as? Date)?.timeIntervalSince1970 ?? 0
        if let k = state.lastKey, k.0 == t0, k.1 == lat, k.2 == lon { return }
        state.lastKey = (t0, lat, lon)
        if !state.plugScanned { state.plugScanned = true; locationPlugins() }
        if !noSim, l.responds(to: NSSelectorFromString("sourceInformation")), let info = l.value(forKey: "sourceInformation") as AnyObject?,
           info.responds(to: NSSelectorFromString("isSimulatedBySoftware")), (info.value(forKey: "isSimulatedBySoftware") as? Bool) == true { hit(11, "simulated"); return }
        guard let acc = (l.value(forKey: "horizontalAccuracy") as? NSNumber)?.doubleValue, let t = (l.value(forKey: "timestamp") as? Date)?.timeIntervalSince1970,
              acc >= 0, acc <= 200, abs(lat) <= 90 else { return }
        if let p = state.last, t > p.t {
            let r = Double.pi / 180, dlat = (lat - p.lat) * r, dlon = (lon - p.lon) * r
            let h = sin(dlat / 2) * sin(dlat / 2) + cos(lat * r) * cos(p.lat * r) * sin(dlon / 2) * sin(dlon / 2)
            let dist = 6371000.0 * 2 * atan2(sqrt(h), sqrt(1 - h)) - acc - p.acc, dt = t - p.t
            if dist > 5000 && dist / dt > 340 { hit(11, "teleport:\(Int(dist / 1000))km/\(Int(dt))s") }
        }
        state.last = (lat, lon, t, acc)
    }

    fileprivate static func wrapLocation(_ d: AnyObject) {
        let s = NSSelectorFromString("locationManager:didUpdateLocations:")
        guard let cls = object_getClass(d), let m = class_getInstanceMethod(cls, s) else { return }
        let key = UnsafeMutableRawPointer(m)
        state.lock.lock()
        let fresh = state.wrapped.insert(key).inserted
        state.lock.unlock()
        if !fresh { return }
        typealias Upd = @convention(c) (AnyObject, Selector, AnyObject, NSArray) -> Void
        let orig = unsafeBitCast(method_getImplementation(m), to: Upd.self)
        let blk: @convention(block) (AnyObject, AnyObject, NSArray) -> Void = { me, mgr, locs in
            #if canImport(CoreLocation)
            if let imp = coordImp {
                let cs = NSSelectorFromString("coordinate")
                for l in locs { let o = l as AnyObject; let c = imp(o, cs); checkLocation(o, c.latitude, c.longitude) }
            }
            #endif
            orig(me, s, mgr, locs)
        }
        method_setImplementation(m, imp_implementationWithBlock(blk))
    }

    /// 变速器（GM-092，speedHack）：应用层时钟与 Mach 内核时钟服务同类比走速（说明同 ObjC 版）
    fileprivate static var spPrev: [Double] = []
    fileprivate static var spBad = 0
    fileprivate static func mclk(_ which: clock_id_t) -> Double {
        var c: clock_serv_t = 0
        var t = mach_timespec_t()
        guard host_get_clock_service(mach_host_self(), which, &c) == KERN_SUCCESS else { return -1 }
        defer { mach_port_deallocate(mach_task_self_, c) }
        return clock_get_time(c, &t) == KERN_SUCCESS ? Double(t.tv_sec) + Double(t.tv_nsec) / 1e9 : -1
    }
    fileprivate static func speed() {
        var tb = mach_timebase_info_data_t()
        mach_timebase_info(&tb)
        var tv = timeval()
        gettimeofday(&tv, nil)
        let now = [Double(mach_absolute_time()) * Double(tb.numer) / Double(tb.denom) / 1e9, Double(clock_gettime_nsec_np(CLOCK_UPTIME_RAW)) / 1e9,
                   Double(tv.tv_sec) + Double(tv.tv_usec) / 1e6, mclk(0 /* SYSTEM_CLOCK */), mclk(1 /* CALENDAR_CLOCK */)]
        if now[3] < 0 || now[4] < 0 { return }
        if spPrev.isEmpty { spPrev = now; return }
        let ds = now[3] - spPrev[3], dc = now[4] - spPrev[4]
        if ds < 2 { return }
        let r = [(now[0] - spPrev[0]) / ds, (now[1] - spPrev[1]) / ds, dc > 1 ? (now[2] - spPrev[2]) / dc : 1]
        let names = ["mach_absolute_time", "clock_gettime", "gettimeofday"]
        spPrev = now
        guard let i = r.firstIndex(where: { abs($0 - 1) > 0.08 }) else { spBad = 0; return }
        spBad += 1
        if spBad >= 2 { hit(15, names[i] + ":x" + String(format: "%.2f", r[i])) }
    }

    fileprivate static func checks() {
        speed()
        var info = kinfo_proc()
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        var size = MemoryLayout<kinfo_proc>.stride
        if sysctl(&mib, 4, &info, &size, nil, 0) == 0 && (info.kp_proc.p_flag & P_TRACED) != 0 { hit(0, "traced") }
        let bad: [String] = [${INJECT_LIBS.map(q).join(', ')}]
        for i in 0..<_dyld_image_count() {
            guard let c = _dyld_get_image_name(i) else { continue }
            let n = (String(cString: c) as NSString).lastPathComponent.lowercased()
            if bad.contains(where: { n.contains($0) }) { hit(1, n); break }
            if [${LOC_LIBS.map(q).join(', ')}].contains(where: { n.contains($0) }) { hit(11, n); break }
            if [${MEM_LIBS.map(q).join(', ')}].contains(where: { n.contains($0) }) { hit(14, n); break }
        }
        if getenv("DYLD_INSERT_LIBRARIES") != nil { hit(1, "env") }
        // 内存修改器文件（只判断是否存在；模拟器上这些路径不存在，不会误报）
        for p in [${[...MEM_FILES, ...(extra.testMemFiles || [])].map(q).join(', ')}] where access(p, F_OK) == 0 { hit(14, "file:" + (p as NSString).lastPathComponent); break }
        #if os(iOS) && !targetEnvironment(simulator)
        let paths: [String] = [${JB_PATHS.map(q).join(', ')}]
        for p in paths where FileManager.default.fileExists(atPath: p) { hit(2, p); break }
        let probe = "/private/" + UUID().uuidString
        if (try? "x".write(toFile: probe, atomically: false, encoding: .utf8)) != nil { try? FileManager.default.removeItem(atPath: probe); hit(2, "sandbox") }
        #endif
    }

    fileprivate static func frida() {
        for port in [27042, 27043] {
            let s = socket(AF_INET, SOCK_STREAM, 0)
            if s < 0 { continue }
            var a = sockaddr_in()
            a.sin_family = sa_family_t(AF_INET)
            a.sin_port = in_port_t(UInt16(port).bigEndian)
            a.sin_addr.s_addr = inet_addr("127.0.0.1")
            var tv = timeval(tv_sec: 0, tv_usec: 300000)
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            let r = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
            if r == 0 { hit(3, String(port)) }
            close(s)
        }
    }

    fileprivate static func resign() {
        let want = ${q(team)}
        // 分发方式（GM-101）：声明为 App Store 分发时出现 embedded.mobileprovision 即为企业签 / 开发签 / Ad Hoc 重新分发
        if ${policy.ios?.distribution === 'appstore' ? 'true' : 'false'}, let p = Bundle.main.path(forResource: "embedded", ofType: "mobileprovision"), let d = FileManager.default.contents(atPath: p) {
            let ps = String(data: d, encoding: .isoLatin1) ?? ""
            let kind = ps.contains("<key>ProvisionsAllDevices</key>") ? "enterprise" : ps.range(of: "<key>get-task-allow</key>\\\\s*<true/>", options: .regularExpression) != nil ? "development" : ps.contains("<key>ProvisionedDevices</key>") ? "adhoc" : "provisioned"
            hit(4, "dist:" + kind)
        }
        guard !want.isEmpty, let p = Bundle.main.path(forResource: "embedded", ofType: "mobileprovision"), let d = FileManager.default.contents(atPath: p),
              let s = String(data: d, encoding: .isoLatin1), let r = s.range(of: "<key>TeamIdentifier</key>") else { return }
        let rest = s[r.upperBound...]
        guard let a = rest.range(of: "<string>"), let b = rest.range(of: "</string>") else { return }
        let team = String(rest[a.upperBound..<b.lowerBound])
        if team != want { hit(4, team) }
    }
}
`
  }
}
