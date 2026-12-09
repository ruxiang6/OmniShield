// iOS / macOS 运行时防护代码生成（Objective-C 与 Swift 两版，检测项与处置动作一致）。
// 生成的代码会先合并进宿主文件，再与业务代码一起做字符串加密 / 平坦化，所以防护代码里的字符串（检测特征）同样不以明文出现。
import { randomBytes } from 'crypto'

const ACTIONS = { ignore: 0, log: 1, report: 2, warn: 3, block: 4, exit: 5 }
const DETS = ['debugger', 'injection', 'jailbreak', 'fridaPort', 'resign', 'screenCapture', 'hook', 'swizzle', 'proxy', 'screenshot', 'mirror', 'mockLocation', 'integrity']
// 常见的 iOS 虚拟定位插件（越狱 / 重签注入）
const LOC_LIBS = ['locsim', 'locationfaker', 'fakelocation', 'relocate', 'ispoofer', 'gpsspoof', 'fakegps', 'locationchanger', 'anywhere']
const INJECT_LIBS = ['frida', 'fridagadget', 'gum-js', 'cycript', 'mobilesubstrate', 'substrate', 'substitute', 'libhooker', 'tweakinject', 'ellekit', 'sslkillswitch', 'flexloader', 'revealserver', 'libsparkappl', 'rocketbootstrap', 'shadow.dylib']
const JB_PATHS = ['/Applications/Cydia.app', '/Applications/Sileo.app', '/Applications/Zebra.app', '/Library/MobileSubstrate/MobileSubstrate.dylib', '/bin/bash', '/usr/sbin/sshd', '/etc/apt', '/private/var/lib/apt/', '/var/jb', '/private/preboot/jb', '/var/binpack', '/usr/lib/TweakInject', '/var/lib/cydia', '/private/var/stash']

const acts = (policy) => DETS.map((d) => ACTIONS[policy.ios?.detections?.[d]?.action ?? 'report'] ?? 2)
const msgs = (policy) => policy.runtime.messages

export function objcGuard(policy, buildId, extra = {}) {
  const id = randomBytes(3).toString('hex')
  const BLUR = policy.ios?.backgroundBlur === false ? 0 : 1
  const a = acts(policy)
  const m = msgs(policy)
  const team = policy.ios?.teamId || ''
  const interval = policy.runtime.intervalSeconds || 15
  const q = (s) => JSON.stringify(s)
  return `

/* ── SLB-Shield 运行时防护（自动生成，build ${buildId}） ── */
#import <Foundation/Foundation.h>
#include <sys/sysctl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <mach-o/dyld.h>
#include <dlfcn.h>
#include <unistd.h>
#include <TargetConditionals.h>
#include <objc/runtime.h>
#include <objc/message.h>
#include <mach-o/getsect.h>
#include <crt_externs.h>
#include <CommonCrypto/CommonDigest.h>
#if TARGET_OS_IPHONE
#import <UIKit/UIKit.h>
#else
#import <AppKit/AppKit.h>
#endif

static const int __slbg_acts_${id}[] = {${a.join(',')}};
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
static void __slbg_hit_${id}(int det, NSString *detail) {
  int act = __slbg_acts_${id}[det];
  if (act == 0) return;
  BOOL first;
  @synchronized(__slbg_fired_${id}) {
    NSString *k = [NSString stringWithFormat:@"%d|%@", det, detail];
    first = ![__slbg_fired_${id} containsObject:k];
    [__slbg_fired_${id} addObject:k];
  }
  if (act == 5) exit(77);
  if (act == 4) __slbg_alert_${id}(det, YES);
  else if (act == 3 && first) __slbg_alert_${id}(det, NO);
}
static void __slbg_checks_${id}(void) {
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
    for (NSString *b in @[${LOC_LIBS.map((x) => '@' + q(x)).join(', ')}]) if ([s.lastPathComponent containsString:b]) { __slbg_hit_${id}(11, s.lastPathComponent); break; }
  }
  if (getenv([@"DYLD_INSERT_LIBRARIES" UTF8String])) __slbg_hit_${id}(1, @"env");
#if TARGET_OS_IPHONE && !TARGET_OS_SIMULATOR
  for (NSString *p in @[${JB_PATHS.map((s) => '@' + q(s)).join(', ')}]) {
    struct stat st;
    if (stat(p.UTF8String, &st) == 0) { __slbg_hit_${id}(2, p); break; }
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
  /* 2. 资源文件：逐个比对，并检查有没有多出来的文件 */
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
  if (want.length == 0) return;
  NSString *p = [[NSBundle mainBundle] pathForResource:@"embedded" ofType:@"mobileprovision"];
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
/* 虚拟定位（iOS 15+ CLLocationSourceInformation.isSimulatedBySoftware）：
   接管 CLLocationManager 的 setDelegate:，给业务的 locationManager:didUpdateLocations: 包一层，先检查位置来源再交给业务。免改源码，不用定位的 App 不受影响 */
static NSMutableSet *__slbg_wrapped_${id};
static void __slbg_locs_${id}(NSArray *locs) {
  SEL si = NSSelectorFromString(@"sourceInformation");
  SEL sim = NSSelectorFromString(@"isSimulatedBySoftware");
  for (id l in locs) {
    if (![l respondsToSelector:si]) return;
    id info = ((id (*)(id, SEL))objc_msgSend)(l, si);
    if (info && [info respondsToSelector:sim] && ((BOOL (*)(id, SEL))objc_msgSend)(info, sim)) { __slbg_hit_${id}(11, @"simulated"); return; }
  }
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
  Class c = NSClassFromString(@"CLLocationManager");
  SEL s = NSSelectorFromString(@"setDelegate:");
  Method m = c ? class_getInstanceMethod(c, s) : NULL;
  if (!m) return;
  __slbg_wrapped_${id} = [NSMutableSet set];
  IMP orig = method_getImplementation(m);
  method_setImplementation(m, imp_implementationWithBlock(^(id me, id d) {
    if (d) __slbg_wrap_${id}(d);
    ((void (*)(id, SEL, id))orig)(me, s, d);
  }));
}
__attribute__((constructor)) static void __slbg_boot_${id}(void) {
  __slbg_fired_${id} = [NSMutableSet set];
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
  dispatch_source_set_event_handler(timer, ^{ __slbg_checks_${id}(); __slbg_hooks_${id}(); __slbg_frida_${id}(); });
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

export function swiftGuard(policy, buildId) {
  const id = randomBytes(3).toString('hex')
  const BLUR = policy.ios?.backgroundBlur === false ? 'false' : 'true'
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

fileprivate final class ${name}_State: @unchecked Sendable {
    let lock = NSLock()
    var fired = Set<String>()
    var wrapped = Set<UnsafeMutableRawPointer>()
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

    /// 虚拟定位（iOS 15+ isSimulatedBySoftware）：接管 CLLocationManager.setDelegate:，给业务的定位回调包一层，先检查位置来源
    fileprivate static func location() {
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
            for l in locs {
                let o = l as AnyObject
                guard o.responds(to: NSSelectorFromString("sourceInformation")), let info = o.value(forKey: "sourceInformation") as AnyObject? else { break }
                if info.responds(to: NSSelectorFromString("isSimulatedBySoftware")), (info.value(forKey: "isSimulatedBySoftware") as? Bool) == true { hit(11, "simulated"); break }
            }
            orig(me, s, mgr, locs)
        }
        method_setImplementation(m, imp_implementationWithBlock(blk))
    }

    fileprivate static func checks() {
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
        }
        if getenv("DYLD_INSERT_LIBRARIES") != nil { hit(1, "env") }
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
