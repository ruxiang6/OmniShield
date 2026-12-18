// 完整性令牌样本（iOS）：后台线程取请求头，向「业务后台」发三次请求（正常 / 原样重放 / 同一签名改请求体），把后台判定打进系统日志
#import <UIKit/UIKit.h>
#import "SLBIntegrityClient.h"

static NSString *post(NSDictionary *h, NSData *body) {
    NSMutableURLRequest *r = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"http://127.0.0.1:18932/api/transfer?from=ios"]];
    r.HTTPMethod = @"POST";
    r.HTTPBody = body;
    [r setValue:@"application/json" forHTTPHeaderField:@"content-type"];
    [h enumerateKeysAndObjectsUsingBlock:^(NSString *k, NSString *v, BOOL *stop) { [r setValue:v forHTTPHeaderField:k]; }];
    __block NSString *out = @"ERR";
    dispatch_semaphore_t s = dispatch_semaphore_create(0);
    [[[NSURLSession sharedSession] dataTaskWithRequest:r completionHandler:^(NSData *d, NSURLResponse *rs, NSError *e) {
        out = [NSString stringWithFormat:@"%ld:%@", (long)((NSHTTPURLResponse *)rs).statusCode, d ? [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] : e.localizedDescription];
        dispatch_semaphore_signal(s);
    }] resume];
    dispatch_semaphore_wait(s, dispatch_time(DISPATCH_TIME_NOW, 8 * NSEC_PER_SEC));
    return out;
}

@interface AppDelegate : UIResponder <UIApplicationDelegate>
@property (strong, nonatomic) UIWindow *window;
@end
@implementation AppDelegate
- (BOOL)application:(UIApplication *)app didFinishLaunchingWithOptions:(NSDictionary *)o {
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.rootViewController = [UIViewController new];
    [self.window makeKeyAndVisible];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSURL *u = [NSURL URLWithString:@"http://127.0.0.1:18932/api/transfer?from=ios"];
        NSData *body = [@"{\"to\":\"6222-0001\",\"amount\":8800}" dataUsingEncoding:NSUTF8StringEncoding];
        NSDictionary *h = SLBIntegrityHeaders(@"POST", u, body);
        for (int i = 0; i < 20 && !h.count && SLBIntegrityAvailable(); i++) {
            [NSThread sleepForTimeInterval:1];
            h = SLBIntegrityHeaders(@"POST", u, body);
        }
        NSString *r1 = post(h, body), *r2 = post(h, body), *r3 = post(h, [@"{\"to\":\"6222-9999\",\"amount\":880000}" dataUsingEncoding:NSUTF8StringEncoding]);
        NSLog(@"TOKENDEMO available=%d headers=%lu first=%@ replay=%@ tamper=%@", SLBIntegrityAvailable(), (unsigned long)h.count, r1, r2, r3);
    });
    return YES;
}
@end
int main(int argc, char *argv[]) {
    @autoreleasepool { return UIApplicationMain(argc, argv, nil, NSStringFromClass(AppDelegate.class)); }
}
