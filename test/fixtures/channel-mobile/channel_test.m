// 通信加密组件（iOS / macOS，Objective-C）测试程序：channel_test <服务端公钥Base64> <服务器地址> <明文>，流程同 ChannelTest.java
#import <Foundation/Foundation.h>
#import "SLBChannel.h"
static NSString *post(NSString *url, NSString *body) {
  NSMutableURLRequest *q = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
  q.HTTPMethod = @"POST";
  q.HTTPBody = [body dataUsingEncoding:NSUTF8StringEncoding];
  [q setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
  __block NSString *out = @"";
  dispatch_semaphore_t sem = dispatch_semaphore_create(0);
  [[NSURLSession.sharedSession dataTaskWithRequest:q completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
    if (d) out = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
    dispatch_semaphore_signal(sem);
  }] resume];
  dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
  return out;
}
int main(int argc, char **argv) {
  @autoreleasepool {
    if (argc < 4) return 2;
    SLBChannel *ch = [[SLBChannel alloc] initWithServerKey:@(argv[1])];
    if (!ch) { printf("BADKEY\n"); return 1; }
    NSString *base = @(argv[2]), *text = @(argv[3]);
    NSError *err = nil;
    SLBChannelSealed *s = [ch seal:@"/api/pay" plaintext:text error:&err];
    NSString *reply = [ch open:s response:post([base stringByAppendingString:@"/api/pay"], s.envelope) error:&err];
    printf("REPLY %s\n", reply ? reply.UTF8String : err.localizedDescription.UTF8String);
    printf("SPARE %s\n", [ch seal:@"/api/pay" plaintext:text error:&err].envelope.UTF8String);  // 没发送过的报文（测试改密文用）
    SLBChannelSealed *s2 = [ch seal:@"/api/tamper" plaintext:text error:&err];
    NSString *r2 = [ch open:s2 response:post([base stringByAppendingString:@"/api/tamper"], s2.envelope) error:&err];
    printf("%s\n", r2 ? "TAMPER-ACCEPTED" : "TAMPER-REJECTED");
    printf("BADKEY-CHECK %s\n", [[SLBChannel alloc] initWithServerKey:@"AAAA"] ? "accepted" : "rejected");
  }
  return 0;
}
