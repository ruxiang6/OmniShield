// 模块签名校验测试 App：按 cases.txt（每行：用例名 模块文件 清单文件）依次校验，输出「CASE 名 结果码」（0 = 通过）
#import <UIKit/UIKit.h>
#import "SLBModuleVerifier.h"
int main(int argc, char *argv[]) {
  @autoreleasepool {
    NSString *dir = NSBundle.mainBundle.resourcePath;
    NSString *cases = [NSString stringWithContentsOfFile:[dir stringByAppendingPathComponent:@"cases.txt"] encoding:NSUTF8StringEncoding error:nil];
    for (NSString *line in [cases componentsSeparatedByString:@"\n"]) {
      NSArray *c = [line componentsSeparatedByString:@" "];
      if (c.count != 3) continue;
      NSString *man = [NSString stringWithContentsOfFile:[dir stringByAppendingPathComponent:c[2]] encoding:NSUTF8StringEncoding error:nil] ?: @"";
      NSError *e = nil;
      NSData *d = [SLBModuleVerifier loadVerifiedModuleAtPath:[dir stringByAppendingPathComponent:c[1]] manifest:man error:&e];
      printf("CASE %s %ld\n", [c[0] UTF8String], d ? 0L : (long)e.code);
    }
    printf("ACCEPTED %lld\n", [SLBModuleVerifier acceptedVersionForModule:@"patch"]);
    printf("DONE\n");
    fflush(stdout);
  }
  return 0;
}
