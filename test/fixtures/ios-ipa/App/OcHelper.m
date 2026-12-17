#import "OcHelper.h"
@implementation OcHelper
+ (NSString *)greet:(NSString *)name { return [NSString stringWithFormat:@"hi-%@-%lu", name, (unsigned long)name.length * 7]; }
- (NSInteger)checksumPayment:(NSInteger)amount { NSInteger s = 0; for (NSInteger i = 0; i < amount % 97; i++) s = s * 31 + i; return s & 0xffff; }
@end
// 分类方法：去掉符号的包里也要能按「-[类(分类) 方法]」选到
@implementation OcHelper (Secure)
- (NSString *)signOrder:(NSString *)order { return [NSString stringWithFormat:@"%@#%lu", order, (unsigned long)(order.hash % 100000)]; }
@end
