#import "OcHelper.h"
@implementation OcHelper
+ (NSString *)greet:(NSString *)n { return [NSString stringWithFormat:@"hi-%@-%lu", n, (unsigned long)n.length * 7]; }
@end
