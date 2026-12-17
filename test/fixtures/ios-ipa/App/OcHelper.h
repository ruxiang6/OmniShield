#import <Foundation/Foundation.h>
@interface OcHelper : NSObject
+ (NSString *)greet:(NSString *)name;
- (NSInteger)checksumPayment:(NSInteger)amount;
@end
@interface OcHelper (Secure)
- (NSString *)signOrder:(NSString *)order;
@end
