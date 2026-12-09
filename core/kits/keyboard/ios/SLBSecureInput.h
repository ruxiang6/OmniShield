// SLB-Shield 安全键盘（iOS，Objective-C）：自绘键盘作为 inputView（不经过系统 / 第三方输入法），每次弹出随机布局；
// 键盘内容放在安全文本层里（系统截屏 / 录屏 / 投屏时不显示）；对无障碍隐藏；输入按字符加随机掩码保存；取值只能白盒加密。
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

/** 白盒加密（AES / SM4 通用）：返回 nonce(12) ‖ CTR 密文 */
@protocol SLBSealer <NSObject>
- (NSData *)seal:(NSData *)plain;
/** 加密一个 16 字节块（交易签名 CMAC 用） */
- (void)encryptBlock:(const uint8_t *)inBlock out:(uint8_t *)outBlock;
@end

/** 关键交易数据防篡改（E-07）：对交易字段计算白盒 CMAC，返回 ts.nonce.mac（规范串与各端一致，服务端用真实密钥核对） */
@interface SLBTxSign : NSObject
+ (NSString *)canonical:(NSDictionary<NSString *, NSString *> *)fields ts:(long long)ts nonce:(NSString *)nonce challenge:(NSString *)challenge;
+ (NSData *)cmac:(id<SLBSealer>)wb message:(NSData *)msg;
+ (NSString *)sign:(id<SLBSealer>)wb fields:(NSDictionary<NSString *, NSString *> *)fields challenge:(NSString *)challenge;
@end

/** 密钥白盒（AES-128 查表，表里没有密钥；只能加密） */
@interface SLBWhiteBox : NSObject <SLBSealer>
- (nullable instancetype)initWithTables:(NSData *)tables;
/** 返回 nonce(12) ‖ AES-128-CTR 密文 */
- (NSData *)seal:(NSData *)plain;
@end

/** SM4 密钥白盒（国密，查表实现） */
@interface SLBWhiteBoxSM4 : NSObject <SLBSealer>
- (nullable instancetype)initWithTables:(NSData *)tables;
- (NSData *)seal:(NSData *)plain;
@end

typedef NS_ENUM(NSInteger, SLBKeyboardMode) { SLBKeyboardModeFull = 0, SLBKeyboardModeNumber = 1 };

@interface SLBSecureInput : UIControl
@property (nonatomic, copy) NSString *hint;
@property (nonatomic) SLBKeyboardMode mode;
@property (nonatomic) BOOL shuffleLetters;
@property (nonatomic) NSUInteger maxLength;
@property (nonatomic, copy, nullable) void (^onDone)(SLBSecureInput *input);
@property (nonatomic, copy, nullable) void (^onChange)(NSUInteger length);
@property (nonatomic, readonly) NSUInteger length;
- (void)clear;
- (BOOL)sameAs:(SLBSecureInput *)other;
/** base64(nonce(12) ‖ AES-128-CTR(challenge ‖ 0x00 ‖ 输入))；服务端用普通 AES 解密 */
- (NSString *)seal:(id<SLBSealer>)wb challenge:(NSString *)challenge;
#ifdef SLB_KB_TESTING
/** 仅自动化测试（正式包不编译）：当前布局的按键码，按下某个键 */
- (NSArray<NSNumber *> *)slb_testKeys;
- (void)slb_testPress:(int)code;
#endif
@end

NS_ASSUME_NONNULL_END
