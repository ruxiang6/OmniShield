// SLB-Shield 通信加密组件（iOS / macOS，Objective-C）：请求 / 响应报文加密，配套服务端 server/channel.mjs，与安卓 SlbChannel、鸿蒙 SlbChannel.ets 同一协议。
//   每次请求：一次性 ECC P-256 密钥对与服务端公钥做 ECDH → HKDF-SHA256（盐 = 随机数）派生请求 / 响应密钥 → AES-256-GCM；
//   附加数据（AAD）绑定时间戳、随机数与接口路径：报文被篡改、挪到别的接口、超时或重放都会被服务端拒绝。
//   只用系统框架（Security、CommonCrypto）：iOS 10+ / macOS 10.12+；AES-GCM 在 CommonCrypto 的 AES 分组运算上实现（系统没有公开的 GCM 接口）。
// 用法：
//   SLBChannel *ch = [[SLBChannel alloc] initWithServerKey:SLB_CHANNEL_SERVER_KEY];
//   SLBChannelSealed *s = [ch seal:@"/api/pay" plaintext:json error:&err];   // s.envelope 作为请求体发送（application/json）
//   NSString *reply = [ch open:s response:body error:&err];                  // 解开服务端的加密响应
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface SLBChannelSealed : NSObject
@property (nonatomic, readonly, copy) NSString *envelope;
@end

@interface SLBChannel : NSObject
/// serverKeyBase64：服务端公钥（SPKI DER 的 Base64，shield kit 生成）；无效时返回 nil
- (nullable instancetype)initWithServerKey:(NSString *)serverKeyBase64;
- (nullable SLBChannelSealed *)seal:(NSString *)path plaintext:(NSString *)plaintext error:(NSError **)error;
/// 解开服务端响应 {"i":"…","c":"…"}；被篡改 / 密钥不符时返回 nil
- (nullable NSString *)open:(SLBChannelSealed *)sealed response:(NSString *)response error:(NSError **)error;
@end

NS_ASSUME_NONNULL_END
