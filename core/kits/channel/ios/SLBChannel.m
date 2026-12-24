// SLB-Shield 通信加密组件（iOS / macOS）——说明见 SLBChannel.h
#import "SLBChannel.h"
#import <CommonCrypto/CommonCrypto.h>
#import <Security/Security.h>

// P-256 公钥 SPKI DER 的固定前缀（后接 65 字节未压缩点 04‖X‖Y）
static const uint8_t kSpkiPrefix[26] = {0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00};

static NSError *slbErr(NSString *msg) { return [NSError errorWithDomain:@"SLBChannel" code:1 userInfo:@{NSLocalizedDescriptionKey : msg}]; }

// ── HKDF-SHA256（输出 32 字节）────────────────────────────
static void slbHkdf(const uint8_t *ikm, size_t ikml, const uint8_t *salt, size_t saltl, const char *info, uint8_t out[32]) {
  uint8_t prk[32];
  CCHmac(kCCHmacAlgSHA256, salt, saltl, ikm, ikml, prk);
  CCHmacContext c;
  CCHmacInit(&c, kCCHmacAlgSHA256, prk, 32);
  CCHmacUpdate(&c, info, strlen(info));
  uint8_t one = 1;
  CCHmacUpdate(&c, &one, 1);
  CCHmacFinal(&c, out);
  memset(prk, 0, 32);
}

// ── AES-256-GCM（96 位 IV、128 位标签），分组加密用 CommonCrypto 的 AES-ECB ─────
static void gfMul(uint8_t x[16], const uint8_t h[16]) {
  uint8_t z[16] = {0}, v[16];
  memcpy(v, h, 16);
  for (int i = 0; i < 128; i++) {
    if (x[i >> 3] & (0x80 >> (i & 7))) for (int k = 0; k < 16; k++) z[k] ^= v[k];
    int lsb = v[15] & 1;
    for (int k = 15; k > 0; k--) v[k] = (uint8_t)((v[k] >> 1) | (v[k - 1] << 7));
    v[0] >>= 1;
    if (lsb) v[0] ^= 0xe1;
  }
  memcpy(x, z, 16);
}
static void ghashBlocks(uint8_t x[16], const uint8_t h[16], const uint8_t *d, size_t n) {
  for (size_t i = 0; i < n; i += 16) {
    for (size_t k = 0; k < 16 && i + k < n; k++) x[k] ^= d[i + k];
    gfMul(x, h);
  }
}
/// enc = YES 加密（out = 密文‖标签）；NO 解密（in = 密文‖标签，校验失败返回 NO）
static BOOL slbGcm(BOOL enc, const uint8_t key[32], const uint8_t iv[12], NSData *aad, NSData *in, NSMutableData *out) {
  CCCryptorRef cr = NULL;
  if (CCCryptorCreate(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode, key, 32, NULL, &cr) != kCCSuccess) return NO;
  size_t moved;
  uint8_t h[16] = {0}, j0[16], ctr[16], ks[16], ek0[16];
  CCCryptorUpdate(cr, h, 16, h, 16, &moved);  // H = E(K, 0)
  memcpy(j0, iv, 12);
  j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
  CCCryptorUpdate(cr, j0, 16, ek0, 16, &moved);
  NSUInteger n = enc ? in.length : (in.length >= 16 ? in.length - 16 : 0);
  if (!enc && in.length < 16) { CCCryptorRelease(cr); return NO; }
  const uint8_t *src = in.bytes;
  NSMutableData *body = [NSMutableData dataWithLength:n];
  uint8_t *dst = body.mutableBytes;
  memcpy(ctr, j0, 16);
  for (NSUInteger i = 0; i < n; i += 16) {
    for (int k = 15; k >= 12; k--) if (++ctr[k]) break;  // inc32
    CCCryptorUpdate(cr, ctr, 16, ks, 16, &moved);
    for (NSUInteger k = 0; k < 16 && i + k < n; k++) dst[i + k] = src[i + k] ^ ks[k];
  }
  CCCryptorRelease(cr);
  const uint8_t *ct = enc ? dst : src;
  uint8_t x[16] = {0}, lens[16];
  ghashBlocks(x, h, aad.bytes, aad.length);
  ghashBlocks(x, h, ct, n);
  uint64_t al = (uint64_t)aad.length * 8, cl = (uint64_t)n * 8;
  for (int k = 0; k < 8; k++) { lens[k] = (uint8_t)(al >> (56 - 8 * k)); lens[8 + k] = (uint8_t)(cl >> (56 - 8 * k)); }
  ghashBlocks(x, h, lens, 16);
  for (int k = 0; k < 16; k++) x[k] ^= ek0[k];
  if (enc) {
    [out appendData:body];
    [out appendBytes:x length:16];
    return YES;
  }
  uint8_t d = 0;
  for (int k = 0; k < 16; k++) d |= x[k] ^ src[n + k];
  if (d) return NO;
  [out appendData:body];
  return YES;
}

static NSString *slbHex(const uint8_t *b, size_t n) {
  NSMutableString *s = [NSMutableString stringWithCapacity:n * 2];
  for (size_t i = 0; i < n; i++) [s appendFormat:@"%02x", b[i]];
  return s;
}

@interface SLBChannelSealed ()
@property (nonatomic, readwrite, copy) NSString *envelope;
@property (nonatomic, strong) NSData *respKey;
@end
@implementation SLBChannelSealed
@end

@implementation SLBChannel {
  SecKeyRef _server;
}

- (nullable instancetype)initWithServerKey:(NSString *)serverKeyBase64 {
  if (!(self = [super init])) return nil;
  NSData *der = [[NSData alloc] initWithBase64EncodedString:serverKeyBase64 options:NSDataBase64DecodingIgnoreUnknownCharacters];
  if (der.length != 91 || memcmp(der.bytes, kSpkiPrefix, 26) != 0) return nil;
  NSData *raw = [der subdataWithRange:NSMakeRange(26, 65)];
  NSDictionary *attrs = @{(id)kSecAttrKeyType : (id)kSecAttrKeyTypeECSECPrimeRandom, (id)kSecAttrKeyClass : (id)kSecAttrKeyClassPublic, (id)kSecAttrKeySizeInBits : @256};
  _server = SecKeyCreateWithData((__bridge CFDataRef)raw, (__bridge CFDictionaryRef)attrs, NULL);
  return _server ? self : nil;
}

- (void)dealloc {
  if (_server) CFRelease(_server);
}

- (nullable SLBChannelSealed *)seal:(NSString *)path plaintext:(NSString *)plaintext error:(NSError **)error {
  return [self seal:path plaintext:plaintext time:(long long)([[NSDate date] timeIntervalSince1970] * 1000) error:error];
}

- (nullable SLBChannelSealed *)seal:(NSString *)path plaintext:(NSString *)plaintext time:(long long)t error:(NSError **)error {
  NSDictionary *gen = @{(id)kSecAttrKeyType : (id)kSecAttrKeyTypeECSECPrimeRandom, (id)kSecAttrKeySizeInBits : @256};
  SecKeyRef eph = SecKeyCreateRandomKey((__bridge CFDictionaryRef)gen, NULL);
  if (!eph) { if (error) *error = slbErr(@"生成临时密钥失败"); return nil; }
  SecKeyRef ephPub = SecKeyCopyPublicKey(eph);
  CFDataRef ext = ephPub ? SecKeyCopyExternalRepresentation(ephPub, NULL) : NULL;
  CFDataRef shared = SecKeyCopyKeyExchangeResult(eph, kSecKeyAlgorithmECDHKeyExchangeStandard, _server, (__bridge CFDictionaryRef) @{}, NULL);
  CFRelease(eph);
  if (ephPub) CFRelease(ephPub);
  if (!ext || !shared || CFDataGetLength(ext) != 65) {
    if (ext) CFRelease(ext);
    if (shared) CFRelease(shared);
    if (error) *error = slbErr(@"密钥协商失败");
    return nil;
  }
  NSMutableData *spki = [NSMutableData dataWithBytes:kSpkiPrefix length:26];
  [spki appendData:(__bridge NSData *)ext];
  CFRelease(ext);
  uint8_t nonce[16], iv[12], reqKey[32], respKey[32];
  if (SecRandomCopyBytes(kSecRandomDefault, 16, nonce) != errSecSuccess || SecRandomCopyBytes(kSecRandomDefault, 12, iv) != errSecSuccess) {
    CFRelease(shared);
    if (error) *error = slbErr(@"随机数生成失败");
    return nil;
  }
  slbHkdf(CFDataGetBytePtr(shared), (size_t)CFDataGetLength(shared), nonce, 16, "slb-channel/v1 request", reqKey);
  slbHkdf(CFDataGetBytePtr(shared), (size_t)CFDataGetLength(shared), nonce, 16, "slb-channel/v1 response", respKey);
  CFRelease(shared);
  NSString *n = slbHex(nonce, 16);
  NSData *aad = [[NSString stringWithFormat:@"slb-channel/v1|%lld|%@|%@", t, n, path] dataUsingEncoding:NSUTF8StringEncoding];
  NSMutableData *ct = [NSMutableData data];
  BOOL ok = slbGcm(YES, reqKey, iv, aad, [plaintext dataUsingEncoding:NSUTF8StringEncoding], ct);
  memset(reqKey, 0, 32);
  if (!ok) { if (error) *error = slbErr(@"加密失败"); return nil; }
  NSDictionary *env = @{@"v" : @1, @"k" : [spki base64EncodedStringWithOptions:0], @"t" : @(t), @"n" : n, @"p" : path, @"i" : [[NSData dataWithBytes:iv length:12] base64EncodedStringWithOptions:0], @"c" : [ct base64EncodedStringWithOptions:0]};
  NSData *json = [NSJSONSerialization dataWithJSONObject:env options:0 error:error];
  if (!json) return nil;
  SLBChannelSealed *s = [SLBChannelSealed new];
  s.envelope = [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding];
  s.respKey = [NSData dataWithBytes:respKey length:32];
  memset(respKey, 0, 32);
  return s;
}

- (nullable NSString *)open:(SLBChannelSealed *)sealed response:(NSString *)response error:(NSError **)error {
  NSDictionary *r = [NSJSONSerialization JSONObjectWithData:[response dataUsingEncoding:NSUTF8StringEncoding] options:0 error:NULL];
  NSData *iv = [r isKindOfClass:NSDictionary.class] && [r[@"i"] isKindOfClass:NSString.class] ? [[NSData alloc] initWithBase64EncodedString:r[@"i"] options:0] : nil;
  NSData *ct = [r isKindOfClass:NSDictionary.class] && [r[@"c"] isKindOfClass:NSString.class] ? [[NSData alloc] initWithBase64EncodedString:r[@"c"] options:0] : nil;
  if (iv.length != 12 || !ct) { if (error) *error = slbErr(@"响应不是加密信封"); return nil; }
  NSMutableData *pt = [NSMutableData data];
  if (!slbGcm(NO, sealed.respKey.bytes, iv.bytes, [@"slb-channel/v1|response" dataUsingEncoding:NSUTF8StringEncoding], ct, pt)) {
    if (error) *error = slbErr(@"响应被篡改或密钥不符");
    return nil;
  }
  return [[NSString alloc] initWithData:pt encoding:NSUTF8StringEncoding];
}
@end
