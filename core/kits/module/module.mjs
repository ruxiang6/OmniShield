// 动态模块（热更新）签名校验（BK-076，JR/T 0092 6.3 e)）：服务端用私钥给更新模块签名，客户端用内置公钥校验后再加载。
//   签名：ECDSA P-256 + SHA-256（DER），签名对象 = 载荷原始字节
//   清单（一行文本，随模块下发）：base64(载荷) "." base64(签名)
//   载荷：
//     SLBMOD1
//     name=模块名（字母数字 . _ -）
//     version=整数版本号（防回滚：客户端只接受 ≥ 已接受过的最高版本）
//     sha256=模块文件 SHA-256（小写十六进制）
//     size=字节数
//     bundle=绑定的应用包名（* = 不绑定）
//     issued=签发时间（Unix 秒）
//     expires=过期时间（Unix 秒，0 = 不过期）
//   客户端（iOS SLBModuleVerifier / 安卓 com.slbshield.mod.ModuleVerifier）：签名 → 哈希 / 大小 → 包名 → 有效期 → 防回滚，全部通过才返回模块内容
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'crypto'
import { readFileSync } from 'fs'

const NAME_RE = /^[A-Za-z0-9._-]{1,64}$/

/** 生成签名密钥（或读入已有私钥）：返回 { privPem, spki（DER）, raw（X9.63 未压缩 65 字节） } */
export function moduleKeys(existingPem) {
  let priv
  if (existingPem) priv = createPrivateKey(existingPem)
  else priv = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey
  if (priv.asymmetricKeyDetails?.namedCurve !== 'prime256v1') throw new Error('模块签名私钥必须是 ECDSA P-256')
  const pub = createPublicKey(priv)
  const spki = pub.export({ format: 'der', type: 'spki' })
  return { privPem: priv.export({ format: 'pem', type: 'pkcs8' }).toString(), spki, raw: spki.subarray(spki.length - 65) }
}

export function payloadOf(fields) {
  return Buffer.from(['SLBMOD1', ...['name', 'version', 'sha256', 'size', 'bundle', 'issued', 'expires'].map((k) => `${k}=${fields[k]}`)].join('\n') + '\n')
}

/** 给模块签名：buf = 模块内容，返回清单文本 */
export function signModule(buf, privPem, { name, version, bundle = '*', expiresDays = 0, now = Math.floor(Date.now() / 1000) }) {
  if (!NAME_RE.test(String(name || ''))) throw new Error('模块名只能用字母、数字、. _ -（1–64 个字符）')
  if (!Number.isSafeInteger(Number(version)) || Number(version) < 0) throw new Error('版本号必须是非负整数')
  if (!/^(\*|[A-Za-z0-9._-]{1,255})$/.test(bundle)) throw new Error('包名格式不对')
  const fields = { name, version: Number(version), sha256: createHash('sha256').update(buf).digest('hex'), size: buf.length, bundle, issued: now, expires: expiresDays ? now + Math.round(expiresDays * 86400) : 0 }
  const payload = payloadOf(fields)
  const sig = sign('sha256', payload, createPrivateKey(privPem))
  return payload.toString('base64') + '.' + sig.toString('base64') + '\n'
}

/** 服务端 / 测试用校验（与客户端同一套规则；state = { 模块名: 已接受的最高版本 }） */
export function verifyModule(buf, manifest, spki, { bundle, now = Math.floor(Date.now() / 1000), state = {} } = {}) {
  const [p64, s64] = String(manifest).trim().split('.')
  if (!p64 || !s64) return { ok: false, reason: 'format' }
  const payload = Buffer.from(p64, 'base64')
  const pub = createPublicKey({ key: spki, format: 'der', type: 'spki' })
  if (!verify('sha256', payload, pub, Buffer.from(s64, 'base64'))) return { ok: false, reason: 'signature' }
  const lines = payload.toString('utf8').split('\n')
  if (lines[0] !== 'SLBMOD1') return { ok: false, reason: 'format' }
  const f = Object.fromEntries(lines.slice(1).filter(Boolean).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]))
  if (Number(f.size) !== buf.length || createHash('sha256').update(buf).digest('hex') !== f.sha256) return { ok: false, reason: 'hash' }
  if (f.bundle !== '*' && f.bundle !== bundle) return { ok: false, reason: 'bundle' }
  if (Number(f.expires) && now > Number(f.expires)) return { ok: false, reason: 'expired' }
  if (Number(f.version) < (state[f.name] ?? -1)) return { ok: false, reason: 'rollback' }
  state[f.name] = Math.max(state[f.name] ?? -1, Number(f.version))
  return { ok: true, name: f.name, version: Number(f.version) }
}

const hexArr = (b) => [...b].map((x) => '0x' + x.toString(16).padStart(2, '0')).join(', ')

/** iOS：SLBModuleVerifier.h / .m（公钥编进源码） */
export function iosSources(raw) {
  const h = `// SLBModuleVerifier：动态模块（热更新）签名校验（BK-076）。服务端用 shield sign-module 签名，清单随模块下发。
// 用法：
//   NSError *e = nil;
//   NSData *js = [SLBModuleVerifier loadVerifiedModuleAtPath:path manifest:manifestText error:&e];
//   if (!js) { /* 拒绝加载：e.code 见 SLBModuleError */ }
//   // 只使用返回的 js（已校验的同一份字节），不要再从磁盘重新读取
#import <Foundation/Foundation.h>

typedef NS_ENUM(NSInteger, SLBModuleError) {
  SLBModuleErrorFormat = 1,    // 清单格式错误
  SLBModuleErrorSignature = 2, // 签名不对（不是本应用的签名私钥签的，或清单被改）
  SLBModuleErrorHash = 3,      // 模块内容与清单不符（被篡改 / 替换）
  SLBModuleErrorBundle = 4,    // 绑定的包名不是本应用
  SLBModuleErrorExpired = 5,   // 已过期
  SLBModuleErrorRollback = 6,  // 版本低于已接受过的版本（回滚攻击）
  SLBModuleErrorIO = 7         // 读文件失败
};

FOUNDATION_EXPORT NSErrorDomain _Nonnull const SLBModuleErrorDomain;

@interface SLBModuleVerifier : NSObject
/// 读入模块、校验通过后返回内容（同一份字节，避免校验后被替换）；失败返回 nil
+ (nullable NSData *)loadVerifiedModuleAtPath:(nonnull NSString *)path manifest:(nonnull NSString *)manifest error:(NSError *_Nullable *_Nullable)error;
/// 校验内存中的模块内容
+ (BOOL)verifyModuleData:(nonnull NSData *)data manifest:(nonnull NSString *)manifest error:(NSError *_Nullable *_Nullable)error;
/// 已接受过的最高版本（-1 = 没有）
+ (long long)acceptedVersionForModule:(nonnull NSString *)name;
@end
`
  const m = `// SLBModuleVerifier 实现：ECDSA P-256 / SHA-256 验签（Security.framework），防回滚版本存钥匙串（仅本机、首次解锁后可用）
#import "SLBModuleVerifier.h"
#import <Security/Security.h>
#import <CommonCrypto/CommonDigest.h>

NSErrorDomain const SLBModuleErrorDomain = @"SLBModuleErrorDomain";

static const uint8_t kSLBModulePub[65] = {${hexArr(raw)}};
static NSString *const kSLBModuleService = @"com.slbshield.module.version";

static BOOL slb_fail(NSError **e, SLBModuleError c, NSString *msg) {
  if (e) *e = [NSError errorWithDomain:SLBModuleErrorDomain code:c userInfo:@{NSLocalizedDescriptionKey : msg}];
  return NO;
}

@implementation SLBModuleVerifier

+ (NSData *)loadVerifiedModuleAtPath:(NSString *)path manifest:(NSString *)manifest error:(NSError **)error {
  NSData *d = [NSData dataWithContentsOfFile:path options:0 error:nil];
  if (!d) { slb_fail(error, SLBModuleErrorIO, @"读取模块失败"); return nil; }
  return [self verifyModuleData:d manifest:manifest error:error] ? d : nil;
}

+ (long long)acceptedVersionForModule:(NSString *)name {
  NSDictionary *q = @{(__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword, (__bridge id)kSecAttrService : kSLBModuleService,
                      (__bridge id)kSecAttrAccount : name, (__bridge id)kSecReturnData : @YES, (__bridge id)kSecMatchLimit : (__bridge id)kSecMatchLimitOne};
  long long best = -1;
  CFTypeRef r = NULL;
  if (SecItemCopyMatching((__bridge CFDictionaryRef)q, &r) == errSecSuccess && r) {
    NSData *v = (__bridge_transfer NSData *)r;
    best = [[[NSString alloc] initWithData:v encoding:NSUTF8StringEncoding] longLongValue];
  }
  // 钥匙串写不进去（如未签名的模拟器测试包）时版本记在应用私有目录文件里：两处取较大值
  NSString *s = [NSString stringWithContentsOfFile:[self slb_fileFor:name] encoding:NSUTF8StringEncoding error:nil];
  if (s && s.longLongValue > best) best = s.longLongValue;
  return best;
}

+ (NSString *)slb_fileFor:(NSString *)name {
  NSString *dir = [NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES).firstObject stringByAppendingPathComponent:@"slbmod"];
  [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
  return [dir stringByAppendingPathComponent:[name stringByAppendingString:@".ver"]];
}

+ (void)slb_store:(long long)v forModule:(NSString *)name {
  NSData *val = [[NSString stringWithFormat:@"%lld", v] dataUsingEncoding:NSUTF8StringEncoding];
  NSDictionary *q = @{(__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword, (__bridge id)kSecAttrService : kSLBModuleService, (__bridge id)kSecAttrAccount : name};
  OSStatus st = SecItemUpdate((__bridge CFDictionaryRef)q, (__bridge CFDictionaryRef) @{(__bridge id)kSecValueData : val});
  if (st == errSecItemNotFound) {
    NSMutableDictionary *a = [q mutableCopy];
    a[(__bridge id)kSecValueData] = val;
    a[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
    st = SecItemAdd((__bridge CFDictionaryRef)a, NULL);
  }
  if (st != errSecSuccess) [[NSString stringWithFormat:@"%lld", v] writeToFile:[self slb_fileFor:name] atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

+ (BOOL)verifyModuleData:(NSData *)data manifest:(NSString *)manifest error:(NSError **)error {
  NSArray<NSString *> *parts = [[manifest stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] componentsSeparatedByString:@"."];
  if (parts.count != 2) return slb_fail(error, SLBModuleErrorFormat, @"清单格式错误");
  NSData *payload = [[NSData alloc] initWithBase64EncodedString:parts[0] options:0];
  NSData *sig = [[NSData alloc] initWithBase64EncodedString:parts[1] options:0];
  if (!payload || !sig) return slb_fail(error, SLBModuleErrorFormat, @"清单格式错误");
  // 1. 验签
  NSDictionary *attr = @{(__bridge id)kSecAttrKeyType : (__bridge id)kSecAttrKeyTypeECSECPrimeRandom, (__bridge id)kSecAttrKeyClass : (__bridge id)kSecAttrKeyClassPublic, (__bridge id)kSecAttrKeySizeInBits : @256};
  SecKeyRef key = SecKeyCreateWithData((__bridge CFDataRef)[NSData dataWithBytes:kSLBModulePub length:65], (__bridge CFDictionaryRef)attr, NULL);
  if (!key) return slb_fail(error, SLBModuleErrorSignature, @"公钥无效");
  BOOL sigOk = SecKeyVerifySignature(key, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, (__bridge CFDataRef)payload, (__bridge CFDataRef)sig, NULL);
  CFRelease(key);
  if (!sigOk) return slb_fail(error, SLBModuleErrorSignature, @"签名校验失败");
  // 2. 解析载荷
  NSString *text = [[NSString alloc] initWithData:payload encoding:NSUTF8StringEncoding];
  NSArray<NSString *> *lines = [text componentsSeparatedByString:@"\\n"];
  if (lines.count < 8 || ![lines[0] isEqualToString:@"SLBMOD1"]) return slb_fail(error, SLBModuleErrorFormat, @"载荷格式错误");
  NSMutableDictionary<NSString *, NSString *> *f = [NSMutableDictionary dictionary];
  for (NSString *l in lines) {
    NSRange r = [l rangeOfString:@"="];
    if (r.location != NSNotFound) f[[l substringToIndex:r.location]] = [l substringFromIndex:r.location + 1];
  }
  NSString *name = f[@"name"];
  if (!name.length || !f[@"sha256"] || !f[@"version"]) return slb_fail(error, SLBModuleErrorFormat, @"载荷字段缺失");
  // 3. 内容
  if ((unsigned long long)[f[@"size"] longLongValue] != data.length) return slb_fail(error, SLBModuleErrorHash, @"模块大小不符");
  uint8_t dg[CC_SHA256_DIGEST_LENGTH];
  CC_SHA256(data.bytes, (CC_LONG)data.length, dg);
  NSMutableString *hex = [NSMutableString stringWithCapacity:64];
  for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) [hex appendFormat:@"%02x", dg[i]];
  if (![hex isEqualToString:f[@"sha256"]]) return slb_fail(error, SLBModuleErrorHash, @"模块内容与签名不符");
  // 4. 包名
  NSString *bundle = f[@"bundle"];
  if (![bundle isEqualToString:@"*"] && ![bundle isEqualToString:NSBundle.mainBundle.bundleIdentifier ?: @""]) return slb_fail(error, SLBModuleErrorBundle, @"模块不属于本应用");
  // 5. 有效期
  long long exp = [f[@"expires"] longLongValue];
  if (exp && (long long)NSDate.date.timeIntervalSince1970 > exp) return slb_fail(error, SLBModuleErrorExpired, @"模块已过期");
  // 6. 防回滚
  long long ver = [f[@"version"] longLongValue];
  @synchronized(self) {
    long long cur = [self acceptedVersionForModule:name];
    if (ver < cur) return slb_fail(error, SLBModuleErrorRollback, @"模块版本低于已安装版本");
    if (ver > cur) [self slb_store:ver forModule:name];
  }
  return YES;
}

@end
`
  return { h, m }
}

/** 安卓：com/slbshield/mod/ModuleVerifier.java（公钥编进源码；防回滚版本存应用私有目录） */
export function javaSource(spki) {
  return `package com.slbshield.mod;

// 动态模块（热更新）签名校验（BK-076）。服务端用 shield sign-module 签名，清单随模块下发。
// 用法：
//   ModuleVerifier v = new ModuleVerifier(context.getNoBackupFilesDir(), context.getPackageName());
//   byte[] dex = v.loadVerified(file, manifestText);   // 失败抛 ModuleVerifier.Rejected（getCode() 见常量）
//   // 只使用返回的字节（已校验的同一份），例如写入私有目录后立即加载，不要再从下载位置读取
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.charset.Charset;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.HashMap;
import java.util.Map;

public final class ModuleVerifier {
  public static final int FORMAT = 1, SIGNATURE = 2, HASH = 3, BUNDLE = 4, EXPIRED = 5, ROLLBACK = 6, IO = 7;

  public static final class Rejected extends Exception {
    private final int code;
    Rejected(int code, String msg) { super(msg); this.code = code; }
    public int getCode() { return code; }
  }

  private static final byte[] PUB = {${[...spki].map((x) => (x > 127 ? x - 256 : x)).join(', ')}};
  private static final Charset UTF8 = Charset.forName("UTF-8");
  private final File stateDir;
  private final String bundle;

  /** stateDir：保存已接受版本的私有目录（安卓建议 getNoBackupFilesDir()）；bundle：本应用包名 */
  public ModuleVerifier(File stateDir, String bundle) { this.stateDir = stateDir; this.bundle = bundle; }

  public byte[] loadVerified(File f, String manifest) throws Rejected {
    byte[] d;
    try (InputStream in = new FileInputStream(f)) {
      ByteArrayOutputStream o = new ByteArrayOutputStream();
      byte[] b = new byte[65536];
      for (int n; (n = in.read(b)) > 0;) o.write(b, 0, n);
      d = o.toByteArray();
    } catch (Exception e) { throw new Rejected(IO, "读取模块失败"); }
    verify(d, manifest);
    return d;
  }

  public synchronized void verify(byte[] data, String manifest) throws Rejected {
    String[] parts = manifest.trim().split("\\\\.");
    if (parts.length != 2) throw new Rejected(FORMAT, "清单格式错误");
    byte[] payload, sig;
    try { payload = b64(parts[0]); sig = b64(parts[1]); } catch (Exception e) { throw new Rejected(FORMAT, "清单格式错误"); }
    try {
      PublicKey k = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(PUB));
      Signature s = Signature.getInstance("SHA256withECDSA");
      s.initVerify(k);
      s.update(payload);
      if (!s.verify(sig)) throw new Rejected(SIGNATURE, "签名校验失败");
    } catch (Rejected r) { throw r; } catch (Exception e) { throw new Rejected(SIGNATURE, "签名校验失败"); }
    String[] lines = new String(payload, UTF8).split("\\n");
    if (lines.length < 8 || !"SLBMOD1".equals(lines[0])) throw new Rejected(FORMAT, "载荷格式错误");
    Map<String, String> f = new HashMap<>();
    for (String l : lines) { int i = l.indexOf('='); if (i > 0) f.put(l.substring(0, i), l.substring(i + 1)); }
    String name = f.get("name");
    if (name == null || name.isEmpty() || f.get("sha256") == null || f.get("version") == null) throw new Rejected(FORMAT, "载荷字段缺失");
    if (Long.parseLong(f.get("size")) != data.length) throw new Rejected(HASH, "模块大小不符");
    try {
      byte[] dg = MessageDigest.getInstance("SHA-256").digest(data);
      StringBuilder hex = new StringBuilder();
      for (byte x : dg) hex.append(String.format("%02x", x & 255));
      if (!hex.toString().equals(f.get("sha256"))) throw new Rejected(HASH, "模块内容与签名不符");
    } catch (Rejected r) { throw r; } catch (Exception e) { throw new Rejected(HASH, "哈希失败"); }
    String b = f.get("bundle");
    if (!"*".equals(b) && !b.equals(bundle)) throw new Rejected(BUNDLE, "模块不属于本应用");
    long exp = Long.parseLong(f.get("expires"));
    if (exp != 0 && System.currentTimeMillis() / 1000 > exp) throw new Rejected(EXPIRED, "模块已过期");
    long ver = Long.parseLong(f.get("version"));
    long cur = acceptedVersion(name);
    if (ver < cur) throw new Rejected(ROLLBACK, "模块版本低于已安装版本");
    if (ver > cur) store(name, ver);
  }

  /** 已接受过的最高版本（-1 = 没有） */
  public long acceptedVersion(String name) {
    try (InputStream in = new FileInputStream(stateFile(name))) {
      byte[] b = new byte[32];
      int n = in.read(b);
      return n > 0 ? Long.parseLong(new String(b, 0, n, UTF8).trim()) : -1;
    } catch (Exception e) { return -1; }
  }

  private void store(String name, long v) throws Rejected {
    File t = new File(stateDir, stateFile(name).getName() + ".tmp");
    try (FileOutputStream o = new FileOutputStream(t)) { o.write(Long.toString(v).getBytes(UTF8)); o.getFD().sync(); }
    catch (Exception e) { throw new Rejected(IO, "保存版本失败"); }
    if (!t.renameTo(stateFile(name))) throw new Rejected(IO, "保存版本失败");
  }

  private File stateFile(String name) { return new File(stateDir, "slbmod_" + name + ".ver"); }

  private static byte[] b64(String s) {
    final String A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    ByteArrayOutputStream o = new ByteArrayOutputStream();
    int buf = 0, bits = 0;
    for (char c : s.toCharArray()) {
      if (c == '=') break;
      int v = A.indexOf(c);
      if (v < 0) throw new IllegalArgumentException("base64");
      buf = (buf << 6) | v; bits += 6;
      if (bits >= 8) { bits -= 8; o.write((buf >> bits) & 255); }
    }
    return o.toByteArray();
  }
}
`
}

/** 服务端独立签名脚本（只依赖 Node 自带 crypto） */
export const SERVER_SIGN_JS = `// 动态模块签名（BK-076）：node sign-module.mjs <模块文件> <模块名> <版本号> [包名或 *] [有效天数，0 = 不过期]
// 私钥：同目录 module-sign-private.pem（只放签名服务器 / 发布流水线，务必保密）；输出 <模块文件>.slbsig（清单，随模块下发）
import { createHash, createPrivateKey, sign } from 'crypto'
import { readFileSync, writeFileSync } from 'fs'
const [file, name, version, bundle = '*', days = '0'] = process.argv.slice(2)
if (!file || !name || version === undefined) { console.error('用法：node sign-module.mjs <模块文件> <模块名> <版本号> [包名或 *] [有效天数]'); process.exit(2) }
if (!/^[A-Za-z0-9._-]{1,64}$/.test(name) || !/^\\d+$/.test(version)) { console.error('模块名只能用字母数字 . _ -，版本号必须是整数'); process.exit(2) }
const buf = readFileSync(file)
const now = Math.floor(Date.now() / 1000)
const f = { name, version, sha256: createHash('sha256').update(buf).digest('hex'), size: buf.length, bundle, issued: now, expires: Number(days) ? now + Math.round(Number(days) * 86400) : 0 }
const payload = Buffer.from(['SLBMOD1', ...['name', 'version', 'sha256', 'size', 'bundle', 'issued', 'expires'].map((k) => k + '=' + f[k])].join('\\n') + '\\n')
const sig = sign('sha256', payload, createPrivateKey(readFileSync(new URL('./module-sign-private.pem', import.meta.url))))
writeFileSync(file + '.slbsig', payload.toString('base64') + '.' + sig.toString('base64') + '\\n')
console.log('已签名 → ' + file + '.slbsig')
`

export function readKeyFile(p) {
  return readFileSync(p, 'utf8')
}
