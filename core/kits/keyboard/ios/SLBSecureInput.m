#import "SLBSecureInput.h"
#import <Security/Security.h>
#include "slb_whitebox.h"
#include "slb_whitebox_sm4.h"

@implementation SLBWhiteBox {
  NSData *_t;
}
- (instancetype)initWithTables:(NSData *)tables {
  if (slb_wb_check(tables.bytes, tables.length) != 0) return nil;
  if ((self = [super init])) _t = [tables copy];
  return self;
}
- (NSData *)seal:(NSData *)plain {
  NSMutableData *out = [NSMutableData dataWithLength:12 + plain.length];
  uint8_t *o = out.mutableBytes;
  if (SecRandomCopyBytes(kSecRandomDefault, 12, o) != errSecSuccess) arc4random_buf(o, 12);
  slb_wb_ctr(_t.bytes, o, plain.bytes, o + 12, plain.length);
  return out;
}
- (void)encryptBlock:(const uint8_t *)inBlock out:(uint8_t *)outBlock {
  slb_wb_encrypt_block(_t.bytes, inBlock, outBlock);
}
@end

@implementation SLBWhiteBoxSM4 {
  NSData *_t;
}
- (instancetype)initWithTables:(NSData *)tables {
  if (slb_wb_sm4_check(tables.bytes, tables.length) != 0) return nil;
  if ((self = [super init])) _t = [tables copy];
  return self;
}
- (NSData *)seal:(NSData *)plain {
  NSMutableData *out = [NSMutableData dataWithLength:12 + plain.length];
  uint8_t *o = out.mutableBytes;
  if (SecRandomCopyBytes(kSecRandomDefault, 12, o) != errSecSuccess) arc4random_buf(o, 12);
  slb_wb_sm4_ctr(_t.bytes, o, plain.bytes, o + 12, plain.length);
  return out;
}
- (void)encryptBlock:(const uint8_t *)inBlock out:(uint8_t *)outBlock {
  slb_wb_sm4_encrypt_block(_t.bytes, inBlock, outBlock);
}
@end

static NSString *slb_esc(NSString *s) {
  return [[[s stringByReplacingOccurrencesOfString:@"%" withString:@"%25"] stringByReplacingOccurrencesOfString:@"&" withString:@"%26"] stringByReplacingOccurrencesOfString:@"=" withString:@"%3D"];
}
static void slb_shift(const uint8_t *in, uint8_t *out) {
  int carry = 0;
  for (int i = 15; i >= 0; i--) {
    out[i] = (uint8_t)((in[i] << 1) | carry);
    carry = in[i] >> 7;
  }
  if (in[0] & 0x80) out[15] ^= 0x87;
}

@implementation SLBTxSign
+ (NSString *)canonical:(NSDictionary<NSString *, NSString *> *)fields ts:(long long)ts nonce:(NSString *)nonce challenge:(NSString *)challenge {
  NSMutableString *s = [NSMutableString stringWithString:@"SLBTX1"];
  for (NSString *k in [fields.allKeys sortedArrayUsingSelector:@selector(compare:)]) [s appendFormat:@"&%@=%@", slb_esc(k), slb_esc(fields[k] ?: @"")];
  [s appendFormat:@"&_ts=%lld&_n=%@&_c=%@", ts, nonce, slb_esc(challenge ?: @"")];
  return s;
}
+ (NSData *)cmac:(id<SLBSealer>)wb message:(NSData *)msg {
  uint8_t zero[16] = {0}, l[16], k1[16], k2[16], x[16] = {0}, blk[16];
  [wb encryptBlock:zero out:l];
  slb_shift(l, k1);
  slb_shift(k1, k2);
  const uint8_t *m = msg.bytes;
  NSUInteger len = msg.length, n = MAX(1, (len + 15) / 16);
  BOOL full = len > 0 && len % 16 == 0;
  for (NSUInteger i = 0; i < n; i++) {
    NSUInteger off = i * 16;
    memset(blk, 0, 16);
    if (i == n - 1) {
      NSUInteger rem = len - off;
      if (rem) memcpy(blk, m + off, rem);
      if (full) for (int k = 0; k < 16; k++) blk[k] ^= k1[k];
      else {
        blk[rem] = 0x80;
        for (int k = 0; k < 16; k++) blk[k] ^= k2[k];
      }
    } else memcpy(blk, m + off, 16);
    for (int k = 0; k < 16; k++) blk[k] ^= x[k];
    [wb encryptBlock:blk out:x];
  }
  return [NSData dataWithBytes:x length:16];
}
+ (NSString *)sign:(id<SLBSealer>)wb fields:(NSDictionary<NSString *, NSString *> *)fields challenge:(NSString *)challenge {
  long long ts = (long long)([[NSDate date] timeIntervalSince1970] * 1000);
  uint8_t r[8];
  arc4random_buf(r, 8);
  NSMutableString *nonce = [NSMutableString string];
  for (int i = 0; i < 8; i++) [nonce appendFormat:@"%02x", r[i]];
  NSData *mac = [self cmac:wb message:[[self canonical:fields ts:ts nonce:nonce challenge:challenge] dataUsingEncoding:NSUTF8StringEncoding]];
  NSMutableString *hex = [NSMutableString string];
  const uint8_t *b = mac.bytes;
  for (int i = 0; i < 16; i++) [hex appendFormat:@"%02x", b[i]];
  return [NSString stringWithFormat:@"%lld.%@.%@", ts, nonce, hex];
}
@end

static uint32_t slb_rand(uint32_t n) { return arc4random_uniform(n); }
static NSString *const SLBSymbols = @"!@#$%^&*()-_=+[]{};:'\",.<>/?`~\\|";

@interface SLBKey : NSObject
@property (nonatomic, copy) NSString *label;
@property (nonatomic) int code;  // >0 字符；-1 删除 -2 完成 -3 大小写 -4 符号 -5 字母
@property (nonatomic) CGFloat weight;
@property (nonatomic) CGRect rect;
@end
@implementation SLBKey
+ (instancetype)k:(NSString *)l c:(int)c w:(CGFloat)w {
  SLBKey *k = [SLBKey new];
  k.label = l;
  k.code = c;
  k.weight = w;
  return k;
}
@end

@class SLBSecureInput;
@interface SLBKeyboardView : UIView
@property (nonatomic, weak) SLBSecureInput *owner;
@property (nonatomic) SLBKeyboardMode mode;
@property (nonatomic) BOOL shuffleLetters, upper, symbols;
@property (nonatomic, strong) NSArray<NSArray<SLBKey *> *> *rows;
- (void)reshuffle;
@end

@interface SLBSecureInput ()
- (void)keyboardPressed:(SLBKey *)k;
@end

static void slb_shuffle(NSMutableArray *a) {
  for (NSUInteger i = a.count; i > 1; i--) [a exchangeObjectAtIndex:i - 1 withObjectAtIndex:slb_rand((uint32_t)i)];
}
static NSMutableArray<NSString *> *slb_chars(NSString *s) {
  NSMutableArray *a = [NSMutableArray array];
  for (NSUInteger i = 0; i < s.length; i++) [a addObject:[s substringWithRange:NSMakeRange(i, 1)]];
  return a;
}

@implementation SLBKeyboardView
- (instancetype)initWithFrame:(CGRect)f {
  if ((self = [super initWithFrame:f])) {
    self.backgroundColor = [UIColor colorWithRed:0.82 green:0.84 blue:0.86 alpha:1];
    self.isAccessibilityElement = NO;
    self.accessibilityElementsHidden = YES;
    self.multipleTouchEnabled = NO;
    self.contentMode = UIViewContentModeRedraw;
  }
  return self;
}
- (void)reshuffle {
  NSMutableArray *rows = [NSMutableArray array];
  if (self.mode == SLBKeyboardModeNumber) {
    NSMutableArray *d = slb_chars(@"0123456789");
    slb_shuffle(d);
    for (int r = 0; r < 3; r++) {
      NSMutableArray *row = [NSMutableArray array];
      for (int k = 0; k < 3; k++) [row addObject:[SLBKey k:d[r * 3 + k] c:[d[r * 3 + k] characterAtIndex:0] w:1]];
      [rows addObject:row];
    }
    [rows addObject:@[[SLBKey k:@"删除" c:-1 w:1], [SLBKey k:d[9] c:[d[9] characterAtIndex:0] w:1], [SLBKey k:@"完成" c:-2 w:1]]];
  } else if (self.symbols) {
    NSMutableArray *s = slb_chars(SLBSymbols);
    if (self.shuffleLetters) slb_shuffle(s);
    for (int r = 0; r < 3; r++) {
      NSMutableArray *row = [NSMutableArray array];
      NSUInteger end = r == 2 ? s.count : (NSUInteger)(r * 10 + 10);
      for (NSUInteger k = r * 10; k < end; k++) [row addObject:[SLBKey k:s[k] c:[s[k] characterAtIndex:0] w:1]];
      [rows addObject:row];
    }
    [rows addObject:@[[SLBKey k:@"ABC" c:-5 w:1.5], [SLBKey k:@"删除" c:-1 w:1.5], [SLBKey k:@"完成" c:-2 w:1.5]]];
  } else {
    NSArray<NSString *> *lr = @[@"qwertyuiop", @"asdfghjkl", @"zxcvbnm"];
    if (self.shuffleLetters) {
      NSMutableArray *all = slb_chars(@"qwertyuiopasdfghjklzxcvbnm");
      slb_shuffle(all);
      NSString *a = [all componentsJoinedByString:@""];
      lr = @[[a substringToIndex:10], [a substringWithRange:NSMakeRange(10, 9)], [a substringFromIndex:19]];
    }
    NSMutableArray *d = slb_chars(@"1234567890");
    slb_shuffle(d);
    NSMutableArray *nr = [NSMutableArray array];
    for (NSString *c in d) [nr addObject:[SLBKey k:c c:[c characterAtIndex:0] w:1]];
    [rows addObject:nr];
    for (int r = 0; r < 3; r++) {
      NSMutableArray *row = [NSMutableArray array];
      if (r == 2) [row addObject:[SLBKey k:self.upper ? @"小写" : @"大写" c:-3 w:1.5]];
      for (NSString *c0 in slb_chars(lr[r])) {
        NSString *c = self.upper ? c0.uppercaseString : c0;
        [row addObject:[SLBKey k:c c:[c characterAtIndex:0] w:1]];
      }
      if (r == 2) [row addObject:[SLBKey k:@"删除" c:-1 w:1.5]];
      [rows addObject:row];
    }
    [rows addObject:@[[SLBKey k:@"符号" c:-4 w:1.5], [SLBKey k:@"空格" c:' ' w:4], [SLBKey k:@"完成" c:-2 w:1.5]]];
  }
  self.rows = rows;
  [self layoutKeys];
  [self setNeedsDisplay];
}
- (void)layoutSubviews {
  [super layoutSubviews];
  [self layoutKeys];
}
- (void)layoutKeys {
  CGFloat W = self.bounds.size.width, gap = 4, rh = 52, y = gap, maxW = 0;
  for (NSArray<SLBKey *> *r in self.rows) {
    CGFloat s = 0;
    for (SLBKey *k in r) s += k.weight;
    maxW = MAX(maxW, s);
  }
  if (maxW <= 0) return;
  CGFloat unit = (W - gap) / maxW;
  for (NSArray<SLBKey *> *r in self.rows) {
    CGFloat s = 0;
    for (SLBKey *k in r) s += k.weight;
    CGFloat x = (W - s * unit) / 2 + gap / 2;
    for (SLBKey *k in r) {
      k.rect = CGRectMake(x + gap / 2, y, k.weight * unit - gap, rh - gap);
      x += k.weight * unit;
    }
    y += rh;
  }
}
- (void)drawRect:(CGRect)rect {
  NSMutableParagraphStyle *ps = [NSMutableParagraphStyle new];
  ps.alignment = NSTextAlignmentCenter;
  for (NSArray<SLBKey *> *r in self.rows)
    for (SLBKey *k in r) {
      [[UIColor whiteColor] setFill];
      [[UIBezierPath bezierPathWithRoundedRect:k.rect cornerRadius:6] fill];
      UIFont *f = [UIFont systemFontOfSize:k.label.length > 1 ? 15 : 20];
      CGRect tr = CGRectMake(k.rect.origin.x, CGRectGetMidY(k.rect) - f.lineHeight / 2, k.rect.size.width, f.lineHeight);
      [k.label drawInRect:tr withAttributes:@{NSFontAttributeName: f, NSParagraphStyleAttributeName: ps, NSForegroundColorAttributeName: [UIColor colorWithWhite:0.07 alpha:1]}];
    }
}
- (void)touchesEnded:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
  CGPoint p = [touches.anyObject locationInView:self];
  for (NSArray<SLBKey *> *r in self.rows)
    for (SLBKey *k in r)
      if (CGRectContainsPoint(k.rect, p)) {
        [self press:k];
        return;
      }
}
- (void)press:(SLBKey *)k {
  if (k.code == -3) {
    self.upper = !self.upper;
    [self reshuffle];
  } else if (k.code == -4 || k.code == -5) {
    self.symbols = k.code == -4;
    [self reshuffle];
  } else
    [self.owner keyboardPressed:k];
}
@end

@implementation SLBSecureInput {
  NSMutableData *_buf, *_mask;  // uint16_t 数组：字符 ^ 掩码、掩码
  SLBKeyboardView *_kb;
  UIView *_container;
  UILabel *_label;
}
- (instancetype)initWithFrame:(CGRect)frame {
  if ((self = [super initWithFrame:frame])) {
    _buf = [NSMutableData data];
    _mask = [NSMutableData data];
    _maxLength = 20;
    _hint = @"";
    _label = [[UILabel alloc] initWithFrame:self.bounds];
    _label.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    _label.isAccessibilityElement = NO;
    [self addSubview:_label];
    self.isAccessibilityElement = YES;
    self.accessibilityTraits = UIAccessibilityTraitNone;
    [self addTarget:self action:@selector(tapped) forControlEvents:UIControlEventTouchUpInside];
    [self render];
  }
  return self;
}
- (NSString *)accessibilityValue {
  return nil;  // 不向无障碍暴露内容
}
- (BOOL)canBecomeFirstResponder {
  return YES;
}
- (void)tapped {
  [self becomeFirstResponder];
}
- (BOOL)becomeFirstResponder {
  [self keyboard].upper = NO;
  [self keyboard].symbols = NO;
  [[self keyboard] reshuffle];
  return [super becomeFirstResponder];
}
- (SLBKeyboardView *)keyboard {
  if (!_kb) {
    CGFloat h = (self.mode == SLBKeyboardModeNumber ? 4 : 5) * 52 + 8;
    CGFloat w = UIScreen.mainScreen.bounds.size.width;
    _kb = [[SLBKeyboardView alloc] initWithFrame:CGRectMake(0, 0, w, h)];
    _kb.owner = self;
    _kb.mode = self.mode;
    _kb.shuffleLetters = self.shuffleLetters;
    _kb.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    // 防截屏 / 录屏：把键盘放进安全文本框的内容层（系统截屏、录屏、投屏时这一层不输出）；取不到时退回普通容器
    _container = [[UIView alloc] initWithFrame:_kb.frame];
    UITextField *sec = [[UITextField alloc] initWithFrame:_kb.bounds];
    sec.secureTextEntry = YES;
    sec.userInteractionEnabled = YES;
    UIView *canvas = sec.subviews.firstObject;
    if (canvas) {
      [canvas removeFromSuperview];
      canvas.frame = _container.bounds;
      canvas.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
      canvas.userInteractionEnabled = YES;
      [_container addSubview:canvas];
      [canvas addSubview:_kb];
    } else
      [_container addSubview:_kb];
    _container.accessibilityElementsHidden = YES;
  }
  return _kb;
}
- (UIView *)inputView {
  [self keyboard];
  return _container;
}
- (void)setMode:(SLBKeyboardMode)mode {
  _mode = mode;
  _kb = nil;
  _container = nil;
}
- (void)setShuffleLetters:(BOOL)s {
  _shuffleLetters = s;
  _kb = nil;
  _container = nil;
}
- (void)setHint:(NSString *)hint {
  _hint = [hint copy];
  [self render];
}
- (NSUInteger)length {
  return _buf.length / 2;
}
- (void)render {
  NSUInteger n = self.length;
  if (n == 0) {
    _label.text = _hint;
    _label.textColor = [UIColor grayColor];
  } else {
    NSMutableString *s = [NSMutableString string];
    for (NSUInteger i = 0; i < n; i++) [s appendString:@"●"];
    _label.text = s;
    _label.textColor = [UIColor blackColor];
  }
  if (self.onChange) self.onChange(n);
}
- (void)keyboardPressed:(SLBKey *)k {
  if (k.code == -1) {
    if (_buf.length) {
      memset((uint8_t *)_buf.mutableBytes + _buf.length - 2, 0, 2);
      _buf.length -= 2;
      _mask.length -= 2;
    }
  } else if (k.code == -2) {
    [self resignFirstResponder];
    if (self.onDone) self.onDone(self);
    return;
  } else if (self.length < self.maxLength) {
    uint16_t m = (uint16_t)slb_rand(0xffff), v = (uint16_t)k.code ^ m;
    [_mask appendBytes:&m length:2];
    [_buf appendBytes:&v length:2];
  }
  [self render];
}
- (void)clear {
  memset(_buf.mutableBytes, 0, _buf.length);
  _buf.length = 0;
  _mask.length = 0;
  [self render];
}
- (BOOL)sameAs:(SLBSecureInput *)o {
  if (o.length != self.length) return NO;
  const uint16_t *a = _buf.bytes, *am = _mask.bytes, *b = o->_buf.bytes, *bm = o->_mask.bytes;
  uint16_t d = 0;
  for (NSUInteger i = 0; i < self.length; i++) d |= (a[i] ^ am[i]) ^ (b[i] ^ bm[i]);
  return d == 0;
}
- (NSString *)seal:(id<SLBSealer>)wb challenge:(NSString *)challenge {
  NSData *ch = [challenge ?: @"" dataUsingEncoding:NSUTF8StringEncoding];
  NSMutableData *plain = [NSMutableData dataWithData:ch];
  uint8_t z = 0;
  [plain appendBytes:&z length:1];
  const uint16_t *a = _buf.bytes, *am = _mask.bytes;
  for (NSUInteger i = 0; i < self.length; i++) {
    uint32_t c = a[i] ^ am[i];
    uint8_t u[3];
    int n;
    if (c < 0x80) { u[0] = c; n = 1; }
    else if (c < 0x800) { u[0] = 0xc0 | c >> 6; u[1] = 0x80 | (c & 63); n = 2; }
    else { u[0] = 0xe0 | c >> 12; u[1] = 0x80 | ((c >> 6) & 63); u[2] = 0x80 | (c & 63); n = 3; }
    [plain appendBytes:u length:n];
    memset(u, 0, sizeof u);
  }
  NSString *r = [[wb seal:plain] base64EncodedStringWithOptions:0];
  memset(plain.mutableBytes, 0, plain.length);
  return r;
}
#ifdef SLB_KB_TESTING
- (NSArray<NSNumber *> *)slb_testKeys {
  NSMutableArray *a = [NSMutableArray array];
  for (NSArray<SLBKey *> *r in [self keyboard].rows)
    for (SLBKey *k in r) [a addObject:@(k.code)];
  return a;
}
- (void)slb_testPress:(int)code {
  for (NSArray<SLBKey *> *r in [self keyboard].rows)
    for (SLBKey *k in r)
      if (k.code == code) {
        [_kb press:k];
        return;
      }
}
#endif
@end
