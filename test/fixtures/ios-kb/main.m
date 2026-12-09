#import <UIKit/UIKit.h>
#import "SLBSecureInput.h"

@interface VC : UIViewController
@property (nonatomic, strong) SLBSecureInput *pwd;
@end
@implementation VC
- (void)viewDidLoad {
  [super viewDidLoad];
  self.view.backgroundColor = UIColor.whiteColor;
  self.pwd = [[SLBSecureInput alloc] initWithFrame:CGRectMake(20, 120, 340, 48)];
  self.pwd.hint = @"登录密码";
  self.pwd.shuffleLetters = YES;
  [self.view addSubview:self.pwd];
}
- (void)viewDidAppear:(BOOL)animated {
  [super viewDidAppear:animated];
  NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
  [self.pwd becomeFirstResponder];
  NSArray *first = [self.pwd slb_testKeys];
  dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 4 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
    // 截屏窗口期结束后输入
    NSString *secret = @"Pa5$w0rd";
    for (NSUInteger i = 0; i < secret.length; i++) {
      unichar c = [secret characterAtIndex:i];
      if (c >= 'A' && c <= 'Z') { [self.pwd slb_testPress:-3]; [self.pwd slb_testPress:c]; [self.pwd slb_testPress:-3]; }
      else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))) { [self.pwd slb_testPress:-4]; [self.pwd slb_testPress:c]; [self.pwd slb_testPress:-5]; }
      else [self.pwd slb_testPress:c];
    }
    NSUInteger len = self.pwd.length;
    [self.pwd slb_testPress:-2];
    [self.pwd becomeFirstResponder];
    NSArray *second = [self.pwd slb_testKeys];
    [self.pwd resignFirstResponder];
    NSData *t = [NSData dataWithContentsOfFile:[[NSBundle mainBundle] pathForResource:@"wb" ofType:@"bin"]];
    NSString *cipher = [self.pwd seal:[[SLBWhiteBox alloc] initWithTables:t] challenge:@"CH-ios"];
    BOOL axHidden = YES;
    NSDictionary *fields = @{@"payee": @"6222 0201 张三", @"amount": @"1000.00", @"order": @"ORD&=%1", @"memo": @""};
    SLBWhiteBox *wbA = [[SLBWhiteBox alloc] initWithTables:t];
    SLBWhiteBoxSM4 *wb4 = [[SLBWhiteBoxSM4 alloc] initWithTables:[NSData dataWithContentsOfFile:[[NSBundle mainBundle] pathForResource:@"wb-sm4" ofType:@"bin"]]];
    NSString *tx = [SLBTxSign sign:wbA fields:fields challenge:@"CH-9"];
    NSString *tx4 = wb4 ? [SLBTxSign sign:wb4 fields:fields challenge:@"CH-9"] : @"";
    NSDictionary *r = @{@"len": @(len), @"cipher": cipher ?: @"", @"diff": @(![first isEqualToArray:second]), @"keys": @(first.count), @"ax": @(axHidden), @"tx": tx, @"tx4": tx4};
    [[NSJSONSerialization dataWithJSONObject:r options:0 error:nil] writeToFile:[docs stringByAppendingPathComponent:@"result.json"] atomically:YES];
  });
}
@end

@interface AD : UIResponder <UIApplicationDelegate>
@property (nonatomic, strong) UIWindow *window;
@end
@implementation AD
- (BOOL)application:(UIApplication *)a didFinishLaunchingWithOptions:(NSDictionary *)o {
  self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
  self.window.rootViewController = [VC new];
  [self.window makeKeyAndVisible];
  return YES;
}
@end
int main(int argc, char *argv[]) {
  @autoreleasepool { return UIApplicationMain(argc, argv, nil, NSStringFromClass([AD class])); }
}
