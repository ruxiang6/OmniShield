// 模拟第三方统计 SDK（包名 @umeng/analytics）
export class UmengAnalytics {
  static events: string[] = [];
  static track(name: string, id: string): void {
    UmengAnalytics.events.push(name + ':' + id.length);
  }
}
