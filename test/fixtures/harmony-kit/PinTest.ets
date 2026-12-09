import http from '@ohos.net.http';
import common from '@ohos.app.ability.common';

@Entry
@Component
struct PinTest {
  @State out: string = 'PIN RUNNING';

  async probe(url: string): Promise<string> {
    const req = http.createHttp();
    try {
      const r = await req.request(url, { method: http.RequestMethod.GET, connectTimeout: 15000, readTimeout: 15000 });
      req.destroy();
      return 'OK' + r.responseCode;
    } catch (e) {
      req.destroy();
      return 'ERR' + JSON.stringify(e).substring(0, 60);
    }
  }

  async aboutToAppear(): Promise<void> {
    const ctx = getContext(this) as common.UIAbilityContext;
    const u1 = ctx.resourceManager.getRawFileContentSync('certs/bank.pem');
    const u2 = await ctx.resourceManager.getRawFileContent('certs/bank.pem');
    let sum = 0;
    for (let i = 0; i < u1.length; i++) {
      sum = (sum * 31 + u1[i]) >>> 0;
    }
    let head = '';
    for (let i = 0; i < 27; i++) {
      head += String.fromCharCode(u2[i]);
    }
    const certInfo = 'CERT len=' + u1.length + ' sum=' + sum + ' head=' + head + ' same=' + (u1.length === u2.length);
    const a = await this.probe('https://www.huawei.com/');
    const b = await this.probe('https://www.baidu.com/');
    const c = await this.probe('https://www.qq.com/');
    this.out = certInfo + ' PIN huawei=' + a + ' baidu=' + b + ' qq=' + c;
  }

  build() {
    Column() {
      Text(this.out).id('pinOut').fontSize(10)
    }
  }
}
