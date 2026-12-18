// 完整性令牌样本（鸿蒙）：取请求头，向「业务后台」发三次请求（正常 / 原样重放 / 同一签名改请求体），把后台判定显示出来
import { SlbIntegrity } from '../common/SlbIntegrity';
import http from '@ohos.net.http';
import util from '@ohos.util';

const API: string = 'http://127.0.0.1:__PORT__/api/transfer?from=harmony';

async function post(h: Record<string, string>, body: string): Promise<string> {
  const req: http.HttpRequest = http.createHttp();
  const hd: Record<string, string> = {};
  hd['content-type'] = 'application/json';
  Object.keys(h).forEach((k: string): void => {
    hd[k] = h[k];
  });
  try {
    const r: http.HttpResponse = await req.request(API, { method: http.RequestMethod.POST, header: hd, extraData: body, expectDataType: http.HttpDataType.STRING, connectTimeout: 5000, readTimeout: 5000 });
    req.destroy();
    return r.responseCode.toString() + ':' + (r.result as string);
  } catch (e) {
    req.destroy();
    return 'ERR';
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise<void>((r: () => void): void => {
    setTimeout(r, ms);
  });
}

@Entry
@Component
struct TokenTest {
  @State msg: string = 'TOKEN pending';

  aboutToAppear(): void {
    this.work();
  }

  async work(): Promise<void> {
    const body: string = '{"to":"6222-0001","amount":8800}';
    const enc: util.TextEncoder = new util.TextEncoder();
    let h: Record<string, string> = await SlbIntegrity.headers('POST', API, enc.encodeInto(body));
    for (let i = 0; i < 15 && Object.keys(h).length === 0 && SlbIntegrity.available(); i++) {
      await sleep(1000);
      h = await SlbIntegrity.headers('POST', API, enc.encodeInto(body));
    }
    const r1: string = await post(h, body);
    const r2: string = await post(h, body);
    const r3: string = await post(h, '{"to":"6222-9999","amount":880000}');
    this.msg = 'TOKEN available=' + SlbIntegrity.available().toString() + ' headers=' + Object.keys(h).length.toString() + ' first=' + r1 + ' replay=' + r2 + ' tamper=' + r3;
  }

  build() {
    Column() {
      Text(this.msg).fontSize(12)
    }.width('100%').height('100%')
  }
}
