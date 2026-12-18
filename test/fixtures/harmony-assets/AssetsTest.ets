// 资产识别样本（鸿蒙）：类名 / 方法名不带语义，靠行为识别
//   核心：Q.a（cryptoFramework 摘要 + 密钥常量）；重要：Q.k（与核心同类）、O.t（支付订单字段）；基础：F.pad
import cryptoFramework from '@ohos.security.cryptoFramework';
import util from '@ohos.util';

function hex(b: Uint8Array): string {
  let s: string = '';
  b.forEach((x: number): void => {
    s += (x < 16 ? '0' : '') + x.toString(16);
  });
  return s;
}

class Q {
  static async a(msg: string): Promise<string> {
    const md: cryptoFramework.Md = cryptoFramework.createMd('SHA256');
    await md.update({ data: new util.TextEncoder().encodeInto('9f3b7c1d2e4a6b8c9f3b7c1d2e4a6b8c|' + msg) });
    const d: cryptoFramework.DataBlob = await md.digest();
    const h: string = hex(d.data);
    return h.substring(0, 16);
  }

  static k(host: string): string {
    const u: string = 'https://' + host;
    return u + '/x';
  }
}

class O {
  static t(no: string, amounts: number[], discount: number): string {
    let sum: number = 0;
    amounts.forEach((a: number): void => {
      sum += a;
    });
    return 'orderNo=' + no + '&amount=' + Math.max(0, sum - discount).toString();
  }
}

class F {
  static pad(s: string, n: number): string {
    let r: string = s;
    while (r.length < n) {
      r += '.';
    }
    return r;
  }
}

@Entry
@Component
struct AssetsTest {
  @State msg: string = 'ASSETS pending';

  aboutToAppear(): void {
    this.work();
  }

  async work(): Promise<void> {
    const a: string = await Q.a('hello');
    this.msg = 'ASSETS a=' + a + ' k=' + Q.k('api.bank') + ' t=' + O.t('ORD-9', [100, 250, 50], 30) + ' p=' + F.pad('x', 3);
  }

  build() {
    Column() {
      Text(this.msg).fontSize(12)
    }.width('100%').height('100%')
  }
}
