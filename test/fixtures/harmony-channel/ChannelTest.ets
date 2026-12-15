// 通信加密组件实测页（test/harmony-channel.mjs）：加密请求 → 本机服务端解密并加密响应 → 解开响应；再发重放、篡改报文，应被拒
import http from '@ohos.net.http';
import { SlbChannel, SealedRequest } from '../slbkit/SlbChannel';

const SERVER_PUB: string = '__SERVER_PUB__';
const URL_BASE: string = 'http://localhost:__PORT__';

async function post(path: string, body: string): Promise<http.HttpResponse> {
  const req = http.createHttp();
  try {
    return await req.request(URL_BASE + path, { method: http.RequestMethod.POST, header: { 'content-type': 'application/json' }, extraData: body, connectTimeout: 8000, readTimeout: 8000 });
  } finally {
    req.destroy();
  }
}

@Entry
@Component
struct ChannelTest {
  @State summary: string = 'running';

  async aboutToAppear(): Promise<void> {
    const out: string[] = [];
    try {
      const ch = new SlbChannel(SERVER_PUB);
      const body = JSON.stringify({ amount: '100.00', to: '6222 0000 1234', memo: '转账测试' });
      const sealed: SealedRequest = await ch.seal('/api/pay', body);
      const r1 = await post('/api/pay', sealed.envelope);
      out.push('pay=' + r1.responseCode);
      if (r1.responseCode === 200) {
        out.push('reply=' + await ch.open(sealed, r1.result as string));
      }
      const r2 = await post('/api/pay', sealed.envelope);
      out.push('replay=' + r2.responseCode);
      const s3: SealedRequest = await ch.seal('/api/pay', body);
      const env = s3.envelope.replace(/"c":"(.)/, (m: string, c: string): string => '"c":"' + (c === 'A' ? 'B' : 'A'));
      const r3 = await post('/api/pay', env);
      out.push('tamper=' + r3.responseCode);
      const s4: SealedRequest = await ch.seal('/api/pay', body);
      const r4 = await post('/api/withdraw', s4.envelope);
      out.push('moved=' + r4.responseCode);
    } catch (e) {
      out.push('ERR ' + JSON.stringify(e));
    }
    this.summary = 'CHANNEL ' + out.join(' ; ');
  }

  build() {
    Column() {
      Text(this.summary).fontSize(10).id('channelSummary')
    }
  }
}
