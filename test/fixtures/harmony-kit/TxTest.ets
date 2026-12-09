import { TxSign } from '../slbkit/TxSign';
import { WhiteBox } from '../slbkit/WhiteBox';
import { WhiteBoxSM4 } from '../slbkit/WhiteBoxSM4';
import common from '@ohos.app.ability.common';

@Entry
@Component
struct TxTest {
  @State out: string = 'TX RUNNING';

  aboutToAppear(): void {
    const ctx = getContext(this) as common.UIAbilityContext;
    const f = new Map<string, string>();
    f.set('payee', '6222 0201 张三');
    f.set('amount', '1000.00');
    f.set('order', 'ORD&=%1');
    f.set('memo', '');
    const a = TxSign.sign(new WhiteBox(ctx.resourceManager.getRawFileContentSync('wb.bin')), f, 'CH-9');
    const s = TxSign.sign(new WhiteBoxSM4(ctx.resourceManager.getRawFileContentSync('wb-sm4.bin')), f, 'CH-9');
    const cfgRaw = ctx.resourceManager.getRawFileContentSync('config.json');
    let cfgText = '';
    for (let i = 0; i < cfgRaw.length; i++) {
      cfgText += String.fromCharCode(cfgRaw[i]);
    }
    this.out = 'TX ' + a + ' ' + s + ' CFG ' + cfgText;
  }

  build() {
    Column() {
      Text(this.out).id('txOut').fontSize(8)
    }
  }
}
