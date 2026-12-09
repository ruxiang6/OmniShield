import { SecureInput, SecureInputController } from '../slbkit/SecureInput';
import { WhiteBox } from '../slbkit/WhiteBox';
import common from '@ohos.app.ability.common';

@Entry
@Component
struct KbTest {
  private pwd: SecureInputController = new SecureInputController();
  @State layout: string = '';
  @State out: string = '';
  @State mode: string = 'full';

  build() {
    Column() {
      Button('提交').id('kbSubmit').onClick(() => {
        const ctx = getContext(this) as common.UIAbilityContext;
        const raw = ctx.resourceManager.getRawFileContentSync('wb.bin');
        const wb = new WhiteBox(raw);
        this.out = 'LEN=' + this.pwd.length() + ' CIPHER=' + this.pwd.seal(wb, 'CH-hm');
      })
      SecureInput({ controller: this.pwd, hint: '登录密码', mode: this.mode, shuffleLetters: true, debug: (k: string) => {
        this.layout = 'KB ' + k;
      } })
      Text(this.out).id('kbOut').fontSize(8)
      Text(this.layout).id('kbLayout').fontSize(4)
    }.padding(8)
  }
}
