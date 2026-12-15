// 隐私合规正样本页：读剪贴板、读通讯录（不申请 READ_CONTACTS）、读设备标识、调用第三方统计 SDK
import pasteboard from '@ohos.pasteboard';
import contact from '@ohos.contact';
import deviceInfo from '@ohos.deviceInfo';
import { UmengAnalytics } from '@umeng/analytics';

@Entry
@Component
struct PrivacyDemo {
  @State info: string = '';

  aboutToAppear(): void {
    const odid: string = deviceInfo.ODID;
    UmengAnalytics.track('open', odid);
  }

  async readAll(): Promise<void> {
    const pb = pasteboard.getSystemPasteboard();
    const data = await pb.getData();
    const list = await contact.queryContacts(getContext(this));
    this.info = data.getPrimaryText() + list.length;
  }

  build() {
    Column() {
      Text(this.info).onClick(() => { this.readAll(); })
    }
  }
}
