// NAPI 调用层测试页：默认导入与按名导入两种用法
import napi from 'libnapidemo.so';
import { signOrder } from 'libnapidemo.so';

@Entry
@Component
struct NapiTest {
  @State summary: string = 'running';

  aboutToAppear(): void {
    const out: string[] = [];
    // __HOOK__
    out.push('add=' + napi.addNumbers(2.5, 40));
    out.push('sign=' + napi.signOrder('ORD-20261215-001', 199.99));
    out.push('sign2=' + signOrder('ORD-X', 0.01));
    out.push('ver=' + napi.nativeVersion());
    this.summary = 'NAPI ' + out.join(' ; ');
  }

  build() {
    Column() {
      Text(this.summary).fontSize(12).id('napiSummary')
    }
  }
}
