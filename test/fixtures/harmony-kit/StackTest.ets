// 崩溃堆栈还原测试：多层调用后抛异常，界面显示 e.stack
function validateAmount(v: number): number {
  const limit = 1000;
  if (v > limit) {
    throw new Error('AMOUNT_TOO_LARGE ' + v);
  }
  return v;
}

class OrderService {
  private amount: number = 0;

  submitOrder(id: string, amount: number): string {
    this.amount = amount;
    const fee = this.computeFee(amount);
    return id + ':' + fee;
  }

  computeFee(amount: number): number {
    const rate = 0.006;
    const checked = validateAmount(amount);
    return Math.round(checked * rate * 100) / 100;
  }
}

@Entry
@Component
struct StackTest {
  @State out: string = 'STACK RUNNING';

  aboutToAppear(): void {
    try {
      new OrderService().submitOrder('ORD-1', 5000);
      this.out = 'STACK none';
    } catch (e) {
      this.out = 'STACK ' + (e as Error).stack;
    }
  }

  build() {
    Column() {
      Text(this.out).id('stackOut').fontSize(8)
    }
  }
}
