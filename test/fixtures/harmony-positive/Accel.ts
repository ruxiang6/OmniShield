// 测试用变速：JS 层把 Date.now 加速 2 倍（JS 变速器 hook 的就是它），只用于 test/harmony-positive.mjs
export function accel(): void {
  const real: () => number = Date.now;
  const t0: number = real();
  Reflect.set(Date, 'now', (): number => t0 + (real() - t0) * 2);
}
