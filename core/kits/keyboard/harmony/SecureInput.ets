// SLB-Shield 安全键盘（鸿蒙 ArkTS 组件）：按键画在 Canvas 上（界面树 / 无障碍里没有按键文字），每次弹出随机布局；
// 键盘显示期间窗口开启隐私模式（截屏 / 录屏为黑，需要 ohos.permission.PRIVACY_WINDOW）；输入按字符加随机掩码保存，
// 取值只能白盒加密（controller.seal），明文不交给业务代码。
// 用法：
//   private pwd: SecureInputController = new SecureInputController();
//   SecureInput({ controller: this.pwd, hint: '登录密码', mode: 'full', shuffleLetters: true })
//   const wb = new WhiteBox(表字节);  const cipher = this.pwd.seal(wb, challenge)   // base64
import { WbCipher } from './WhiteBox';
import cryptoFramework from '@ohos.security.cryptoFramework';
import util from '@ohos.util';
import window from '@ohos.window';
import common from '@ohos.app.ability.common';

const SYMBOLS: string = '!@#$%^&*()-_=+[]{};:\'",.<>/?`~\\|';

class KeyRect {
  label: string;
  code: number;
  weight: number;
  x: number = 0;
  y: number = 0;
  w: number = 0;
  h: number = 0;

  constructor(label: string, code: number, weight: number) {
    this.label = label;
    this.code = code;
    this.weight = weight;
  }
}

function randomBytes(n: number): Uint8Array {
  return cryptoFramework.createRandom().generateRandomSync(n).data;
}

function randInt(n: number): number {
  const b = randomBytes(4);
  return (((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0) % n;
}

function shuffle(a: string[]): string[] {
  for (let i = a.length - 1; i > 0; i--) {
    const j = randInt(i + 1);
    const t = a[i];
    a[i] = a[j];
    a[j] = t;
  }
  return a;
}

export class SecureInputController {
  private buf: number[] = [];
  private mask: number[] = [];
  onChange: (len: number) => void = (len: number) => {
  };

  length(): number {
    return this.buf.length;
  }

  clear(): void {
    this.buf.fill(0);
    this.mask.fill(0);
    this.buf = [];
    this.mask = [];
    this.onChange(0);
  }

  push(ch: number, max: number): void {
    if (this.buf.length >= max) {
      return;
    }
    const m = randInt(0xffff);
    this.mask.push(m);
    this.buf.push(ch ^ m);
    this.onChange(this.buf.length);
  }

  pop(): void {
    if (this.buf.length === 0) {
      return;
    }
    this.buf.pop();
    this.mask.pop();
    this.onChange(this.buf.length);
  }

  /** 两个输入是否相同（确认密码），不取出明文 */
  sameAs(o: SecureInputController): boolean {
    return o.diff(this.buf, this.mask);
  }

  diff(b2: number[], m2: number[]): boolean {
    if (b2.length !== this.buf.length) {
      return false;
    }
    let d = 0;
    for (let i = 0; i < this.buf.length; i++) {
      d |= (this.buf[i] ^ this.mask[i]) ^ (b2[i] ^ m2[i]);
    }
    return d === 0;
  }

  /** 白盒加密：返回 base64(nonce(12) ‖ AES-128-CTR(challenge ‖ 0x00 ‖ 输入)) */
  seal(wb: WbCipher, challenge: string): string {
    let s = '';
    for (let i = 0; i < this.buf.length; i++) {
      s += String.fromCharCode(this.buf[i] ^ this.mask[i]);
    }
    const enc = new util.TextEncoder();
    const ch = enc.encodeInto(challenge);
    const v = enc.encodeInto(s);
    s = '';
    const plain = new Uint8Array(ch.length + 1 + v.length);
    plain.set(ch, 0);
    plain.set(v, ch.length + 1);
    v.fill(0);
    const nonce = randomBytes(12);
    const c = wb.ctr(nonce, plain);
    plain.fill(0);
    const out = new Uint8Array(12 + c.length);
    out.set(nonce, 0);
    out.set(c, 12);
    return new util.Base64Helper().encodeToStringSync(out);
  }
}

@Component
export struct SecureInput {
  controller: SecureInputController = new SecureInputController();
  hint: string = '';
  mode: string = 'full';
  shuffleLetters: boolean = false;
  maxLength: number = 20;
  onDone: () => void = () => {
  };
  /** 仅自动化测试：每次布局后回调按键屏幕坐标（px）；正式代码不要设置 */
  debug: (keys: string) => void = (keys: string) => {
  };
  @State dots: string = '';
  @State showing: boolean = false;
  private settings: RenderingContextSettings = new RenderingContextSettings(true);
  private g: CanvasRenderingContext2D = new CanvasRenderingContext2D(this.settings);
  private keys: KeyRect[] = [];
  private upper: boolean = false;
  private symbols: boolean = false;
  private gx: number = 0;
  private gy: number = 0;

  aboutToAppear(): void {
    this.controller.onChange = (len: number) => {
      let s = '';
      for (let i = 0; i < len; i++) {
        s += '●';
      }
      this.dots = s;
    };
  }

  aboutToDisappear(): void {
    this.privacy(false);
  }

  private privacy(on: boolean): void {
    try {
      const ctx = getContext(this) as common.UIAbilityContext;
      window.getLastWindow(ctx).then((w: window.Window) => {
        w.setWindowPrivacyMode(on).catch(() => {
        });
      }).catch(() => {
      });
    } catch (e) {
    }
  }

  open(): void {
    this.upper = false;
    this.symbols = false;
    this.showing = true;
    this.privacy(true);
  }

  close(done: boolean): void {
    this.showing = false;
    this.privacy(false);
    if (done) {
      this.onDone();
    }
  }

  private rows(): KeyRect[][] {
    const rows: KeyRect[][] = [];
    if (this.mode === 'number') {
      const d = shuffle('0123456789'.split(''));
      for (let r = 0; r < 3; r++) {
        const row: KeyRect[] = [];
        for (let k = 0; k < 3; k++) {
          row.push(new KeyRect(d[r * 3 + k], d[r * 3 + k].charCodeAt(0), 1));
        }
        rows.push(row);
      }
      rows.push([new KeyRect('删除', -1, 1), new KeyRect(d[9], d[9].charCodeAt(0), 1), new KeyRect('完成', -2, 1)]);
      return rows;
    }
    if (this.symbols) {
      const s = SYMBOLS.split('');
      if (this.shuffleLetters) {
        shuffle(s);
      }
      for (let r = 0; r < 3; r++) {
        const row: KeyRect[] = [];
        const end = r === 2 ? s.length : r * 10 + 10;
        for (let k = r * 10; k < end; k++) {
          row.push(new KeyRect(s[k], s[k].charCodeAt(0), 1));
        }
        rows.push(row);
      }
      rows.push([new KeyRect('ABC', -5, 1.5), new KeyRect('删除', -1, 1.5), new KeyRect('完成', -2, 1.5)]);
      return rows;
    }
    let lr: string[] = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm'];
    if (this.shuffleLetters) {
      const all = shuffle('qwertyuiopasdfghjklzxcvbnm'.split('')).join('');
      lr = [all.substring(0, 10), all.substring(10, 19), all.substring(19)];
    }
    const nr: KeyRect[] = [];
    shuffle('1234567890'.split('')).forEach((c: string) => {
      nr.push(new KeyRect(c, c.charCodeAt(0), 1));
    });
    rows.push(nr);
    for (let r = 0; r < 3; r++) {
      const row: KeyRect[] = [];
      if (r === 2) {
        row.push(new KeyRect(this.upper ? '小写' : '大写', -3, 1.5));
      }
      lr[r].split('').forEach((c: string) => {
        const cc = this.upper ? c.toUpperCase() : c;
        row.push(new KeyRect(cc, cc.charCodeAt(0), 1));
      });
      if (r === 2) {
        row.push(new KeyRect('删除', -1, 1.5));
      }
      rows.push(row);
    }
    rows.push([new KeyRect('符号', -4, 1.5), new KeyRect('空格', 32, 4), new KeyRect('完成', -2, 1.5)]);
    return rows;
  }

  private draw(): void {
    const W = this.g.width;
    const H = this.g.height;
    if (W <= 0) {
      return;
    }
    const rows = this.rows();
    const gap = 4;
    const rh = (H - gap) / rows.length;
    this.g.clearRect(0, 0, W, H);
    this.g.fillStyle = '#d1d5db';
    this.g.fillRect(0, 0, W, H);
    let maxW = 0;
    rows.forEach((r: KeyRect[]) => {
      let s = 0;
      r.forEach((k: KeyRect) => {
        s += k.weight;
      });
      maxW = Math.max(maxW, s);
    });
    const unit = (W - gap) / maxW;
    let y = gap;
    this.keys = [];
    let dbg = '';
    rows.forEach((r: KeyRect[]) => {
      let s = 0;
      r.forEach((k: KeyRect) => {
        s += k.weight;
      });
      let x = (W - s * unit) / 2 + gap / 2;
      r.forEach((k: KeyRect) => {
        k.x = x + gap / 2;
        k.y = y;
        k.w = k.weight * unit - gap;
        k.h = rh - gap;
        this.keys.push(k);
        this.g.fillStyle = '#ffffff';
        this.g.fillRect(k.x, k.y, k.w, k.h);
        this.g.fillStyle = '#111827';
        this.g.font = (k.label.length > 1 ? '15vp' : '20vp') + ' sans-serif';
        this.g.textAlign = 'center';
        this.g.textBaseline = 'middle';
        this.g.fillText(k.label, k.x + k.w / 2, k.y + k.h / 2);
        dbg += k.code + '@' + Math.round(vp2px(this.gx + k.x + k.w / 2)) + ',' + Math.round(vp2px(this.gy + k.y + k.h / 2)) + ' ';
        x += k.weight * unit;
      });
      y += rh;
    });
    this.debug(dbg.trim());
  }

  private press(k: KeyRect): void {
    if (k.code === -1) {
      this.controller.pop();
    } else if (k.code === -2) {
      this.close(true);
    } else if (k.code === -3) {
      this.upper = !this.upper;
      this.draw();
    } else if (k.code === -4 || k.code === -5) {
      this.symbols = k.code === -4;
      this.draw();
    } else {
      this.controller.push(k.code, this.maxLength);
    }
  }

  build() {
    Column() {
      Text(this.dots.length > 0 ? this.dots : this.hint)
        .fontColor(this.dots.length > 0 ? '#111111' : '#9ca3af')
        .fontSize(18)
        .height(48)
        .width('100%')
        .border({ width: { bottom: 1 }, color: '#9ca3af' })
        .accessibilityLevel('no-hide-descendants')
        .onClick(() => {
          this.open();
        })
      if (this.showing) {
        Canvas(this.g)
          .width('100%')
          .height(this.mode === 'number' ? 216 : 268)
          .accessibilityLevel('no-hide-descendants')
          .onAreaChange((o: Area, n: Area) => {
            this.gx = n.globalPosition.x as number;
            this.gy = n.globalPosition.y as number;
            this.draw();
          })
          .onReady(() => {
            this.draw();
          })
          .onTouch((e: TouchEvent) => {
            if (e.type !== TouchType.Up || e.touches.length === 0) {
              return;
            }
            const t = e.changedTouches.length > 0 ? e.changedTouches[0] : e.touches[0];
            for (let i = 0; i < this.keys.length; i++) {
              const k = this.keys[i];
              if (t.x >= k.x && t.x <= k.x + k.w && t.y >= k.y && t.y <= k.y + k.h) {
                this.press(k);
                return;
              }
            }
          })
      }
    }
  }
}
