import cryptoFramework from '@ohos.security.cryptoFramework';
import util from '@ohos.util';
// 加固正确性自检用例：覆盖常见 ArkTS 语言特性，返回每项结果，加固前后必须完全一致
export enum Level {
  LOW = 1,
  MID = 5,
  HIGH = 10
}

export interface Account {
  id: number;
  name: string;
  balance: number;
}

abstract class Shape {
  abstract area(): number;

  describe(): string {
    return `${this.kind()}:${this.area().toFixed(2)}`;
  }

  protected kind(): string {
    return 'shape';
  }
}

class Circle extends Shape {
  private r: number;

  constructor(r: number) {
    super();
    this.r = r;
  }

  area(): number {
    return Math.PI * this.r * this.r;
  }

  protected kind(): string {
    return 'circle';
  }
}

class Rect extends Shape {
  private w: number;
  private h: number;

  constructor(w: number, h: number) {
    super();
    this.w = w;
    this.h = h;
  }

  area(): number {
    return this.w * this.h;
  }
}

class Box<T> {
  private items: T[] = [];

  push(x: T): Box<T> {
    this.items.push(x);
    return this;
  }

  map<U>(f: (x: T) => U): U[] {
    const out: U[] = [];
    for (const it of this.items) {
      out.push(f(it));
    }
    return out;
  }

  get size(): number {
    return this.items.length;
  }
}

class Counter {
  static created: number = 0;
  private n: number = 0;

  constructor() {
    Counter.created++;
  }

  inc(step: number = 1): number {
    this.n += step;
    return this.n;
  }
}

function fib(n: number): number {
  let a = 0;
  let b = 1;
  for (let i = 0; i < n; i++) {
    const t = a + b;
    a = b;
    b = t;
  }
  return a;
}

function makeAdder(base: number): (x: number) => number {
  let calls = 0;
  return (x: number): number => {
    calls++;
    return base + x + calls;
  };
}

function classify(score: number): string {
  switch (true) {
    case score >= 90:
      return 'A';
    case score >= 75:
      return 'B';
    case score >= 60:
      return 'C';
    default:
      return 'D';
  }
}

function levelName(l: Level): string {
  switch (l) {
    case Level.LOW:
      return 'low';
    case Level.MID:
      return 'mid';
    default:
      return 'high';
  }
}

function labeled(): number {
  let hits = 0;
  outer: for (let i = 0; i < 5; i++) {
    for (let j = 0; j < 5; j++) {
      if (j === 3) {
        continue outer;
      }
      if (i === 4) {
        break outer;
      }
      hits += i * j;
    }
  }
  return hits;
}

function crc(s: string): number {
  let c = 0xffffffff;
  for (let i = 0; i < s.length; i++) {
    c ^= s.charCodeAt(i);
    for (let k = 0; k < 8; k++) {
      const mask = -(c & 1);
      c = (c >>> 1) ^ (0xedb88320 & mask);
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function tryFlow(x: number): string {
  let log = '';
  try {
    log += 't';
    if (x < 0) {
      throw new Error('neg');
    }
    log += 'o';
  } catch (e) {
    log += 'c:' + (e as Error).message;
  } finally {
    log += 'f';
  }
  return log;
}

async function delayed(v: number): Promise<number> {
  return new Promise<number>((resolve: (n: number) => void) => {
    setTimeout(() => {
      resolve(v * 2);
    }, 5);
  });
}

async function chain(): Promise<string> {
  const a = await delayed(3);
  const b = await delayed(a);
  const all = await Promise.all([delayed(1), delayed(2)]);
  return `${a},${b},${all.join('+')}`;
}

// 加减乘表达式混淆（A-10）：数值运算会被改写，字符串拼接（+ 两边有字符串）必须保持原样
class Ledger {
  balance: number = 1000.5;
  fee: number = 2.25;
  tag: string = 'L';

  apply(amount: number, times: number): number {
    this.balance = this.balance - amount * times + this.fee;
    return this.balance;
  }

  memo(n: number): string {
    return this.tag + n + 1 + '-' + (n + 1);
  }
}

function arith(a: number, b: number): string {
  const c = a * b + a - b;
  let d: number = c * 3 - -a;
  const z = -0 * a;
  const inf = a / 0 + b;
  const nan = 0 / 0 + a;
  const fp = 0.1 + 0.2 - 0.3;
  for (let i = 0; i < 5; i++) {
    d = d + i * i - 1;
  }
  return c + ',' + d + ',' + (1 / z === -Infinity) + ',' + inf + ',' + nan + ',' + fp + ',' + a + '' + b + ',' + ('' + a + b);
}

export function syncCases(): string[] {
  const out: string[] = [];
  const lg = new Ledger();
  out.push('arith=' + arith(3, 4) + '|' + arith(-2.5, 0.75) + '|' + lg.apply(12.5, 3) + '|' + lg.apply(-0.1, 7) + '|' + lg.memo(4));
  out.push('fib=' + fib(30));
  const add = makeAdder(100);
  out.push('closure=' + add(1) + ',' + add(1));
  out.push('class=' + new Circle(2).describe() + '|' + new Rect(3, 4).describe());
  const box = new Box<number>().push(3).push(5).push(8);
  out.push('generic=' + box.map<string>((x: number) => 'n' + (x * x)).join('/') + '#' + box.size);
  const c1 = new Counter();
  c1.inc();
  c1.inc(5);
  new Counter();
  out.push('static=' + Counter.created + ':' + c1.inc(0));
  out.push('switch=' + [95, 80, 61, 10].map((s: number) => classify(s)).join(''));
  out.push('enum=' + levelName(Level.LOW) + levelName(Level.MID) + levelName(Level.HIGH) + (Level.HIGH as number));
  out.push('label=' + labeled());
  out.push('crc=' + crc('SLB-Shield 鸿蒙加固 selftest').toString(16));
  out.push('bits=' + ((0x5a ^ 0x3c) | (0xf0 & 0x3f)) + ',' + (255 >> 2) + ',' + (-16 >>> 28));
  out.push('try=' + tryFlow(1) + '/' + tryFlow(-1));
  const accts: Account[] = [{ id: 1, name: '张三', balance: 120.5 }, { id: 2, name: 'Lee', balance: 88 }];
  const json = JSON.stringify(accts);
  const back = JSON.parse(json) as Account[];
  out.push('json=' + json.length + ':' + back[0].name + back[1].balance);
  const re = new RegExp('^(\\d{3})-(\\d{4})$');
  const m = re.exec('021-8888');
  out.push('regex=' + (m !== null ? m[1] + '|' + m[2] : 'none'));
  const map = new Map<string, number>();
  ['a', 'b', 'a', 'c', 'a'].forEach((k: string) => {
    map.set(k, (map.get(k) ?? 0) + 1);
  });
  const set = new Set<number>([1, 2, 2, 3]);
  out.push('collections=' + map.get('a') + map.size + ':' + set.size);
  const sorted = [5, 1, 4, 2, 3].sort((x: number, y: number) => y - x);
  out.push('sort=' + sorted.join(''));
  const amount = 12345.678;
  out.push('format=' + amount.toFixed(2) + '|' + Math.round(amount) + '|' + (amount % 100).toFixed(3));
  const s = 'Bank Example';
  out.push('string=' + s.toUpperCase() + s.indexOf('Ex') + s.substring(0, 4) + s.split(' ').length + s.replace('Bank', '银行'));
  const nums: number[] = [];
  let k = 0;
  while (k < 10) {
    if (k % 3 === 0) {
      k++;
      continue;
    }
    nums.push(k);
    k++;
  }
  out.push('loop=' + nums.join(''));
  out.push('optional=' + (accts.find((a: Account) => a.id === 9)?.name ?? 'none'));
  return out;
}

// 硬编码密钥（E-05）：加固后密钥改为白盒保护存放，密文 / MAC 必须与原版逐字节一致
const AES_KEY: string = 'SLBk3y-Te5t-2026';
const MAC_KEY = new Uint8Array([0x5a, 0x11, 0x92, 0x3c, 0x7e, 0x01, 0xff, 0x40, 0x23, 0x88, 0x9d, 0x6b, 0x10, 0xc4, 0x57, 0xe2]);

function toHex(b: Uint8Array): string {
  let s = '';
  for (let i = 0; i < b.length; i++) {
    s += (b[i] < 16 ? '0' : '') + b[i].toString(16);
  }
  return s;
}

async function keyCases(): Promise<string> {
  const enc = new util.TextEncoder();
  const gen = cryptoFramework.createSymKeyGenerator('AES128');
  const key = await gen.convertKey({ data: enc.encodeInto(AES_KEY) });
  const cipher = cryptoFramework.createCipher('AES128|ECB|PKCS7');
  await cipher.init(cryptoFramework.CryptoMode.ENCRYPT_MODE, key, null);
  const ct = await cipher.doFinal({ data: enc.encodeInto('转账 100.00 元 to 6222') });
  const mgen = cryptoFramework.createSymKeyGenerator('HMAC');
  const mkey = await mgen.convertKey({ data: MAC_KEY });
  const mac = cryptoFramework.createMac('SHA256');
  await mac.init(mkey);
  await mac.update({ data: enc.encodeInto('ORD-7|9999') });
  const tag = await mac.doFinal();
  return toHex(ct.data) + '/' + toHex(tag.data).substring(0, 32);
}

export async function asyncCases(): Promise<string[]> {
  const out: string[] = [];
  try {
    out.push('keys=' + await keyCases());
  } catch (e) {
    out.push('keys=ERR ' + (e as Error).message);
  }
  out.push('async=' + await chain());
  try {
    await Promise.reject<number>(new Error('rej'));
  } catch (e) {
    out.push('reject=' + (e as Error).message);
  }
  return out;
}
