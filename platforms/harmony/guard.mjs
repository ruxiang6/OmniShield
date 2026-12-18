// 鸿蒙 ArkTS 运行时防护（生成到 entry 模块 src/main/ets/slbshield/SlbGuard.ets，再与业务代码一起变换）。
// 只用 API 10 起就有的 @ohos.* 接口，兼容 compatibleSdkVersion 4.0.0(10) 的工程。
// 遵守华为 K 类规则：只检测、不 hook 系统库、不动态加载代码。
import { existsSync, readFileSync } from 'fs'

const ACTIONS = { ignore: 0, log: 1, report: 2, warn: 3, block: 4, exit: 5 }
export const DETS = ['debugger', 'injection', 'root', 'emulator', 'resign', 'usbDebug', 'screenCapture', 'proxy', 'vpn', 'screenShare', 'accessibility', 'multiOpen', 'integrity', 'speed', 'cloudPhone', 'attest']

export function harmonyGuard(policy, buildId, opts = {}) {
  const code = harmonyGuardCode(policy, buildId)
  return opts.atomic ? atomicVariant(code) : code
}

/**
 * 元服务（bundleType: atomicService）版本：元服务只能使用元服务 API 集，编译器会拒绝其余接口。
 *   云手机型号识别只用 productModel / brand；跳过「弱特征组合」（传感器列表、充电类型不可用）；跳过应用分身识别（appIndex 不可用，元服务也不支持分身）
 */
function atomicVariant(code) {
  const rep = (a, b) => {
    if (!code.includes(a)) throw new Error(`元服务防护生成失败：模板中找不到 ${a.slice(0, 60)}`)
    code = code.replace(a, b)
  }
  rep("(deviceInfo.productModel + '|' + deviceInfo.hardwareModel + '|' + deviceInfo.brand + '|' + deviceInfo.manufacture + '|' + deviceInfo.marketName + '|' + deviceInfo.productSeries + '|' + deviceInfo.hardwareProfile + ", "(deviceInfo.productModel + '|' + deviceInfo.brand + ")
  rep("(deviceInfo.productModel + '|' + deviceInfo.hardwareModel + '|' + deviceInfo.brand).toLowerCase()", "(deviceInfo.productModel + '|' + deviceInfo.brand).toLowerCase()")
  // 弱特征组合：从读电量开始到传感器回调结束整段换成日志
  const a = code.indexOf('    const soc: number = ')
  const b = code.indexOf('    });\n  }\n', a)
  if (a < 0 || b < 0) throw new Error('元服务防护生成失败：找不到云手机弱特征段')
  code = code.slice(0, a) + "    SlbGuard.log('cloud weak-features skipped (atomic service)');\n" + code.slice(b + '    });\n'.length)
  rep('      const info: bundleManager.BundleInfo = bundleManager.getBundleInfoForSelfSync(bundleManager.BundleFlag.GET_BUNDLE_INFO_WITH_APPLICATION);\n      const idx: number = info.appInfo.appIndex;', "      const idx: number = 0; // 元服务：appIndex 不可用，也不支持分身\n      SlbGuard.log('clone check skipped (atomic service)');")
  // 以下接口不在元服务 API 集里（编译器连不会执行的代码也检查，只能整块替换）：
  //   系统代理查询（防代理）、无障碍服务列表（防无障碍滥用）、TCP 连接（Frida 端口探测）、系统设置读取（开发者模式）、
  //   发通知（防界面劫持提醒）、HTTP 客户端证书（风控通道双向认证）、abiList（上报的设备信息）
  const block = (marker, replacement, all = false) => {
    let n = 0
    let from = 0
    for (;;) {
      const at = code.indexOf(marker, from)
      if (at < 0) break
      const open = code.indexOf('{', at + marker.length - 1)
      let depth = 0
      let end = -1
      for (let i = open; i < code.length; i++) {
        if (code[i] === '{') depth++
        else if (code[i] === '}' && --depth === 0) {
          end = i + 1
          break
        }
      }
      if (end < 0) throw new Error(`元服务防护生成失败：${marker} 括号不配对`)
      code = code.slice(0, at) + replacement + code.slice(end)
      from = at + replacement.length // 替换内容里仍含标记：从替换之后继续找，避免死循环
      n++
      if (!all) break
    }
    if (!n) throw new Error(`元服务防护生成失败：模板中找不到 ${marker}`)
  }
  block('if (SlbGuard.act(7) > 0) {', "if (SlbGuard.act(7) > 0) {\n      SlbGuard.log('proxy check skipped (atomic service)');\n    }")
  block('if (SlbGuard.act(10) > 0) {', "if (SlbGuard.act(10) > 0) {\n      SlbGuard.log('accessibility check skipped (atomic service)');\n    }")
  block('if (SlbGuard.mtlsCert.length > 0 && SlbGuard.mtlsKey.length > 0) {', "if (SlbGuard.mtlsCert.length > 0) {\n          SlbGuard.log('client cert not supported (atomic service)');\n        }")
  block('private static portProbe(port: number): void {', "private static portProbe(port: number): void {\n    SlbGuard.log('port probe skipped (atomic service) ' + port);\n  }")
  block('static devMode(): void {', "static devMode(): void {\n    SlbGuard.log('developer mode check skipped (atomic service)');\n  }")
  block('if (t === window.WindowEventType.WINDOW_HIDDEN) {', "if (t === window.WindowEventType.WINDOW_HIDDEN) {\n            SlbGuard.log('hijack notice skipped (atomic service)');\n          }", true)
  rep('b.arch = deviceInfo.abiList;', "b.arch = '';")
  return code
}

function harmonyGuardCode(policy, buildId) {
  const H = policy.harmony || {}
  const acts = DETS.map((d) => ACTIONS[H.detections?.[d]?.action ?? 'report'] ?? 2)
  const m = policy.runtime.messages
  const q = (s) => JSON.stringify(s).replace(/'/g, "\\'")
  const interval = policy.runtime.intervalSeconds || 15
  const protect = !!H.detections?.screenCapture?.protectWindows
  const srv = policy.server || {}
  const url = (srv.url || '').replace(/\/$/, '')
  const ecPub = srv.serverEcPublicKey || ''
  // 双向认证（E-08）：客户端证书 / 私钥（PEM）与只信任的服务端 CA，写进生成的源码（源码加固时与其它字符串一起加密）
  const pem = (f) => (f && existsSync(f) ? readFileSync(f, 'utf8') : '')
  const mtlsCert = pem(srv.clientCert?.cert)
  const mtlsKey = pem(srv.clientCert?.key)
  const caPem = pem(srv.ca)
  const allowA11y = (H.detections?.accessibility?.allow || []).map(String)
  const hijack = H.hijack !== false
  const clip = H.clipboardClear === true
  // 平台官方设备证明（Device Security Kit，API 12+）：只有开启时才引入 safetyDetect，未开启的工程（含兼容 API 10 的）不受影响
  const attest = !!url && (policy.attest?.harmony ?? policy.attest?.enable) === true
  return `/* SLB-Shield 运行时防护（自动生成，build ${buildId}） */${attest ? "\nimport safetyDetect from '@hms.security.safetyDetect';\nimport { BusinessError } from '@ohos.base';" : ''}
import fs from '@ohos.file.fs';
import bundleManager from '@ohos.bundle.bundleManager';
import deviceInfo from '@ohos.deviceInfo';
import promptAction from '@ohos.promptAction';
import common from '@ohos.app.ability.common';
import process from '@ohos.process';
import i18n from '@ohos.i18n';
import hilog from '@ohos.hilog';
import settings from '@ohos.settings';
import window from '@ohos.window';
import http from '@ohos.net.http';
import connection from '@ohos.net.connection';
import display from '@ohos.display';
import accessibility from '@ohos.accessibility';
import cryptoFramework from '@ohos.security.cryptoFramework';
import util from '@ohos.util';
import url from '@ohos.url';
import notificationManager from '@ohos.notificationManager';
import systemDateTime from '@ohos.systemDateTime';
import pasteboard from '@ohos.pasteboard';
import socket from '@ohos.net.socket';
import sensor from '@ohos.sensor';
import camera from '@ohos.multimedia.camera';
import batteryInfo from '@ohos.batteryInfo';

class SlbEvent {
  code: string = '';
  name: string = '';
  detail: string = '';
  action: string = '';
}

class SlbMeasure {
  fingerprint: string = '';
}

class SlbAttest {
  challenge: string = '';
  token: string = '';
  app: string = '';
  unavailable: string = '';
}

class SlbTok {
  eph: string = '';
  risks: string[] = [];
}

class SlbBody {
  eph: string = '';
  risks: string[] = [];
  buildId: string = '';
  nonce: string = '';
  challenge: string = '';
  token: string = '';
  app: string = '';
  unavailable: string = '';
  ts: number = 0;
  device: string = '';
  platform: string = 'harmony';
  arch: string = '';
  appVersion: string = '';
  channel: string = '';
  measure: SlbMeasure = new SlbMeasure();
  events: SlbEvent[] = [];
}

interface SlbWire {
  raw: string;
  sigEc: string;
}

interface SlbDet {
  action?: string;
}

interface SlbSigs {
  v?: number;
  inject?: string[];
  rootfiles?: string[];
  cloudphone?: string[];
}

interface SlbPolicy {
  detections?: Record<string, SlbDet>;
  revoked?: boolean;
  sigs?: SlbSigs;
}

interface SlbClaims {
  jti: string;
}

interface SlbData {
  nonce: string;
  token?: string;
  eph?: string;
  sk?: string;
  exp?: number;
  policy?: SlbPolicy;
  challenge?: string;
  ok?: boolean;
  reason?: string;
  unavailable?: boolean;
}

export class SlbGuard {
  /** 云端下发的外挂特征库（BK-079 / 081）：与内置特征合并，本地缓存 */
  private static sigs: SlbSigs = {};
  private static acts: number[] = [${acts.join(', ')}];
  private static fired: Set<string> = new Set<string>();
  private static ctx: common.UIAbilityContext | undefined = undefined;
  private static quitting: boolean = false;
  private static debug: boolean = ${H.debug ? 'true' : 'false'};
  private static names: string[] = [${DETS.map((d) => `'${d}'`).join(', ')}];
  private static actNames: string[] = ['ignore', 'log', 'report', 'warn', 'block', 'exit'];
  private static overrides: Record<string, SlbDet> = {};
  private static queue: SlbEvent[] = [];
  private static server: string = ${q(url)};
  private static ecPub: string = ${q(ecPub)};
  private static mtlsCert: string = ${q(mtlsCert)};
  private static mtlsKey: string = ${q(mtlsKey)};
  private static caPem: string = ${q(caPem)};
  /** 资源文件清单（C-05）：加固时写入 [类型 r=rawfile / m=media, 名称, SHA-256]；占位符未替换时不校验 */
  private static resMan: string = '__SLB_RESMAN__';
  private static buildId: string = ${q(buildId)};
  private static fp: string = '';
  private static devId: string = '';
  private static sending: boolean = false;
  private static ticks: number = 0;

  /** 诊断日志：只有测试构建（策略 harmony.debug = true）才输出到 hilog，标签 SLBShield */
  private static log(m: string): void {
    if (SlbGuard.debug) {
      hilog.warn(0x5348, 'SLBShield', '%{public}s', m);
    }
  }

  static start(ctx: common.UIAbilityContext): void {
    SlbGuard.ctx = ctx;
    // 上次从服务端拿到的处置覆盖（本地缓存），启动即生效
    try {
      const cached: string = SlbGuard.read(ctx.filesDir + '/.slbpol');
      if (cached.length > 0) {
        SlbGuard.overrides = JSON.parse(cached) as Record<string, SlbDet>;
      }
      const sg: string = SlbGuard.read(ctx.filesDir + '/.slbsig');
      if (sg.length > 0) {
        SlbGuard.sigs = JSON.parse(sg) as SlbSigs;
      }
    } catch (e) {
    }
    // 冷启动优化：onCreate 里只做最便宜的调试器检测；其余检测紧接着在 onCreate 返回后执行（仍早于用户可操作），织入的检测 3 秒内不重复
    SlbGuard.lastTick = Date.now();
    SlbGuard.tracer();
    setTimeout((): void => {
      SlbGuard.check();
      SlbGuard.resign();
      SlbGuard.devMode();
      SlbGuard.env();
      SlbGuard.clone();
      SlbGuard.speed();
      SlbGuard.cloud();
    }, 0);
    // 运行期完整性（D-17）：启动后与之后每隔一段时间复检签名指纹与安装包文件
    setTimeout((): void => {
      SlbGuard.integrity();
      SlbGuard.resources();
    }, 4000);
    // 窗口在 onCreate 之后才创建：稍后再开隐私模式 / 监听截屏
    setTimeout((): void => {
      SlbGuard.screen();
    }, 1200);
    if (SlbGuard.server.length > 0) {
      setTimeout((): void => {
        SlbGuard.pullPolicy();
        SlbGuard.flush();
      }, 2500);
      if (SlbGuard.tokenOn) {
        setTimeout((): void => {
          SlbGuard.itFetch();
        }, 3000);
      }${attest ? `
      setTimeout((): void => {
        SlbGuard.attest();
      }, 3500);` : ''}
    }
    setInterval((): void => {
      SlbGuard.check();
      SlbGuard.env();
      SlbGuard.speed();
      SlbGuard.ticks++;
      if (SlbGuard.ticks % ${Math.max(1, Math.round(600 / interval))} === 0) {
        SlbGuard.resign();
        SlbGuard.integrity();
        SlbGuard.resources();
        SlbGuard.cloud();
      }
      if (SlbGuard.server.length > 0) {
        SlbGuard.flush();
        if (SlbGuard.ticks % 40 === 0) {
          SlbGuard.pullPolicy();
        }${attest ? `
        if (SlbGuard.ticks % ${Math.max(1, Math.round(21600 / interval))} === 0) {
          SlbGuard.attest(); // 每 6 小时复证一次
        }` : ''}
      }
    }, ${interval * 1000});
  }

  private static lastTick: number = 0;
  private static hashing: boolean = false;

  /**
   * 云手机识别（D-19）：服务器上容器化运行的系统（云手机、群控）。只读接口、不需要权限：
   *   强特征：进程 cgroup 里有 docker / lxc / kubepods / containerd；设备型号 / 硬件 / 品牌等字段带云手机关键词
   *   弱特征（同时满足才判定）：传感器少于 3 个、没有摄像头、电量 100% 且一直在充电
   */
  static cloud(): void {
    if (SlbGuard.act(14) === 0) {
      return;
    }
    const tc: string = '${H.debug && H.testCloud ? String(H.testCloud).replace(/[^a-z]/g, '') : ''}'; // 只用于测试构建：用云手机特征替换输入，验证各判断分支
    const cg: string = tc === 'cgroup' ? '0::/kubepods/besteffort/pod1' : (SlbGuard.read('/proc/self/cgroup') + SlbGuard.read('/proc/1/cgroup')).toLowerCase();
    const ck: string[] = ['docker', 'lxc', 'kubepods', 'containerd'];
    for (let i: number = 0; i < ck.length; i++) {
      if (cg.indexOf(ck[i]) >= 0) {
        SlbGuard.hit(14, 'cgroup:' + ck[i]);
        return;
      }
    }
    const hw: string = (deviceInfo.productModel + '|' + deviceInfo.hardwareModel + '|' + deviceInfo.brand + '|' + deviceInfo.manufacture + '|' + deviceInfo.marketName + '|' + deviceInfo.productSeries + '|' + deviceInfo.hardwareProfile + (tc === 'model' ? '|redroid_arm64' : '')).toLowerCase();
    const hk: string[] = ['redroid', 'cloudphone', 'cloud_phone', 'cloud phone', 'vphone', 'armcloud', 'anbox', 'waydroid', 'cloudmobile'].concat(SlbGuard.sigs.cloudphone !== undefined ? SlbGuard.sigs.cloudphone : []);
    for (let i: number = 0; i < hk.length; i++) {
      if (hw.indexOf(hk[i]) >= 0) {
        SlbGuard.hit(14, 'model:' + hk[i]);
        return;
      }
    }
    let cams: number = -1;
    try {
      if (SlbGuard.ctx !== undefined) {
        cams = camera.getCameraManager(SlbGuard.ctx).getSupportedCameras().length;
      }
    } catch (e) {
      SlbGuard.log('cloud camera error ' + JSON.stringify(e));
    }
    if (tc === 'weak') {
      cams = 0;
    }
    const soc: number = tc === 'weak' ? 100 : batteryInfo.batterySOC;
    const plugged: boolean = tc === 'weak' ? true : batteryInfo.pluggedType !== batteryInfo.BatteryPluggedType.NONE;
    sensor.getSensorList().then((list: Array<sensor.Sensor>): void => {
      const n: number = tc === 'weak' ? 0 : list.length;
      SlbGuard.log('cloud sensors=' + n.toString() + ' cams=' + cams.toString() + ' soc=' + soc.toString() + ' plugged=' + plugged.toString() + ' hw=' + hw);
      if (n < 3 && cams === 0 && soc === 100 && plugged) {
        SlbGuard.hit(14, 's' + n.toString() + 'c0b100');
      }
    }).catch((e: Error): void => {
      SlbGuard.log('cloud sensor error ' + JSON.stringify(e));
    });
  }

  /** 防应用分身 / 多开（D-08）：系统「应用分身」的分身实例 appIndex 不为 0 */
  static clone(): void {
    if (SlbGuard.act(11) === 0) {
      return;
    }
    try {
      const info: bundleManager.BundleInfo = bundleManager.getBundleInfoForSelfSync(bundleManager.BundleFlag.GET_BUNDLE_INFO_WITH_APPLICATION);
      const idx: number = info.appInfo.appIndex;
      SlbGuard.log('appIndex=' + idx);
      if (idx !== undefined && idx !== null && idx > 0) {
        SlbGuard.hit(11, 'appIndex:' + idx.toString());
      }
    } catch (e) {
      SlbGuard.log('clone error ' + JSON.stringify(e));
    }
  }

  /** 资源文件逐个校验（C-05）：rawfile / media 的内容哈希与加固时记录的一致；被替换或删除即按 integrity 处置（不依赖首次运行基线） */
  static async resources(): Promise<void> {
    if (SlbGuard.act(12) === 0 || SlbGuard.ctx === undefined || SlbGuard.resMan.charAt(0) !== '[') {
      return;
    }
    try {
      const list: string[][] = JSON.parse(SlbGuard.resMan) as string[][];
      const rm = SlbGuard.ctx.resourceManager;
      for (let i = 0; i < list.length; i++) {
        const it: string[] = list[i];
        let data: Uint8Array;
        try {
          data = it[0] === 'r' ? await rm.getRawFileContent(it[1]) : await rm.getMediaByName(it[1]);
        } catch (e) {
          SlbGuard.hit(12, 'res-missing:' + it[1]);
          continue;
        }
        const md: cryptoFramework.Md = cryptoFramework.createMd('SHA256');
        await md.update({ data: data });
        const d: Uint8Array = (await md.digest()).data;
        let hx: string = '';
        for (let k = 0; k < d.length; k++) {
          hx += (d[k] < 16 ? '0' : '') + d[k].toString(16);
        }
        if (hx !== it[2]) {
          SlbGuard.hit(12, 'res-changed:' + it[1]);
        }
      }
      SlbGuard.log('resources checked ' + list.length);
    } catch (e) {
      SlbGuard.log('resources error ' + JSON.stringify(e));
    }
  }

  /** 安装包文件哈希（SHA-256，分块读，异步）。同一版本首次运行记为基线，之后不一致即判定被替换 */
  static integrity(): void {
    if (SlbGuard.act(12) === 0 || SlbGuard.ctx === undefined || SlbGuard.hashing) {
      return;
    }
    SlbGuard.hashing = true;
    const ctx: common.UIAbilityContext = SlbGuard.ctx;
    SlbGuard.hashDir(ctx.bundleCodeDir).then((h: string): void => {
      SlbGuard.hashing = false;
      if (h.length === 0) {
        SlbGuard.log('integrity: no package files');
        return;
      }
      let ver: string = '';
      try {
        // 版本号 + 系统记录的安装 / 更新时间：正常安装、升级（含同版本重装）都会重建基线；被就地替换文件不会改变它们
        const bi: bundleManager.BundleInfo = bundleManager.getBundleInfoForSelfSync(bundleManager.BundleFlag.GET_BUNDLE_INFO_DEFAULT);
        ver = bi.versionCode.toString() + '@' + bi.updateTime.toString();
      } catch (e) {
      }
      const f: string = ctx.filesDir + '/.slbint';
      const want: string = ver + ':' + h;
      const had: string = SlbGuard.read(f).trim();
      SlbGuard.log('integrity ' + want.substring(0, 24) + ' baseline ' + had.substring(0, 24));
      if (had.length === 0 || !had.startsWith(ver + ':')) {
        try {
          const fh: fs.File = fs.openSync(f, fs.OpenMode.CREATE | fs.OpenMode.WRITE_ONLY | fs.OpenMode.TRUNC);
          fs.writeSync(fh.fd, want);
          fs.closeSync(fh);
        } catch (e) {
        }
      } else if (had !== want) {
        SlbGuard.hit(12, 'package-changed');
      }
    }).catch((e: Error): void => {
      SlbGuard.log('integrity error ' + JSON.stringify(e));
      SlbGuard.hashing = false;
    });
  }

  private static async hashDir(dir: string): Promise<string> {
    const md: cryptoFramework.Md = cryptoFramework.createMd('SHA256');
    // 只列安装目录顶层（递归列子目录会被系统拒绝）：entry.hap / *.hsp 等安装包本体
    let names: string[] = [];
    try {
      names = fs.listFileSync(dir).sort();
    } catch (e) {
      SlbGuard.log('list error ' + JSON.stringify(e));
    }
    SlbGuard.log('hash dir ' + dir + ' files ' + names.length + ' ' + names.slice(0, 4).join(','));
    let n: number = 0;
    const buf: ArrayBuffer = new ArrayBuffer(262144);
    for (let i = 0; i < names.length; i++) {
      const p: string = dir + '/' + names[i];
      if (!/\.(hap|hsp)$/.test(p)) {
        continue;
      }
      let file: fs.File | undefined = undefined;
      try {
        file = fs.openSync(p, fs.OpenMode.READ_ONLY);
        await md.update({ data: new util.TextEncoder().encodeInto(names[i] + '|') });
        let off: number = 0;
        for (;;) {
          const r: number = fs.readSync(file.fd, buf, { offset: off });
          if (r <= 0) {
            break;
          }
          await md.update({ data: new Uint8Array(buf, 0, r) });
          off += r;
        }
        n++;
      } catch (e) {
      } finally {
        if (file !== undefined) {
          fs.closeSync(file);
        }
      }
    }
    if (n === 0) {
      return '';
    }
    const d: Uint8Array = (await md.digest()).data;
    let s: string = n.toString() + ':';
    for (let i = 0; i < d.length; i++) {
      s += (d[i] < 16 ? '0' : '') + d[i].toString(16);
    }
    return s;
  }

  /** 织入业务函数的检测因子：节流（3 秒内最多一次）的同步检测 */
  static tick(): void {
    const now: number = Date.now();
    if (now - SlbGuard.lastTick < 3000) {
      return;
    }
    SlbGuard.lastTick = now;
    SlbGuard.check();
  }

  /** 环境检测（异步接口）：代理 / VPN / 投屏与外接显示 / 第三方无障碍服务 */
  static env(): void {
    if (SlbGuard.act(7) > 0) {
      connection.getDefaultHttpProxy().then((p: connection.HttpProxy): void => {
        if (p !== undefined && p !== null && p.host !== undefined && p.host.length > 0) {
          SlbGuard.hit(7, p.host + ':' + p.port.toString());
        }
      }).catch((): void => {
      });
    }
    if (SlbGuard.act(8) > 0) {
      const dev: string = SlbGuard.read('/proc/net/dev');
      if (/\b(tun|ppp|ipsec|wg)\d*:/.test(dev)) {
        SlbGuard.hit(8, 'iface');
      }
      connection.getDefaultNet().then((net: connection.NetHandle): void => {
        connection.getNetCapabilities(net).then((cap: connection.NetCapabilities): void => {
          const b: number[] = cap.bearerTypes as number[];
          // NetBearType.BEARER_VPN = 4（API 12 起才有这个枚举名，按数值比较兼容 API 10）
          if (b.indexOf(4) >= 0) {
            SlbGuard.hit(8, 'bearer');
          }
        }).catch((): void => {
        });
      }).catch((): void => {
      });
    }
    if (SlbGuard.act(9) > 0) {
      display.getAllDisplays().then((ds: display.Display[]): void => {
        if (ds.length > 1) {
          SlbGuard.hit(9, 'displays:' + ds.length.toString());
        }
      }).catch((): void => {
      });
    }
    if (SlbGuard.act(10) > 0) {
      const allow: string[] = [${allowA11y.map((x) => q(x)).join(', ')}];
      accessibility.getAccessibilityExtensionList('all', 'enable').then((list: accessibility.AccessibilityAbilityInfo[]): void => {
        for (let k: number = 0; k < list.length; k++) {
          const bn: string = list[k].bundleName;
          // 系统组件（华为 / OpenHarmony 包名、hdcd 等不带点的系统进程）不算
          if (bn.indexOf('.') < 0 || bn.startsWith('com.huawei.') || bn.startsWith('com.ohos.') || allow.indexOf(bn) >= 0) {
            continue;
          }
          SlbGuard.hit(10, bn);
          break;
        }
      }).catch((): void => {
      });
    }
  }

  /** 生效的处置：服务端下发的覆盖优先 */
  private static act(det: number): number {
    const o: SlbDet | undefined = SlbGuard.overrides[SlbGuard.names[det]];
    if (o !== undefined && o.action !== undefined) {
      const i: number = SlbGuard.actNames.indexOf(o.action);
      if (i >= 0) {
        return i;
      }
    }
    return SlbGuard.acts[det];
  }

  private static device(): string {
    if (SlbGuard.devId.length > 0 || SlbGuard.ctx === undefined) {
      return SlbGuard.devId;
    }
    const f: string = SlbGuard.ctx.filesDir + '/.slbdev';
    let id: string = SlbGuard.read(f).trim();
    if (id.length < 16) {
      id = util.generateRandomUUID(true).replace(/-/g, '');
      try {
        const h: fs.File = fs.openSync(f, fs.OpenMode.CREATE | fs.OpenMode.WRITE_ONLY | fs.OpenMode.TRUNC);
        fs.writeSync(h.fd, id);
        fs.closeSync(h);
      } catch (e) {
      }
    }
    SlbGuard.devId = id;
    return id;
  }

  /** 调用服务端：响应须带 ECDSA P-256 签名且回显本次随机数，验签通过才采信 */
  private static async call(api: string, events: SlbEvent[], extra?: SlbAttest, tk?: SlbTok): Promise<SlbData | undefined> {
    const b: SlbBody = new SlbBody();
    if (tk !== undefined) {
      b.eph = tk.eph;
      b.risks = tk.risks;
    }
    if (extra !== undefined) {
      b.challenge = extra.challenge;
      b.token = extra.token;
      b.app = extra.app;
      b.unavailable = extra.unavailable;
    }
    b.buildId = SlbGuard.buildId;
    b.nonce = util.generateRandomUUID(true).replace(/-/g, '');
    b.ts = Date.now();
    b.device = SlbGuard.device();
    b.arch = deviceInfo.abiList;
    b.measure.fingerprint = SlbGuard.fp;
    b.events = events;
    try {
      b.appVersion = bundleManager.getBundleInfoForSelfSync(bundleManager.BundleFlag.GET_BUNDLE_INFO_DEFAULT).versionName;
    } catch (e) {
    }
    const req: http.HttpRequest = http.createHttp();
    // 双向认证：证书 / 私钥 / 服务端 CA 只在请求期间写进应用私有目录的临时文件（http 模块只接受文件路径），请求结束即删除
    const tmp: string = SlbGuard.ctx !== undefined && (SlbGuard.mtlsCert.length > 0 || SlbGuard.caPem.length > 0) ? SlbGuard.ctx.filesDir + '/.slbt' + b.nonce.substring(0, 12) : '';
    try {
      const hd: Record<string, string> = {};
      hd['content-type'] = 'application/json';
      const opt: http.HttpRequestOptions = {
        method: http.RequestMethod.POST,
        header: hd,
        extraData: JSON.stringify(b),
        connectTimeout: 8000,
        readTimeout: 8000,
        expectDataType: http.HttpDataType.STRING
      };
      if (tmp.length > 0) {
        fs.mkdirSync(tmp);
        if (SlbGuard.caPem.length > 0) {
          SlbGuard.writeText(tmp + '/ca.pem', SlbGuard.caPem);
          opt.caPath = tmp + '/ca.pem';
        }
        if (SlbGuard.mtlsCert.length > 0 && SlbGuard.mtlsKey.length > 0) {
          SlbGuard.writeText(tmp + '/c.pem', SlbGuard.mtlsCert);
          SlbGuard.writeText(tmp + '/k.pem', SlbGuard.mtlsKey);
          const cc: http.ClientCert = { certPath: tmp + '/c.pem', keyPath: tmp + '/k.pem', certType: http.CertType.PEM };
          opt.clientCert = cc;
        }
      }
      const resp: http.HttpResponse = await req.request(SlbGuard.server + api, opt);
      req.destroy();
      SlbGuard.rmTmp(tmp);
      if (resp.responseCode !== 200) {
        return undefined;
      }
      const w: SlbWire = JSON.parse(resp.result as string) as SlbWire;
      const b64: util.Base64Helper = new util.Base64Helper();
      const gen: cryptoFramework.AsyKeyGenerator = cryptoFramework.createAsyKeyGenerator('ECC256');
      const kp: cryptoFramework.KeyPair = await gen.convertKey({ data: b64.decodeSync(SlbGuard.ecPub) }, null);
      const v: cryptoFramework.Verify = cryptoFramework.createVerify('ECC256|SHA256');
      await v.init(kp.pubKey);
      const ok: boolean = await v.verify({ data: new util.TextEncoder().encodeInto(w.raw) }, { data: b64.decodeSync(w.sigEc) });
      if (!ok) {
        SlbGuard.log('server signature invalid');
        return undefined;
      }
      const d: SlbData = JSON.parse(w.raw) as SlbData;
      return d.nonce === b.nonce ? d : undefined;
    } catch (e) {
      SlbGuard.rmTmp(tmp);
      SlbGuard.log('server error ' + JSON.stringify(e));
      try {
        req.destroy();
      } catch (e2) {
      }
      return undefined;
    }
  }

  static flush(): void {
    if (SlbGuard.queue.length === 0 || SlbGuard.sending || SlbGuard.ecPub.length === 0) {
      return;
    }
    SlbGuard.sending = true;
    const batch: SlbEvent[] = SlbGuard.queue.slice(0, 100);
    SlbGuard.call('/api/v1/risk', batch).then((d: SlbData | undefined): void => {
      SlbGuard.sending = false;
      if (d !== undefined) {
        SlbGuard.queue.splice(0, batch.length);
        SlbGuard.log('risk sent ' + batch.length.toString());
      }
    }).catch((): void => {
      SlbGuard.sending = false;
    });
  }

${attest ? `  /**
   * 平台官方设备证明（Device Security Kit 系统完整性检测）：服务端下发一次性挑战 → checkSysIntegrity 拿到华为签名的 JWS →
   * 服务端按华为 CBG 根证书校验证书链、叶域名、签名、挑战、包名与签名证书、basicIntegrity。失败由服务端计 D23 风险；
   * 处置为「提示 / 阻断 / 退出」时本地同时执行。设备不支持或调用失败如实上报为「不可用」（不计风险，业务可按需对待）。
   */
  private static attesting: boolean = false;

  static attest(): void {
    if (SlbGuard.attesting || SlbGuard.ecPub.length === 0) {
      return;
    }
    SlbGuard.attesting = true;
    SlbGuard.attestRun().then((): void => {
      SlbGuard.attesting = false;
    }).catch((): void => {
      SlbGuard.attesting = false;
    });
  }

  private static async attestRun(): Promise<void> {
    const d: SlbData | undefined = await SlbGuard.call('/api/v1/challenge', []);
    if (d === undefined || d.challenge === undefined) {
      return;
    }
    const x: SlbAttest = new SlbAttest();
    x.challenge = d.challenge;
    try {
      x.app = bundleManager.getBundleInfoForSelfSync(bundleManager.BundleFlag.GET_BUNDLE_INFO_DEFAULT).name;
    } catch (e) {
    }
    if (!canIUse('SystemCapability.Security.SafetyDetect')) {
      x.unavailable = 'syscap';
    } else {
      try {
        const r: safetyDetect.SysIntegrityResponse = await safetyDetect.checkSysIntegrity({ nonce: d.challenge });
        x.token = r.result;
      } catch (e) {
        x.unavailable = 'error:' + ((e as BusinessError).code ?? '').toString();
      }
    }
    const v: SlbData | undefined = await SlbGuard.call('/api/v1/platform-attest', [], x);
    SlbGuard.log('attest ' + (x.unavailable.length > 0 ? 'unavailable ' + x.unavailable : JSON.stringify(v)));
    if (v !== undefined && v.ok === false && v.unavailable !== true && SlbGuard.act(15) >= 3) {
      SlbGuard.hit(15, 'attest:' + (v.reason ?? ''));
    }
  }

` : ''}  static pullPolicy(): void {
    if (SlbGuard.ecPub.length === 0) {
      return;
    }
    SlbGuard.call('/api/v1/policy', []).then((d: SlbData | undefined): void => {
      if (d === undefined || d.policy === undefined) {
        return;
      }
      if (d.policy.detections !== undefined) {
        const changed: boolean = JSON.stringify(d.policy.detections) !== JSON.stringify(SlbGuard.overrides);
        SlbGuard.overrides = d.policy.detections;
        if (changed && SlbGuard.ctx !== undefined) {
          try {
            const h: fs.File = fs.openSync(SlbGuard.ctx.filesDir + '/.slbpol', fs.OpenMode.CREATE | fs.OpenMode.WRITE_ONLY | fs.OpenMode.TRUNC);
            fs.writeSync(h.fd, JSON.stringify(d.policy.detections));
            fs.closeSync(h);
          } catch (e) {
          }
          // 新处置立即生效：重新检测一遍
          SlbGuard.check();
          SlbGuard.env();
        }
      }
      if (d.policy.sigs !== undefined && d.policy.sigs.v !== SlbGuard.sigs.v) {
        SlbGuard.sigs = d.policy.sigs;
        if (SlbGuard.ctx !== undefined) {
          try {
            const h2: fs.File = fs.openSync(SlbGuard.ctx.filesDir + '/.slbsig', fs.OpenMode.CREATE | fs.OpenMode.WRITE_ONLY | fs.OpenMode.TRUNC);
            fs.writeSync(h2.fd, JSON.stringify(d.policy.sigs));
            fs.closeSync(h2);
          } catch (e) {
          }
        }
        SlbGuard.check();
        SlbGuard.cloud();
      }
      SlbGuard.log('policy ' + JSON.stringify(d.policy));
      if (d.policy.revoked === true) {
        SlbGuard.overrides['resign'] = { action: 'block' };
        SlbGuard.hit(4, 'revoked');
      }
    }).catch((): void => {
    });
  }

  private static zh(): boolean {
    try {
      return i18n.System.getSystemLanguage().startsWith('zh');
    } catch (e) {
      return true;
    }
  }

  private static msg(kind: string, code: number): string {
    const z: boolean = SlbGuard.zh();
    let t: string = z ? ${q(m.zh.warn)} : ${q(m.en.warn)};
    if (kind === 'block') {
      t = z ? ${q(m.zh.block)} : ${q(m.en.block)};
    } else if (kind === 'title') {
      t = z ? ${q(m.zh.title)} : ${q(m.en.title)};
    }
    const c: string = 'H' + (code < 10 ? '0' : '') + code.toString();
    return t.replace('{code}', c).replace('{code}', c);
  }

  private static quit(): void {
    SlbGuard.log('quit');
    if (SlbGuard.quitting) {
      return;
    }
    SlbGuard.quitting = true;
    try {
      if (SlbGuard.ctx !== undefined) {
        SlbGuard.ctx.terminateSelf();
      }
    } catch (e) {
    }
    setTimeout((): void => {
      new process.ProcessManager().exit(0);
    }, 300);
  }

  // ── 应用完整性令牌：向风控服务器申领（ECC256 密钥协商收会话密钥），业务经 SlbIntegrity 取请求头 ──
  private static tokenOn: boolean = ${policy.integrityToken?.enable && url ? 'true' : 'false'};
  private static itTok: string = '';
  private static itSk: Uint8Array = new Uint8Array(0);
  private static itExp: number = 0;
  private static itLast: number = 0;
  private static itBusy: Promise<boolean> | undefined = undefined;

  private static utf8(s: string): Uint8Array {
    return new util.TextEncoder().encodeInto(s);
  }

  private static async hmac(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
    const k: cryptoFramework.SymKey = await cryptoFramework.createSymKeyGenerator('HMAC').convertKey({ data: key });
    const m: cryptoFramework.Mac = cryptoFramework.createMac('SHA256');
    await m.init(k);
    await m.update({ data: data });
    return (await m.doFinal()).data;
  }

  private static async hkdf(ikm: Uint8Array, salt: Uint8Array, info: string): Promise<Uint8Array> {
    const prk: Uint8Array = await SlbGuard.hmac(salt, ikm);
    const inf: Uint8Array = SlbGuard.utf8(info);
    const t: Uint8Array = new Uint8Array(inf.length + 1);
    t.set(inf, 0);
    t[inf.length] = 1;
    return await SlbGuard.hmac(prk, t);
  }

  static itFetch(): Promise<boolean> {
    if (SlbGuard.itBusy !== undefined) {
      return SlbGuard.itBusy;
    }
    const p: Promise<boolean> = SlbGuard.itFetch0().then((ok: boolean): boolean => {
      SlbGuard.itBusy = undefined;
      return ok;
    });
    SlbGuard.itBusy = p;
    return p;
  }

  private static async itFetch0(): Promise<boolean> {
    if (!SlbGuard.tokenOn) {
      return false;
    }
    const now: number = Date.now();
    if (SlbGuard.itTok.length > 0 && now < SlbGuard.itExp - (SlbGuard.itExp - SlbGuard.itLast) / 5) {
      return true;
    }
    try {
      const gen: cryptoFramework.AsyKeyGenerator = cryptoFramework.createAsyKeyGenerator('ECC256');
      const kp: cryptoFramework.KeyPair = await gen.generateKeyPair();
      const b64: util.Base64Helper = new util.Base64Helper();
      const t: SlbTok = new SlbTok();
      t.eph = b64.encodeToStringSync(kp.pubKey.getEncoded().data);
      SlbGuard.fired.forEach((k: string): void => {
        const det: number = parseInt(k.split('|')[0]);
        t.risks.push('H' + (det < 10 ? '0' : '') + det.toString());
      });
      const d: SlbData | undefined = await SlbGuard.call('/api/v1/token', [], undefined, t);
      if (d === undefined || d.ok !== true || d.token === undefined || d.eph === undefined || d.sk === undefined) {
        SlbGuard.log('token ' + (d === undefined ? 'no-response' : (d.reason ?? '')));
        return false;
      }
      const tok: string = d.token;
      let p: string = tok.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
      while (p.length % 4 !== 0) {
        p += '=';
      }
      const cl: SlbClaims = JSON.parse(new util.TextDecoder().decodeToString(b64.decodeSync(p))) as SlbClaims;
      const spub: cryptoFramework.KeyPair = await gen.convertKey({ data: b64.decodeSync(d.eph) }, null);
      const ka: cryptoFramework.KeyAgreement = cryptoFramework.createKeyAgreement('ECC256');
      const shared: cryptoFramework.DataBlob = await ka.generateSecret(kp.priKey, spub.pubKey);
      const salt: Uint8Array = SlbGuard.utf8(cl.jti);
      const kk: Uint8Array = await SlbGuard.hkdf(shared.data, salt, 'slb-token/wrap');
      // 包装格式 iv(12) | tag(16) | 密文（AES-256-GCM，附加数据 = jti）
      const blob: Uint8Array = b64.decodeSync(d.sk);
      const key: cryptoFramework.SymKey = await cryptoFramework.createSymKeyGenerator('AES256').convertKey({ data: kk });
      const c: cryptoFramework.Cipher = cryptoFramework.createCipher('AES256|GCM|NoPadding');
      const spec: cryptoFramework.GcmParamsSpec = { iv: { data: blob.slice(0, 12) }, aad: { data: salt }, authTag: { data: blob.slice(12, 28) }, algName: 'GcmParamsSpec' };
      await c.init(cryptoFramework.CryptoMode.DECRYPT_MODE, key, spec);
      const sk: cryptoFramework.DataBlob = await c.doFinal({ data: blob.slice(28) });
      SlbGuard.itSk = sk.data;
      SlbGuard.itTok = tok;
      SlbGuard.itLast = Date.now();
      SlbGuard.itExp = d.exp ?? SlbGuard.itLast + 600000;
      SlbGuard.log('token ok');
      return true;
    } catch (e) {
      SlbGuard.log('token error ' + JSON.stringify(e));
      return false;
    }
  }

  /** 当前令牌（不等待；快过期时后台刷新）；没有可用令牌返回空串 */
  static itToken(): string {
    const now: number = Date.now();
    if (SlbGuard.tokenOn && (SlbGuard.itTok.length === 0 || now > SlbGuard.itExp - (SlbGuard.itExp - SlbGuard.itLast) / 5)) {
      SlbGuard.itFetch();
    }
    return SlbGuard.itTok.length > 0 && now < SlbGuard.itExp ? SlbGuard.itTok : '';
  }

  /** 给一个请求生成请求头（令牌 + 请求签名）；没有令牌时先申领（最多一次网络请求），仍没有则返回空表 */
  static async itHeaders(method: string, target: string, body: Uint8Array): Promise<Record<string, string>> {
    const out: Record<string, string> = {};
    let tok: string = SlbGuard.itToken();
    if (tok.length === 0 && SlbGuard.tokenOn) {
      await SlbGuard.itFetch();
      tok = SlbGuard.itTok.length > 0 && Date.now() < SlbGuard.itExp ? SlbGuard.itTok : '';
    }
    if (tok.length === 0) {
      return out;
    }
    try {
      const u: url.URL = url.URL.parseURL(target);
      const path: string = (u.pathname.length > 0 ? u.pathname : '/') + (u.search.length > 0 ? u.search : '');
      const md: cryptoFramework.Md = cryptoFramework.createMd('SHA256');
      await md.update({ data: body });
      const h: Uint8Array = (await md.digest()).data;
      let hx: string = '';
      h.forEach((x: number): void => {
        hx += (x < 16 ? '0' : '') + x.toString(16);
      });
      const ts: number = Date.now();
      const mac: Uint8Array = await SlbGuard.hmac(SlbGuard.itSk, SlbGuard.utf8(ts.toString() + '\\n' + method.toUpperCase() + '\\n' + path + '\\n' + hx));
      const sig: string = new util.Base64Helper().encodeToStringSync(mac).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
      out['X-SLB-Integrity'] = tok;
      out['X-SLB-Integrity-Sig'] = ts.toString() + '.' + sig;
    } catch (e) {
      SlbGuard.log('token headers error ' + JSON.stringify(e));
    }
    return out;
  }

  private static hit(det: number, detail: string): void {
    const act: number = SlbGuard.act(det);
    SlbGuard.log('hit ' + det.toString() + ' ' + detail + ' -> ' + act.toString());
    if (act === 0) {
      return;
    }
    const key: string = det.toString() + '|' + act.toString() + '|' + detail;
    const first: boolean = !SlbGuard.fired.has(key);
    SlbGuard.fired.add(key);
    // 上报（同一检测项 + 详情只报一次）：log 以外的处置都进上报队列
    if (first && act >= 2 && SlbGuard.server.length > 0) {
      const ev: SlbEvent = new SlbEvent();
      ev.code = 'H' + (det < 10 ? '0' : '') + det.toString();
      ev.name = SlbGuard.names[det];
      ev.detail = detail.substring(0, 200);
      ev.action = SlbGuard.actNames[act];
      SlbGuard.queue.push(ev);
      if (SlbGuard.queue.length > 200) {
        SlbGuard.queue.splice(0, SlbGuard.queue.length - 200);
      }
    }
    if (act === 5) {
      SlbGuard.quit();
      return;
    }
    if (act === 4 || (act === 3 && first)) {
      const quit: boolean = act === 4;
      // 启动阶段窗口还没创建，系统提示框挂不上去：稍后再弹（界面一般 1 秒内就绪）
      setTimeout((): void => {
        SlbGuard.dialog(det, quit);
      }, 1500);
      if (quit) {
        setTimeout((): void => {
          SlbGuard.quit();
        }, 15000);
      }
    }
  }

  private static dialog(det: number, quit: boolean): void {
    {
      try {
        promptAction.showDialog({
          title: SlbGuard.msg('title', det),
          message: SlbGuard.msg(quit ? 'block' : 'warn', det),
          buttons: [{ text: 'OK', color: '#007DFF' }]
        }).then((): void => {
          if (quit) {
            SlbGuard.quit();
          }
        }).catch((): void => {
          if (quit) {
            SlbGuard.quit();
          }
        });
      } catch (e) {
        SlbGuard.log('dialog error ' + JSON.stringify(e));
        if (quit) {
          SlbGuard.quit();
        }
      }
    }
  }

  private static writeText(path: string, text: string): void {
    const h: fs.File = fs.openSync(path, fs.OpenMode.CREATE | fs.OpenMode.WRITE_ONLY | fs.OpenMode.TRUNC);
    fs.writeSync(h.fd, text);
    fs.closeSync(h);
  }

  private static rmTmp(dir: string): void {
    if (dir.length === 0) {
      return;
    }
    try {
      fs.rmdirSync(dir);
    } catch (e) {
    }
  }

  /** /proc 下的文件大小报告为 0，readTextSync 会读出空串：按块读到文件结束（内容是 ASCII） */
  private static read(path: string): string {
    let fd: number = -1;
    let out: string = '';
    try {
      fd = fs.openSync(path, fs.OpenMode.READ_ONLY).fd;
      const buf: ArrayBuffer = new ArrayBuffer(16384);
      for (let i: number = 0; i < 1024; i++) {
        const n: number = fs.readSync(fd, buf);
        if (n <= 0) {
          break;
        }
        const u: Uint8Array = new Uint8Array(buf, 0, n);
        for (let k: number = 0; k < n; k += 2048) {
          out += String.fromCharCode(...Array.from(u.subarray(k, Math.min(n, k + 2048))));
        }
      }
    } catch (e) {
      return out;
    } finally {
      if (fd >= 0) {
        try {
          fs.closeSync(fd);
        } catch (e2) {
        }
      }
    }
    return out;
  }

  private static probing: boolean = false;

  /** 本机端口有服务在监听（能连上）即命中；异步，不阻塞检测 */
  private static portProbe(port: number): void {
    if (SlbGuard.probing) {
      return;
    }
    SlbGuard.probing = true;
    const sk: socket.TCPSocket = socket.constructTCPSocketInstance();
    sk.connect({ address: { address: '127.0.0.1', port: port, family: 1 }, timeout: 800 }).then(() => {
      SlbGuard.hit(1, 'port:' + port);
      sk.close();
      SlbGuard.probing = false;
    }).catch(() => {
      sk.close().catch(() => {});
      SlbGuard.probing = false;
    });
  }

  private static exists(path: string): boolean {
    try {
      return fs.accessSync(path);
    } catch (e) {
      return false;
    }
  }

  /** 调试器（TracerPid），开销最小，冷启动时同步执行 */
  static tracer(): void {
    const status: string = SlbGuard.read('/proc/self/status');
    const i: number = status.indexOf('TracerPid:');
    if (i >= 0) {
      const v: string = status.substring(i + 10, status.indexOf('\\n', i)).trim();
      if (v !== '0' && v !== '') {
        SlbGuard.hit(0, 'tracer:' + v);
      }
    }
  }

  static check(): void {
    SlbGuard.tracer();
    const maps: string = SlbGuard.read('/proc/self/maps').toLowerCase();
    const libs: string[] = ['frida', 'gum-js', 'gadget', 'xposed', 'substrate', 'libinject', 'hook', 'lspd', 'lsposed', 'riru', 'zygisk', 'dobby', 'sandhook', 'linjector'].concat(SlbGuard.sigs.inject !== undefined ? SlbGuard.sigs.inject : []);
    // 只看可能被放进来的映射文件（/data、memfd、/tmp、存储目录）的文件名；系统分区与参数区（如 hook_param 安全标签）不参与，避免误报
    const seen: Set<string> = new Set<string>();
    const lines: string[] = maps.split('\\n');
    let found: string = '';
    for (let n: number = 0; n < lines.length && found.length === 0; n++) {
      const sp: number = lines[n].indexOf('/');
      if (sp < 0) {
        continue;
      }
      const path: string = lines[n].substring(sp).trim();
      if (seen.has(path)) {
        continue;
      }
      seen.add(path);
      if (!(path.startsWith('/data/') || path.startsWith('/memfd:') || path.startsWith('/tmp') || path.indexOf('/storage/') >= 0)) {
        continue;
      }
      const base: string = path.substring(path.lastIndexOf('/') + 1);
      for (let k: number = 0; k < libs.length; k++) {
        if (base.indexOf(libs[k]) >= 0) {
          found = libs[k] + ':' + base;
          break;
        }
      }
    }
    if (found.length > 0) {
      SlbGuard.hit(1, found);
    }
    // Frida 线程名（注入后会在本进程里起 gum-js-loop / gmain 等线程）
    try {
      const tasks: string[] = fs.listFileSync('/proc/self/task');
      for (let k: number = 0; k < tasks.length; k++) {
        const comm: string = SlbGuard.read('/proc/self/task/' + tasks[k] + '/comm').trim();
        if (comm === 'gum-js-loop' || comm === 'gmain' || comm === 'pool-frida' || comm === 'linjector') {
          SlbGuard.hit(1, 'thread:' + comm);
          break;
        }
      }
    } catch (e) {
    }
    // Frida 默认端口 27042 处于监听状态：应用读不了 /proc/net/tcp（无权限），改为尝试连接本机端口
    SlbGuard.portProbe(27042);
    const su: string[] = ['/system/bin/su', '/system/xbin/su', '/vendor/bin/su', '/sbin/su', '/data/local/tmp/su', '/system/xbin/daemonsu', '/data/adb/magisk', '/data/adb/ksu', '/data/adb/ap', '/data/adb/modules', '/system/app/Superuser', '/data/local/tmp/frida-server'].concat(SlbGuard.sigs.rootfiles !== undefined ? SlbGuard.sigs.rootfiles : []);
    for (let k: number = 0; k < su.length; k++) {
      if (SlbGuard.exists(su[k])) {
        SlbGuard.hit(2, su[k]);
        break;
      }
    }
    const mounts: string = SlbGuard.read('/proc/self/mountinfo').toLowerCase();
    if (mounts.indexOf('magisk') >= 0 || mounts.indexOf('/data/adb') >= 0) {
      SlbGuard.hit(2, 'mount');
    }
    const model: string = (deviceInfo.productModel + '|' + deviceInfo.hardwareModel + '|' + deviceInfo.brand).toLowerCase();
    if (model.indexOf('emulator') >= 0 || model.indexOf('simulator') >= 0 || model.indexOf('qemu') >= 0) {
      SlbGuard.hit(3, deviceInfo.productModel);
    }
  }

  /** 开发者模式 / USB 调试（D-02）：开发者选项处于开启状态 */
  static devMode(): void {
    if (SlbGuard.act(5) === 0 || SlbGuard.ctx === undefined) {
      return;
    }
    try {
      const v: string = settings.getValueSync(SlbGuard.ctx, settings.general.DEVELOPMENT_SETTINGS_STATUS, '0');
      SlbGuard.log('developer=' + v);
      if (v === '1' || v === 'true') {
        SlbGuard.hit(5, 'developer');
      }
    } catch (e) {
      SlbGuard.log('devMode error ' + JSON.stringify(e));
    }
  }

  /** 防截屏 / 录屏（D-09）：窗口隐私模式（截屏、录屏得到黑屏）+ 截屏事件 */
  static screen(): void {
    if (SlbGuard.ctx === undefined) {
      return;
    }
    window.getLastWindow(SlbGuard.ctx).then((w: window.Window): void => {
      if (${protect ? 'true' : 'false'}) {
        w.setWindowPrivacyMode(true).then((): void => {
          SlbGuard.log('privacy mode on');
        }).catch((e: Error): void => {
          SlbGuard.log('privacy mode error ' + JSON.stringify(e));
        });
      }
      if (SlbGuard.act(6) > 0) {
        w.on('screenshot', (): void => {
          SlbGuard.hit(6, 'screenshot');
        });
      }
      // 防界面劫持（D-13）：应用窗口被切到后台 / 被其他界面盖住时提示用户
      if (${hijack ? 'true' : 'false'}) {
${H.hijackRequestNotify ? `        // 可选：首次启动请求通知权限（提示走系统通知；用户未开启通知时只能退回 toast，后台多数系统不显示）
        const nc: common.UIAbilityContext | undefined = SlbGuard.ctx;
        if (nc !== undefined && SlbGuard.read(nc.filesDir + '/.slbntf').length === 0) {
          try {
            const h: fs.File = fs.openSync(nc.filesDir + '/.slbntf', fs.OpenMode.CREATE | fs.OpenMode.WRITE_ONLY);
            fs.writeSync(h.fd, '1');
            fs.closeSync(h);
          } catch (e) {
          }
          notificationManager.requestEnableNotification().catch((): void => {
          });
        }` : ''}
        w.on('windowEvent', (t: window.WindowEventType): void => {
          SlbGuard.log('windowEvent ' + t.toString());
          // 窗口被切到后台 / 被其他应用盖住（隐藏）：发一条系统通知提醒用户（应用转后台后系统不再显示它的 toast）
          if (t === window.WindowEventType.WINDOW_HIDDEN) {
            const z: boolean = SlbGuard.zh();
            const text: string = z ? ${q(H.hijackMessage?.zh || '应用已进入后台运行，请注意辨别当前界面，谨防仿冒界面骗取信息')} : ${q(H.hijackMessage?.en || 'The app is now in the background. Beware of fake screens asking for your information.')};
            notificationManager.publish({
              id: 0x5348,
              content: {
                notificationContentType: notificationManager.ContentType.NOTIFICATION_CONTENT_BASIC_TEXT,
                normal: { title: z ? '安全提示' : 'Security Notice', text: text }
              }
            }).then((): void => {
              SlbGuard.log('hijack notice sent');
            }).catch((e: Error): void => {
              SlbGuard.log('hijack notice error ' + JSON.stringify(e));
            });
            try {
              promptAction.showToast({ message: text, duration: 3000 });
            } catch (e) {
            }
          }
        });
      }
      // 防泄露（E-02，可选）：转后台时清空剪贴板
      if (${clip ? 'true' : 'false'}) {
        w.on('windowEvent', (t: window.WindowEventType): void => {
          if (t === window.WindowEventType.WINDOW_HIDDEN) {
            try {
              pasteboard.getSystemPasteboard().clearData().catch((): void => {
              });
              SlbGuard.log('clipboard cleared');
            } catch (e) {
            }
          }
        });
      }
    }).catch((e: Error): void => {
      SlbGuard.log('window error ' + JSON.stringify(e));
    });
  }

  private static spdWall: number = -1;
  private static spdKern: number = -1;

  /** 防变速器（D-14）：应用看到的时间（Date.now，变速器在进程内 hook 的就是它）与内核写文件时打的修改时间比对，速率偏离超过 30% 即命中。
   * 两者都是墙上时间：用户手动改系统时间时同时变化，不会误报 */
  static speed(): void {
    if (SlbGuard.act(13) === 0 || SlbGuard.ctx === undefined) {
      return;
    }
    const f: string = SlbGuard.ctx.filesDir + '/.slbclk';
    let kern: number = -1;
    try {
      const h: fs.File = fs.openSync(f, fs.OpenMode.CREATE | fs.OpenMode.WRITE_ONLY | fs.OpenMode.TRUNC);
      fs.writeSync(h.fd, 'x');
      fs.closeSync(h);
      kern = fs.statSync(f).mtime * 1000;
    } catch (e) {
      SlbGuard.log('speed stat error ' + JSON.stringify(e));
      return;
    }
    const wall: number = Date.now();
    if (SlbGuard.spdWall >= 0) {
      const dw: number = wall - SlbGuard.spdWall;
      const dk: number = kern - SlbGuard.spdKern;
      // 文件时间是秒级：间隔至少 20 秒再比，误差 < 10%
      if (dk < 20000) {
        return;
      }
      const ratio: number = dw / dk;
      SlbGuard.log('speed ratio ' + ratio.toFixed(3));
      if (ratio > 1.3 || ratio < 0.7) {
        SlbGuard.hit(13, 'ratio:' + ratio.toFixed(2));
      }
    }
    SlbGuard.spdWall = wall;
    SlbGuard.spdKern = kern;
  }

  static resign(): void {
    const want: string = ${q(H.fingerprint || '')};
    SlbGuard.log('resign check, configured=' + (want.length > 0).toString());
    try {
      if (want.length === 0) {
        SlbGuard.fp = bundleManager.getBundleInfoForSelfSync(bundleManager.BundleFlag.GET_BUNDLE_INFO_WITH_SIGNATURE_INFO).signatureInfo.fingerprint;
        return;
      }
      const info: bundleManager.BundleInfo = bundleManager.getBundleInfoForSelfSync(bundleManager.BundleFlag.GET_BUNDLE_INFO_WITH_SIGNATURE_INFO);
      SlbGuard.log('fingerprint=' + info.signatureInfo.fingerprint);
      SlbGuard.fp = info.signatureInfo.fingerprint;
      if (info.signatureInfo.fingerprint !== want) {
        SlbGuard.hit(4, info.signatureInfo.fingerprint);
      }
    } catch (e) {
      SlbGuard.log('resign error ' + JSON.stringify(e));
      if (want.length > 0) {
        SlbGuard.hit(4, 'unavailable');
      }
    }
  }
}
`
}
