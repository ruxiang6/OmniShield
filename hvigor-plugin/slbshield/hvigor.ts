// SLB-Shield 鸿蒙构建插件（hvigor）：DevEco / 命令行构建时自动加固，产物直接替换为加固版。
//
// 接入（安装脚本会自动完成）：工程根目录 hvigorfile.ts
//   import { appTasks } from '@ohos/hvigor-ohos-plugin';
//   import { slbShield } from './slbshield/hvigor';
//   export default { system: appTasks, plugins: [slbShield()] }
//
// 流程：
//   1. 构建模式 / 产品从 hvigor 参数读取（DevEco 界面构建走常驻 daemon，进程命令行里没有 -p 参数）
//   2. 每个出包模块（HAP、HSP）在各自「签名」任务之后多一个 SlbShieldHarden 任务；打包 .app 前再确认一次
//   3. 第一次执行时把整个工程复制到临时目录，按本次的产品 / 模式做源码加固并编译（客户源码不改动）
//   4. 把加固后的 HAP / HSP 覆盖到各模块输出目录，并逐个核对：本模块输出目录里的每个安装包都必须与加固产物一致，否则构建失败
//   5. 构建结束删除临时目录（里面有源码副本）
// 配置：slbshield/config.json；策略（可选）：slbshield/policy.json；报告：slbshield/reports/；构建记录：slbshield/records/
import { hvigor } from '@ohos/hvigor';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as crypto from 'crypto';
import { spawnSync } from 'child_process';

interface ShieldConfig {
  enable: boolean;
  buildModes: string[];
  policy: string;
  failOnError: boolean;
  keepWork: boolean;
  nativeObfuscation?: string;
  keyFunctions?: string[];
}

interface HardenResult {
  ok: boolean;
  work: string;
  report: string;
  message: string;
}

const TAG = '[SLB-Shield]';
const PKG = /\.(hap|hsp)$/;

function readConfig(home: string): ShieldConfig {
  const def: ShieldConfig = { enable: true, buildModes: ['release'], policy: 'policy.json', failOnError: true, keepWork: false };
  try {
    return { ...def, ...JSON.parse(fs.readFileSync(path.join(home, 'config.json'), 'utf8')) };
  } catch (e) {
    return def;
  }
}

/** DevEco 安装目录：由 hvigor 自身所在位置推出（…/tools/hvigor/…），也可用环境变量 DEVECO_HOME 指定 */
function devecoHome(): string {
  if (process.env.DEVECO_HOME && fs.existsSync(path.join(process.env.DEVECO_HOME, 'tools'))) {
    return process.env.DEVECO_HOME;
  }
  const probes: string[] = [];
  try {
    probes.push(require.resolve('@ohos/hvigor'));
  } catch (e) {
  }
  probes.push(process.execPath);
  for (const p of probes) {
    const i = p.replace(/\\/g, '/').indexOf('/tools/');
    if (i > 0) {
      return p.slice(0, i);
    }
  }
  return '';
}

function sha(f: string): string {
  return crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
}

/** 目录下所有 outputs 里的安装包（相对 base 的路径） */
function packages(base: string): string[] {
  const out: string[] = [];
  const walk = (d: string): void => {
    if (!fs.existsSync(d)) {
      return;
    }
    for (const e of fs.readdirSync(d)) {
      const p = path.join(d, e);
      if (fs.statSync(p).isDirectory()) {
        walk(p);
      } else if (PKG.test(e) && /[\\/]outputs[\\/]/.test(p)) {
        out.push(path.relative(base, p));
      }
    }
  };
  walk(base);
  return out;
}

/** 模块类型（module.json5 的 type）：entry / feature 出 HAP，shared 出 HSP，har 不出安装包 */
function moduleType(modulePath: string): string {
  try {
    const t = fs.readFileSync(path.join(modulePath, 'src', 'main', 'module.json5'), 'utf8');
    return (/"?type"?\s*:\s*['"](\w+)['"]/.exec(t) || ['', ''])[1];
  } catch (e) {
    return '';
  }
}

/** 模块 build-profile.json5 里的 target 名（签名任务名为 <target>@SignHap / <target>@SignHsp） */
function targets(modulePath: string): string[] {
  try {
    const t = fs.readFileSync(path.join(modulePath, 'build-profile.json5'), 'utf8');
    const block = /"?targets"?\s*:\s*\[([\s\S]*?)\]\s*[,}]/.exec(t);
    const names = block ? Array.from(block[1].matchAll(/"?name"?\s*:\s*['"]([^'"]+)['"]/g)).map((m) => m[1]) : [];
    return names.length ? names : ['default'];
  } catch (e) {
    return ['default'];
  }
}

export function slbShield(): any {
  return {
    pluginId: 'slbShield',
    apply(root: any): void {
      // 加固内部的编译也会加载本插件：内部编译不再加固
      if (process.env.SLBSHIELD_INNER) {
        return;
      }
      const rootDir: string = root.getNodePath();
      const home = path.join(rootDir, 'slbshield');
      const cfg = readConfig(home);
      if (!cfg.enable) {
        console.log(`${TAG} 已关闭（slbshield/config.json enable=false）`);
        return;
      }
      const param = hvigor.getParameter();
      const start = param.getStartParams() as any;
      if (start && (start.hotReloadBuild || start.hotCompile)) {
        return; // 热重载 / 预览编译：不加固
      }
      const entry: string[] = hvigor.getCommandEntryTask() || [];
      const mode: string = param.getExtParam('buildMode') || (entry.some((t) => /assembleApp/.test(t)) ? 'release' : 'debug');
      const product: string = param.getExtParam('product') || 'default';
      if (cfg.buildModes.indexOf(mode) < 0) {
        console.log(`${TAG} 本次为 ${mode} 构建，不加固（只在 ${cfg.buildModes.join(' / ')} 构建时加固，见 slbshield/config.json）`);
        return;
      }
      const buildStart = Date.now(); // 本次构建开始时间（核对只针对本次构建、本产品产出的安装包）
      const work = path.join(os.tmpdir(), 'slbshield-' + crypto.createHash('sha256').update(rootDir).digest('hex').slice(0, 12));
      let result: HardenResult | null = null;

      const harden = (): HardenResult => {
        const engine = path.join(home, 'engine', 'shield.mjs');
        if (!fs.existsSync(engine)) {
          return { ok: false, work, report: '', message: '缺少 slbshield/engine（请重新运行安装脚本）' };
        }
        const deveco = devecoHome();
        const args = [engine, 'harden', rootDir, '--out', work, '--target', 'harmony', '--no-baseline'];
        const pol = path.join(home, cfg.policy || 'policy.json');
        if (fs.existsSync(pol)) {
          args.push('--policy', pol);
        }
        // 原生代码（C/C++）编译器级混淆：all（默认，有性能损耗）/ key（只混淆关键函数）/ off
        const nobf = cfg.nativeObfuscation || 'all';
        if (nobf === 'all' || nobf === 'key' || nobf === 'off') {
          args.push('--native-obf', nobf);
          if (nobf === 'key') {
            const kf = (cfg.keyFunctions || []).filter((x: string) => /^[\w*?:.$~]{1,120}$/.test(x));
            if (kf.length === 0) {
              return { ok: false, work, report: '', message: 'slbshield/config.json 里 nativeObfuscation 为 key，但 keyFunctions 为空：请列出关键函数，或改为 all / off' };
            }
            args.push('--key-funcs', kf.join(','));
          }
          if (nobf === 'all') {
            console.log(`${TAG} 原生代码全部混淆（最强）：原生代码运行会变慢约 1～2 倍；性能敏感可在 slbshield/config.json 设 nativeObfuscation = "key" 并列出 keyFunctions`);
          }
        }
        const env: NodeJS.ProcessEnv = {
          ...process.env,
          SLBSHIELD_INNER: '1',
          SHIELD_HARMONY_PRODUCT: product,
          SHIELD_HARMONY_BUILDMODE: mode,
          SHIELD_BUILDS_DIR: path.join(home, 'records'),
          SHIELD_REPORTS_DIR: path.join(home, 'reports')
        };
        if (deveco) {
          env.DEVECO_HOME = deveco;
          env.DEVECO_STUDIO_HOME = deveco;
          env.DEVECO_SDK_HOME = env.DEVECO_SDK_HOME || path.join(deveco, 'sdk');
        }
        console.log(`${TAG} 开始加固（产品 ${product}，${mode} 构建；整个工程在临时目录处理，源码不改动）…`);
        const t0 = Date.now();
        const r = spawnSync(process.execPath, args, { env, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
        const out = (r.stdout || '') + (r.stderr || '');
        for (const line of out.split('\n')) {
          if (/✔|✖|!|报告|build=/.test(line)) {
            console.log(`${TAG} ${line.trim()}`);
          }
        }
        const report = (/报告[：:]\s*(\S+\.html)/.exec(out) || [])[1] || '';
        if (r.status !== 0) {
          return { ok: false, work, report, message: out.split('\n').filter((l) => l.trim()).slice(-15).join('\n') };
        }
        console.log(`${TAG} 加固完成，用时 ${Math.round((Date.now() - t0) / 1000)} 秒${report ? '；报告：' + report : ''}`);
        return { ok: true, work, report, message: '' };
      };

      const cleanup = (): void => {
        if (!cfg.keepWork && fs.existsSync(work)) {
          fs.rmSync(work, { recursive: true, force: true });
        }
      };
      const fail = (msg: string): void => {
        cleanup(); // 失败时也删除临时目录（含源码副本）
        if (cfg.failOnError) {
          throw new Error(`${TAG} ${msg}`);
        }
        console.warn(`${TAG} ${msg}\n${TAG} failOnError=false：输出未加固的原包`);
      };

      /** 把本模块输出目录里的安装包替换为加固版，并逐个核对；任何一个没能替换都算失败 */
      const replace = (node: any): void => {
        if (result === null) {
          result = harden();
        }
        if (!result.ok) {
          fail(`加固失败：\n${result.message}`);
          return;
        }
        const mp: string = node.getNodePath();
        const rel = path.relative(rootDir, mp);
        const dst = path.join(mp, 'build');
        const src = path.join(result.work, rel, 'build');
        const hardened = new Map<string, string>();
        for (const f of packages(src)) {
          if (f.split(/[\\/]/)[0] === product) {
            hardened.set(f, path.join(src, f));
          }
        }
        let n = 0;
        for (const [f, from] of hardened) {
          const to = path.join(dst, f);
          fs.mkdirSync(path.dirname(to), { recursive: true });
          fs.copyFileSync(from, to);
          n++;
        }
        const missing: string[] = [];
        let checked = 0;
        for (const f of packages(dst)) {
          // 只核对本产品（build/<产品>/outputs/…）、本次构建写出的安装包；其他产品或之前构建留下的旧产物不算
          if (f.split(/[\\/]/)[0] !== product || fs.statSync(path.join(dst, f)).mtimeMs < buildStart) {
            continue;
          }
          checked++;
          const from = hardened.get(f);
          if (!from || sha(from) !== sha(path.join(dst, f))) {
            missing.push(f);
          }
        }
        // 一个本次构建的安装包都没核对到（输出目录结构与预期不同）：不能当作成功
        if (checked === 0) {
          fail(`模块 ${node.getNodeName()} 在 build/${product}/outputs 下没有找到本次构建的安装包，无法确认已替换为加固版`);
          return;
        }
        if (missing.length) {
          fail(`模块 ${node.getNodeName()} 有 ${missing.length} 个安装包没有对应的加固产物，未能替换：${missing.join('、')}（产品 ${product}）`);
          return;
        }
        console.log(`${TAG} 模块 ${node.getNodeName()}：${n} 个安装包已替换为加固版并逐个核对一致`);
      };

      hvigor.nodesEvaluated(() => {
        const mods: any[] = [];
        root.subNodes((node: any) => {
          // 按模块类型挂到它本来就会执行的签名任务后面（不能让构建多跑本不该跑的任务，例如 HSP 模块的 SignHap）
          const type = moduleType(node.getNodePath());
          const kind = type === 'shared' ? 'Hsp' : type === 'entry' || type === 'feature' ? 'Hap' : '';
          if (!kind) {
            return;
          }
          for (const t of targets(node.getNodePath())) {
            const sign = `${t}@Sign${kind}`;
            const assemble = `assemble${kind}`;
            if (!node.getTaskByName(sign) || !node.getTaskByName(assemble)) {
              continue;
            }
            mods.push(node);
            node.registerTask({
              name: 'SlbShieldHarden',
              dependencies: [sign],
              postDependencies: [assemble],
              run: (): void => replace(node)
            });
            break;
          }
        });
        // 打包 .app（上架应用市场）前：所有出包模块都必须已替换为加固版并核对一致，不依赖任务调度顺序
        for (const name of ['default@PackageApp', 'PackageApp']) {
          const t = root.getTaskByName(name);
          if (t && typeof t.beforeRun === 'function') {
            t.beforeRun((): void => {
              console.log(`${TAG} 打包 .app 前确认：全部模块均为加固版`);
              for (const n of mods) {
                replace(n);
              }
            });
            break;
          }
        }
      });
      // 构建结束：删除临时目录（含源码副本）
      hvigor.buildFinished((): void => cleanup());
    }
  };
}
