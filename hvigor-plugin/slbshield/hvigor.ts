// SLB-Shield 鸿蒙构建插件（hvigor）：DevEco / 命令行构建 HAP 时自动加固，产物直接替换为加固版。
//
// 接入（安装脚本会自动完成）：工程根目录 hvigorfile.ts
//   import { appTasks } from '@ohos/hvigor-ohos-plugin';
//   import { slbShield } from './slbshield/hvigor';
//   export default { system: appTasks, plugins: [slbShield()] }
//
// 流程：每个 HAP 模块在「签名 HAP」之后、「assembleHap」之前多一个 SlbShieldHarden 任务。
//   第一次执行时把整个工程复制到临时目录做源码加固并编译（客户源码不改动），之后各模块把加固后的 HAP / HSP 覆盖到自己的输出目录。
// 配置：slbshield/config.json（是否启用、在哪些构建模式下加固、策略文件），策略：slbshield/policy.json（可选）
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
}

interface HardenResult {
  ok: boolean;
  work: string;
  report: string;
  message: string;
}

const TAG = '[SLB-Shield]';

function readConfig(home: string): ShieldConfig {
  const def: ShieldConfig = { enable: true, buildModes: ['release'], policy: 'policy.json', failOnError: true };
  try {
    const raw = JSON.parse(fs.readFileSync(path.join(home, 'config.json'), 'utf8'));
    return { ...def, ...raw };
  } catch (e) {
    return def;
  }
}

/** 本次构建模式：命令行 -p buildMode=xxx（DevEco 运行 / 调试为 debug，Build App 为 release） */
function buildMode(): string {
  for (const a of process.argv) {
    const m = /(?:^|[\s,])buildMode=(\w+)/.exec(a);
    if (m) {
      return m[1];
    }
  }
  return process.argv.some((a) => /assembleApp/.test(a)) ? 'release' : 'debug';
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
    const norm = p.replace(/\\/g, '/');
    const i = norm.indexOf('/tools/');
    if (i > 0) {
      return p.slice(0, i);
    }
  }
  return '';
}

function harden(root: string, home: string, cfg: ShieldConfig): HardenResult {
  const work = path.join(os.tmpdir(), 'slbshield-' + crypto.createHash('sha256').update(root).digest('hex').slice(0, 12));
  const engine = path.join(home, 'engine', 'shield.mjs');
  if (!fs.existsSync(engine)) {
    return { ok: false, work, report: '', message: '缺少 slbshield/engine（请重新运行安装脚本）' };
  }
  const deveco = devecoHome();
  const args = [engine, 'harden', root, '--out', work, '--target', 'harmony', '--no-baseline'];
  const pol = path.join(home, cfg.policy || 'policy.json');
  if (fs.existsSync(pol)) {
    args.push('--policy', pol);
  }
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    SLBSHIELD_INNER: '1',
    SHIELD_BUILDS_DIR: path.join(home, 'records'),
    SHIELD_REPORTS_DIR: path.join(home, 'reports')
  };
  if (deveco) {
    env.DEVECO_HOME = deveco;
    env.DEVECO_STUDIO_HOME = deveco;
    env.DEVECO_SDK_HOME = env.DEVECO_SDK_HOME || path.join(deveco, 'sdk');
  }
  console.log(`${TAG} 开始加固（整个工程在临时目录 ${work} 处理，源码不改动）…`);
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
}

/** 把加固工程里本模块的 HAP / HSP 覆盖到原工程本模块的输出目录 */
function copyOutputs(res: HardenResult, root: string, modulePath: string): number {
  const rel = path.relative(root, modulePath);
  const src = path.join(res.work, rel, 'build');
  const dst = path.join(modulePath, 'build');
  let n = 0;
  const walk = (d: string): void => {
    if (!fs.existsSync(d)) {
      return;
    }
    for (const e of fs.readdirSync(d)) {
      const p = path.join(d, e);
      if (fs.statSync(p).isDirectory()) {
        walk(p);
      } else if (/[\\/]outputs[\\/]/.test(p) && /\.(hap|hsp)$/.test(e)) {
        const to = path.join(dst, path.relative(src, p));
        fs.mkdirSync(path.dirname(to), { recursive: true });
        fs.copyFileSync(p, to);
        n++;
      }
    }
  };
  walk(src);
  return n;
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
      const mode = buildMode();
      if (cfg.buildModes.indexOf(mode) < 0) {
        console.log(`${TAG} 本次为 ${mode} 构建，不加固（只在 ${cfg.buildModes.join(' / ')} 构建时加固，见 slbshield/config.json）`);
        return;
      }
      let result: HardenResult | null = null;
      const copied: Set<string> = new Set<string>();
      // 加固一次（整个工程），并把指定模块的产物替换为加固版；多个入口（模块任务、打包 .app 之前）都走这里，只加固一次
      const ensure = (node: any): void => {
        if (result === null) {
          result = harden(rootDir, home, cfg);
        }
        if (!result.ok) {
          const msg = `${TAG} 加固失败：\n${result.message}`;
          if (cfg.failOnError) {
            throw new Error(msg);
          }
          console.warn(msg + `\n${TAG} failOnError=false：输出未加固的原包`);
          return;
        }
        const mp: string = node.getNodePath();
        if (copied.has(mp)) {
          return;
        }
        copied.add(mp);
        const n = copyOutputs(result, rootDir, mp);
        console.log(`${TAG} 模块 ${node.getNodeName()}：${n} 个加固后的安装包已替换到 build 输出目录`);
      };
      hvigor.nodesEvaluated(() => {
        const haps: any[] = [];
        root.subNodes((node: any) => {
          if (!node.getTaskByName('default@SignHap') || !node.getTaskByName('assembleHap')) {
            return;
          }
          haps.push(node);
          node.registerTask({
            name: 'SlbShieldHarden',
            dependencies: ['default@SignHap'],
            postDependencies: ['assembleHap'],
            run: (): void => ensure(node)
          });
        });
        // 打包 .app（上架应用市场）前：确保所有模块都已替换为加固版，不依赖任务调度顺序
        for (const name of ['default@PackageApp', 'PackageApp']) {
          const t = root.getTaskByName(name);
          if (t && typeof t.beforeRun === 'function') {
            t.beforeRun((): void => {
              console.log(`${TAG} 打包 .app 前确认：全部模块均为加固版`);
              for (const n of haps) {
                ensure(n);
              }
            });
            break;
          }
        }
      });
    }
  };
}
