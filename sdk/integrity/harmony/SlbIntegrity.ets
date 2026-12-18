// @slb-integrity-stub
// SLB-Shield 应用完整性令牌 · 鸿蒙业务接口（占位实现）。拷进 entry 模块任意目录（如 src/main/ets/common/SlbIntegrity.ets），业务代码 import 使用。
// 源码加固（integrityToken.enable）时，带上面这行标记的文件会被换成真实实现（调用防护代码申领令牌、计算请求签名）；未加固时：
//   available() 为 false，token() 为空串，headers() 返回空表。
//   const h: Record<string, string> = await SlbIntegrity.headers('POST', url, bodyBytes);  // 逐个加进请求头
export class SlbIntegrity {
  static available(): boolean {
    return false;
  }

  static token(): string {
    return '';
  }

  static async headers(method: string, target: string, body: Uint8Array): Promise<Record<string, string>> {
    const out: Record<string, string> = {};
    return out;
  }
}
