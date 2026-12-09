// SLB-Shield 国密 SDK（鸿蒙 ArkTS，E-10）：基于系统 cryptoFramework 的 SM2 / SM3 / SM4 封装，接口统一为字节数组，
// 与服务端标准实现（OpenSSL / BouncyCastle / Node）互通。密钥不落地的场景请配合 SM4 白盒（WhiteBoxSM4.ets）或 HUKS。
import cryptoFramework from '@ohos.security.cryptoFramework';

export class SlbSm2KeyPair {
  publicKey: Uint8Array = new Uint8Array(0); // X.509 SubjectPublicKeyInfo（DER）
  privateKey: Uint8Array = new Uint8Array(0); // PKCS#8（DER）
}

export class SlbGm {
  /** SM3 摘要（32 字节） */
  static async sm3(data: Uint8Array): Promise<Uint8Array> {
    const md = cryptoFramework.createMd('SM3');
    await md.update({ data: data });
    return (await md.digest()).data;
  }

  /** HMAC-SM3 */
  static async hmacSm3(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
    const k = await cryptoFramework.createSymKeyGenerator('HMAC').convertKey({ data: key });
    const mac = cryptoFramework.createMac('SM3');
    await mac.init(k);
    await mac.update({ data: data });
    return (await mac.doFinal()).data;
  }

  private static async sm4Key(key: Uint8Array): Promise<cryptoFramework.SymKey> {
    if (key.length !== 16) {
      throw new Error('SM4 key must be 16 bytes');
    }
    return await cryptoFramework.createSymKeyGenerator('SM4_128').convertKey({ data: key });
  }

  /** SM4-CBC（PKCS7 填充） */
  static async sm4CbcEncrypt(key: Uint8Array, iv: Uint8Array, plain: Uint8Array): Promise<Uint8Array> {
    const c = cryptoFramework.createCipher('SM4_128|CBC|PKCS7');
    const p: cryptoFramework.IvParamsSpec = { algName: 'IvParamsSpec', iv: { data: iv } };
    await c.init(cryptoFramework.CryptoMode.ENCRYPT_MODE, await SlbGm.sm4Key(key), p);
    return (await c.doFinal({ data: plain })).data;
  }

  static async sm4CbcDecrypt(key: Uint8Array, iv: Uint8Array, cipher: Uint8Array): Promise<Uint8Array> {
    const c = cryptoFramework.createCipher('SM4_128|CBC|PKCS7');
    const p: cryptoFramework.IvParamsSpec = { algName: 'IvParamsSpec', iv: { data: iv } };
    await c.init(cryptoFramework.CryptoMode.DECRYPT_MODE, await SlbGm.sm4Key(key), p);
    return (await c.doFinal({ data: cipher })).data;
  }

  /** SM4-GCM：返回 密文 ‖ 标签(16) */
  static async sm4GcmEncrypt(key: Uint8Array, iv12: Uint8Array, plain: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
    const c = cryptoFramework.createCipher('SM4_128|GCM|NoPadding');
    const p: cryptoFramework.GcmParamsSpec = { algName: 'GcmParamsSpec', iv: { data: iv12 }, aad: { data: aad }, authTag: { data: new Uint8Array(16) } };
    await c.init(cryptoFramework.CryptoMode.ENCRYPT_MODE, await SlbGm.sm4Key(key), p);
    const body = await c.update({ data: plain });
    const tag = await c.doFinal(null);
    const out = new Uint8Array(body.data.length + tag.data.length);
    out.set(body.data, 0);
    out.set(tag.data, body.data.length);
    return out;
  }

  static async sm4GcmDecrypt(key: Uint8Array, iv12: Uint8Array, cipherAndTag: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
    const n = cipherAndTag.length - 16;
    const c = cryptoFramework.createCipher('SM4_128|GCM|NoPadding');
    const p: cryptoFramework.GcmParamsSpec = { algName: 'GcmParamsSpec', iv: { data: iv12 }, aad: { data: aad }, authTag: { data: cipherAndTag.slice(n) } };
    await c.init(cryptoFramework.CryptoMode.DECRYPT_MODE, await SlbGm.sm4Key(key), p);
    const body = await c.update({ data: cipherAndTag.slice(0, n) });
    await c.doFinal(null);
    return body.data;
  }

  /** 生成 SM2 密钥对（DER 编码导出） */
  static async sm2Generate(): Promise<SlbSm2KeyPair> {
    const kp = await cryptoFramework.createAsyKeyGenerator('SM2_256').generateKeyPair();
    const r = new SlbSm2KeyPair();
    r.publicKey = kp.pubKey.getEncoded().data;
    r.privateKey = kp.priKey.getEncoded().data;
    return r;
  }

  private static async sm2Keys(pub: Uint8Array | null, pri: Uint8Array | null): Promise<cryptoFramework.KeyPair> {
    return await cryptoFramework.createAsyKeyGenerator('SM2_256').convertKey(pub === null ? null : { data: pub }, pri === null ? null : { data: pri });
  }

  /** SM2 签名（SM3 摘要，默认用户标识 1234567812345678，DER 编码签名） */
  static async sm2Sign(privateKey: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
    const s = cryptoFramework.createSign('SM2_256|SM3');
    await s.init((await SlbGm.sm2Keys(null, privateKey)).priKey);
    return (await s.sign({ data: data })).data;
  }

  static async sm2Verify(publicKey: Uint8Array, data: Uint8Array, sig: Uint8Array): Promise<boolean> {
    const v = cryptoFramework.createVerify('SM2_256|SM3');
    await v.init((await SlbGm.sm2Keys(publicKey, null)).pubKey);
    return await v.verify({ data: data }, { data: sig });
  }

  /** SM2 公钥加密（GM/T 0009 ASN.1 格式密文） */
  static async sm2Encrypt(publicKey: Uint8Array, plain: Uint8Array): Promise<Uint8Array> {
    const c = cryptoFramework.createCipher('SM2_256|SM3');
    await c.init(cryptoFramework.CryptoMode.ENCRYPT_MODE, (await SlbGm.sm2Keys(publicKey, null)).pubKey, null);
    return (await c.doFinal({ data: plain })).data;
  }

  static async sm2Decrypt(privateKey: Uint8Array, cipher: Uint8Array): Promise<Uint8Array> {
    const c = cryptoFramework.createCipher('SM2_256|SM3');
    await c.init(cryptoFramework.CryptoMode.DECRYPT_MODE, (await SlbGm.sm2Keys(null, privateKey)).priKey, null);
    return (await c.doFinal({ data: cipher })).data;
  }
}
