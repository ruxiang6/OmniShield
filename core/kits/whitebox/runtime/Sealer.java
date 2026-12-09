package com.slbshield.wb;

/** 白盒加密（AES / SM4 通用）：返回 nonce(12) ‖ CTR 密文 */
public interface Sealer {
    byte[] seal(byte[] plain);
}
