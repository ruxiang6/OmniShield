package com.slbshield.wb;

/** 白盒分组加密（AES / SM4 通用，16 字节块） */
public interface BlockCipher {
    void encryptBlock(byte[] in, int io, byte[] out, int oo);
}
