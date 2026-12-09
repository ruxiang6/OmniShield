package com.slbshield.wb;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Map;
import java.util.TreeMap;

/**
 * SLB-Shield 关键交易数据防篡改（E-07）：用户确认交易时，对收款人、金额、订单号等字段计算白盒 CMAC（AES 或 SM4，密钥不在 App 里），
 * 服务端用真实密钥重算核对——字段在本机被 hook / 注入改动，或在传输中被改，都会核对失败。
 * 规范串：SLBTX1&k1=v1&k2=v2（键按字典序，值中 % & = 转义）&_ts=毫秒&_n=随机数&_c=服务端挑战值；输出 ts.nonce.mac（mac 为 32 位十六进制）
 */
public final class TxSign {
    private TxSign() {}

    static String esc(String s) {
        return s.replace("%", "%25").replace("&", "%26").replace("=", "%3D");
    }

    public static String canonical(Map<String, String> fields, long ts, String nonce, String challenge) {
        StringBuilder sb = new StringBuilder("SLBTX1");
        for (Map.Entry<String, String> e : new TreeMap<>(fields).entrySet()) sb.append('&').append(esc(e.getKey())).append('=').append(esc(e.getValue() == null ? "" : e.getValue()));
        sb.append("&_ts=").append(ts).append("&_n=").append(nonce).append("&_c=").append(esc(challenge == null ? "" : challenge));
        return sb.toString();
    }

    /** 白盒 CMAC（NIST SP 800-38B） */
    public static byte[] cmac(BlockCipher c, byte[] msg) {
        byte[] l = new byte[16], k1 = new byte[16], k2 = new byte[16];
        c.encryptBlock(new byte[16], 0, l, 0);
        shift(l, k1);
        shift(k1, k2);
        int n = Math.max(1, (msg.length + 15) / 16);
        boolean full = msg.length > 0 && msg.length % 16 == 0;
        byte[] x = new byte[16], blk = new byte[16];
        for (int i = 0; i < n; i++) {
            int off = i * 16;
            if (i == n - 1) {
                java.util.Arrays.fill(blk, (byte) 0);
                int len = msg.length - off;
                System.arraycopy(msg, off, blk, 0, Math.max(0, len));
                if (full) for (int k = 0; k < 16; k++) blk[k] ^= k1[k];
                else {
                    blk[Math.max(0, len)] = (byte) 0x80;
                    for (int k = 0; k < 16; k++) blk[k] ^= k2[k];
                }
            } else System.arraycopy(msg, off, blk, 0, 16);
            for (int k = 0; k < 16; k++) blk[k] ^= x[k];
            c.encryptBlock(blk, 0, x, 0);
        }
        return x;
    }

    private static void shift(byte[] in, byte[] out) {
        int carry = 0;
        for (int i = 15; i >= 0; i--) {
            int b = in[i] & 0xff;
            out[i] = (byte) ((b << 1) | carry);
            carry = b >>> 7;
        }
        if ((in[0] & 0x80) != 0) out[15] ^= (byte) 0x87;
    }

    /** 对交易字段签名：返回 ts.nonce.mac，随交易一起提交 */
    public static String sign(BlockCipher c, Map<String, String> fields, String challenge) {
        long ts = System.currentTimeMillis();
        byte[] r = new byte[8];
        new SecureRandom().nextBytes(r);
        StringBuilder nonce = new StringBuilder();
        for (byte b : r) nonce.append(String.format("%02x", b));
        byte[] mac = cmac(c, canonical(fields, ts, nonce.toString(), challenge).getBytes(StandardCharsets.UTF_8));
        StringBuilder hex = new StringBuilder();
        for (byte b : mac) hex.append(String.format("%02x", b));
        return ts + "." + nonce + "." + hex;
    }
}
