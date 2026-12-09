package com.slbshield.wb;

/**
 * SLB-Shield 密钥白盒（AES-128，查表实现）：表由加固平台按应用生成，表里没有密钥；只能加密（服务端用普通 AES 解密）。
 * 用法：WhiteBox wb = new WhiteBox(表字节);  byte[] c = wb.seal(明文);  // c = nonce(12) ‖ CTR 密文
 */
public final class WhiteBox implements Sealer, BlockCipher {
    private static final int[] SR = {0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11};
    private static final int TT = 4, XT = 4 + 9 * 16 * 256 * 4, FT = XT + 9 * 4 * 8 * 3 * 256, SIZE = FT + 16 * 256;
    private final int[] tt = new int[9 * 16 * 256];
    private final byte[] xt = new byte[9 * 4 * 8 * 3 * 256];
    private final byte[] ft = new byte[16 * 256];

    public WhiteBox(byte[] t) {
        if (t == null || t.length != SIZE || (t[0] & 0xff | (t[1] & 0xff) << 8 | (t[2] & 0xff) << 16 | (t[3] & 0xff) << 24) != 0x31414257)
            throw new IllegalArgumentException("whitebox table");
        for (int i = 0; i < tt.length; i++) {
            int o = TT + i * 4;
            tt[i] = t[o] & 0xff | (t[o + 1] & 0xff) << 8 | (t[o + 2] & 0xff) << 16 | (t[o + 3] & 0xff) << 24;
        }
        System.arraycopy(t, XT, xt, 0, xt.length);
        System.arraycopy(t, FT, ft, 0, ft.length);
    }

    public static WhiteBox load(java.io.InputStream in) throws java.io.IOException {
        java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream(SIZE);
        byte[] buf = new byte[16384];
        int n;
        while ((n = in.read(buf)) > 0) b.write(buf, 0, n);
        in.close();
        return new WhiteBox(b.toByteArray());
    }

    /** 加密一个 16 字节块（in 与 out 可以是同一数组） */
    public void encryptBlock(byte[] in, int io, byte[] out, int oo) {
        int[] s = new int[16], x = new int[16];
        for (int i = 0; i < 16; i++) s[i] = in[io + i] & 0xff;
        for (int r = 0; r < 9; r++) {
            for (int i = 0; i < 16; i++) x[i] = s[SR[i]];
            for (int j = 0; j < 4; j++) {
                int tb = (r * 16 + 4 * j) * 256;
                int a = tt[tb + x[4 * j]], b = tt[tb + 256 + x[4 * j + 1]], c = tt[tb + 512 + x[4 * j + 2]], d = tt[tb + 768 + x[4 * j + 3]];
                for (int k = 0; k < 4; k++) s[4 * j + k] = 0;
                for (int n = 0; n < 8; n++) {
                    int base = (((r * 4 + j) * 8 + n) * 3) * 256, sh = 4 * n;
                    int p = xt[base + (((a >>> sh) & 15) << 4 | ((b >>> sh) & 15))] & 0xff;
                    int q = xt[base + 256 + (((c >>> sh) & 15) << 4 | ((d >>> sh) & 15))] & 0xff;
                    int v = xt[base + 512 + (p << 4 | q)] & 0xff;
                    s[4 * j + (n >> 1)] |= (n & 1) != 0 ? v << 4 : v;
                }
            }
        }
        for (int i = 0; i < 16; i++) out[oo + i] = ft[i * 256 + s[SR[i]]];
        java.util.Arrays.fill(s, 0);
        java.util.Arrays.fill(x, 0);
    }

    /** CTR：计数器块 = nonce(12) ‖ 块号(4，大端) */
    public byte[] ctr(byte[] nonce12, byte[] data) {
        byte[] out = new byte[data.length], cb = new byte[16], ks = new byte[16];
        System.arraycopy(nonce12, 0, cb, 0, 12);
        for (int off = 0, n = 0; off < data.length; off += 16, n++) {
            cb[12] = (byte) (n >>> 24); cb[13] = (byte) (n >>> 16); cb[14] = (byte) (n >>> 8); cb[15] = (byte) n;
            encryptBlock(cb, 0, ks, 0);
            for (int k = 0; k < 16 && off + k < data.length; k++) out[off + k] = (byte) (data[off + k] ^ ks[k]);
        }
        java.util.Arrays.fill(ks, (byte) 0);
        return out;
    }

    /** 随机 nonce + CTR 加密：返回 nonce(12) ‖ 密文 */
    public byte[] seal(byte[] plain) {
        byte[] nonce = new byte[12];
        new java.security.SecureRandom().nextBytes(nonce);
        byte[] c = ctr(nonce, plain);
        byte[] r = new byte[12 + c.length];
        System.arraycopy(nonce, 0, r, 0, 12);
        System.arraycopy(c, 0, r, 12, c.length);
        return r;
    }
}
