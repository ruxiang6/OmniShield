package com.slbshield.wb;

/** SLB-Shield SM4 密钥白盒（查表实现，表里没有密钥；只能加密，服务端用普通 SM4 解密）。用法同 {@link WhiteBox}：seal(明文) → nonce(12) ‖ SM4-CTR 密文 */
public final class WhiteBoxSM4 implements Sealer, BlockCipher {
    private static final int ROUND = 8 * 6 * 256 + 4 * 256 * 4, OUT = 4 + 32 * ROUND, SIZE = OUT + 4 * 8 * 16;
    private final byte[] t;

    public WhiteBoxSM4(byte[] tables) {
        if (tables == null || tables.length != SIZE || tables[0] != 'W' || tables[1] != 'B' || tables[2] != 'S' || tables[3] != '1') throw new IllegalArgumentException("sm4 whitebox table");
        t = tables.clone();
    }

    public static WhiteBoxSM4 load(java.io.InputStream in) throws java.io.IOException {
        java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream(SIZE);
        byte[] buf = new byte[16384];
        int n;
        while ((n = in.read(buf)) > 0) b.write(buf, 0, n);
        in.close();
        return new WhiteBoxSM4(b.toByteArray());
    }

    private int u32(int o) {
        return t[o] & 0xff | (t[o + 1] & 0xff) << 8 | (t[o + 2] & 0xff) << 16 | (t[o + 3] & 0xff) << 24;
    }

    public void encryptBlock(byte[] in, int io, byte[] out, int oo) {
        int[] X = new int[36];
        for (int i = 0; i < 4; i++) X[i] = (in[io + 4 * i] & 0xff) << 24 | (in[io + 4 * i + 1] & 0xff) << 16 | (in[io + 4 * i + 2] & 0xff) << 8 | (in[io + 4 * i + 3] & 0xff);
        for (int r = 0; r < 32; r++) {
            int base = 4 + r * ROUND, a = X[r], b = X[r + 1], c = X[r + 2], d = X[r + 3], y = 0;
            for (int n = 0; n < 8; n++) {
                int xb = base + n * 1536, s = 4 * n;
                int t1 = t[xb + (((b >>> s) & 15) << 4 | ((c >>> s) & 15))] & 0xff;
                y |= (t[xb + 256 + (t1 << 4 | ((d >>> s) & 15))] & 0xff) << s;
            }
            int tb = base + 12288;
            int t0 = u32(tb + (y & 255) * 4), q1 = u32(tb + (256 + ((y >>> 8) & 255)) * 4), q2 = u32(tb + (512 + ((y >>> 16) & 255)) * 4), q3 = u32(tb + (768 + ((y >>> 24) & 255)) * 4);
            int nw = 0;
            for (int n = 0; n < 8; n++) {
                int xb = base + n * 1536, s = 4 * n;
                int p = t[xb + 512 + (((t0 >>> s) & 15) << 4 | ((q1 >>> s) & 15))] & 0xff;
                int q = t[xb + 768 + (((q2 >>> s) & 15) << 4 | ((q3 >>> s) & 15))] & 0xff;
                int u = t[xb + 1024 + (p << 4 | q)] & 0xff;
                nw |= (t[xb + 1280 + (u << 4 | ((a >>> s) & 15))] & 0xff) << s;
            }
            X[r + 4] = nw;
        }
        for (int w = 0; w < 4; w++) {
            int v = 0, x = X[35 - w];
            for (int n = 0; n < 8; n++) v |= (t[OUT + (w * 8 + n) * 16 + ((x >>> (4 * n)) & 15)] & 0xff) << (4 * n);
            out[oo + 4 * w] = (byte) (v >>> 24); out[oo + 4 * w + 1] = (byte) (v >>> 16); out[oo + 4 * w + 2] = (byte) (v >>> 8); out[oo + 4 * w + 3] = (byte) v;
        }
        java.util.Arrays.fill(X, 0);
    }

    public byte[] ctr(byte[] nonce12, byte[] data) {
        byte[] out = new byte[data.length], cb = new byte[16], ks = new byte[16];
        System.arraycopy(nonce12, 0, cb, 0, 12);
        for (int off = 0, n = 0; off < data.length; off += 16, n++) {
            cb[12] = (byte) (n >>> 24); cb[13] = (byte) (n >>> 16); cb[14] = (byte) (n >>> 8); cb[15] = (byte) n;
            encryptBlock(cb, 0, ks, 0);
            for (int k = 0; k < 16 && off + k < data.length; k++) out[off + k] = (byte) (data[off + k] ^ ks[k]);
        }
        return out;
    }

    public byte[] seal(byte[] plain) {
        byte[] nonce = new byte[12];
        new java.security.SecureRandom().nextBytes(nonce);
        byte[] c = ctr(nonce, plain), r = new byte[12 + c.length];
        System.arraycopy(nonce, 0, r, 0, 12);
        System.arraycopy(c, 0, r, 12, c.length);
        return r;
    }
}
