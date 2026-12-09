package __PKG__;

/** 字符串解码：壳代码里的字符串在构建时按随机种子异或编码，运行时还原（本类自身不做编码） */
public final class S {
    public static String d(String b64) {
        byte[] b = android.util.Base64.decode(b64, android.util.Base64.NO_WRAP);
        byte[] k = L.SEED;
        for (int i = 0; i < b.length; i++) b[i] ^= k[(i * 7 + 3) % k.length];
        try {
            return new String(b, "UTF-8");
        } catch (Exception e) {
            return "";
        }
    }
}
