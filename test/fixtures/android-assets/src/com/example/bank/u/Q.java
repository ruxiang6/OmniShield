package com.example.bank.u;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
public final class Q {
    public static byte[] a(byte[] in) throws Exception {
        SecretKeySpec k = new SecretKeySpec("9f3b7c1d2e4a6b8c9f3b7c1d2e4a6b8c".substring(0, 32).getBytes("UTF-8"), "AES");
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, k, new IvParameterSpec(new byte[16]));
        return c.doFinal(in);
    }
    public static String hex(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(String.format("%02x", x & 0xff));
        return s.toString();
    }
}
