package com.example.bank.net;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
public final class R {
    static final String K = "ZmFrZS1hcHAtc2VjcmV0LWZvci1obWFjLTIwMjY=";
    public static String h(String path, String body, long ts, String nonce) throws Exception {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(android.util.Base64.decode(K, 0), "HmacSHA256"));
        String s = path + "\n" + body + "\ntimestamp=" + ts + "&nonce=" + nonce;
        byte[] d = m.doFinal(s.getBytes("UTF-8"));
        return com.example.bank.u.Q.hex(d).substring(0, 16);
    }
    public static String url(String host, String path) { return "https://" + host + path; }
}
