package com.slbshield.channel;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * SLB-Shield 通信加密组件（安卓）：请求 / 响应报文加密，配套服务端 server/channel.mjs，与鸿蒙 SlbChannel.ets、iOS SLBChannel 同一协议。
 * 每次请求：一次性 ECC P-256 密钥对与服务端公钥做 ECDH → HKDF-SHA256（盐 = 随机数）派生请求 / 响应密钥 → AES-256-GCM；
 * 附加数据（AAD）绑定时间戳、随机数与接口路径：报文被篡改、挪到别的接口、超时或重放都会被服务端拒绝。
 * 只用 JCA 标准接口（Android 全版本可用），不依赖 android.util / 第三方库。
 * <pre>
 * SlbChannel ch = new SlbChannel(SlbChannelKey.SERVER_KEY);
 * SlbChannel.Sealed s = ch.seal("/api/pay", json);    // s.envelope 作为请求体发送（Content-Type: application/json）
 * String reply = ch.open(s, responseBody);           // 解开服务端的加密响应
 * </pre>
 */
public final class SlbChannel {
    public static final class Sealed {
        public final String envelope;
        final byte[] respKey;
        Sealed(String e, byte[] k) { envelope = e; respKey = k; }
    }

    private final PublicKey server;
    private final SecureRandom rnd = new SecureRandom();

    /** @param serverKeyBase64 服务端公钥（SPKI DER 的 Base64，shield kit 生成） */
    public SlbChannel(String serverKeyBase64) {
        try {
            server = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(b64d(serverKeyBase64)));
        } catch (Exception e) {
            throw new IllegalArgumentException("服务端公钥无效", e);
        }
    }

    public Sealed seal(String path, String plaintext) { return seal(path, plaintext, System.currentTimeMillis()); }

    Sealed seal(String path, String plaintext, long t) {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"), rnd);
            KeyPair eph = g.generateKeyPair();
            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(eph.getPrivate());
            ka.doPhase(server, true);
            byte[] shared = ka.generateSecret();
            byte[] nonce = new byte[16];
            rnd.nextBytes(nonce);
            byte[] reqKey = hkdf(shared, nonce, "slb-channel/v1 request");
            byte[] respKey = hkdf(shared, nonce, "slb-channel/v1 response");
            java.util.Arrays.fill(shared, (byte) 0);
            byte[] iv = new byte[12];
            rnd.nextBytes(iv);
            String n = hex(nonce);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(reqKey, "AES"), new GCMParameterSpec(128, iv));
            c.updateAAD(("slb-channel/v1|" + t + "|" + n + "|" + path).getBytes(StandardCharsets.UTF_8));
            byte[] ct = c.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            java.util.Arrays.fill(reqKey, (byte) 0);
            String env = "{\"v\":1,\"k\":\"" + b64e(eph.getPublic().getEncoded()) + "\",\"t\":" + t + ",\"n\":\"" + n + "\",\"p\":" + jstr(path) + ",\"i\":\"" + b64e(iv) + "\",\"c\":\"" + b64e(ct) + "\"}";
            return new Sealed(env, respKey);
        } catch (Exception e) {
            throw new IllegalStateException("加密请求失败", e);
        }
    }

    /** 解开服务端响应 {"i":"…","c":"…"}；被篡改 / 密钥不符时抛出 SecurityException */
    public String open(Sealed s, String response) {
        String iv = field(response, "i"), ct = field(response, "c");
        if (iv == null || ct == null) throw new SecurityException("响应不是加密信封");
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(s.respKey, "AES"), new GCMParameterSpec(128, b64d(iv)));
            c.updateAAD("slb-channel/v1|response".getBytes(StandardCharsets.UTF_8));
            return new String(c.doFinal(b64d(ct)), StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new SecurityException("响应被篡改或密钥不符", e);
        }
    }

    // ── 工具 ────────────────────────────────────────────
    static byte[] hkdf(byte[] ikm, byte[] salt, String info) throws Exception {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(salt, "HmacSHA256"));
        byte[] prk = m.doFinal(ikm);
        m.init(new SecretKeySpec(prk, "HmacSHA256"));
        m.update(info.getBytes(StandardCharsets.UTF_8));
        m.update((byte) 1);
        return m.doFinal(); // 32 字节 = 一块
    }
    /** 从扁平 JSON 里取字符串字段（响应只有 i / c 两个 Base64 字段） */
    static String field(String json, String k) {
        int a = json.indexOf("\"" + k + "\"");
        if (a < 0) return null;
        a = json.indexOf('"', json.indexOf(':', a) + 1);
        int b = a < 0 ? -1 : json.indexOf('"', a + 1);
        return a < 0 || b < 0 ? null : json.substring(a + 1, b);
    }
    static String jstr(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char ch : s.toCharArray()) {
            if (ch == '"' || ch == '\\') b.append('\\').append(ch);
            else if (ch < 0x20) b.append(String.format("\\u%04x", (int) ch));
            else b.append(ch);
        }
        return b.append('"').toString();
    }
    static String hex(byte[] b) { String h = new BigInteger(1, b).toString(16); while (h.length() < b.length * 2) h = "0" + h; return h; }
    private static final char[] A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toCharArray();
    static String b64e(byte[] d) {
        StringBuilder s = new StringBuilder();
        for (int i = 0; i < d.length; i += 3) {
            int v = (d[i] & 0xff) << 16 | (i + 1 < d.length ? (d[i + 1] & 0xff) << 8 : 0) | (i + 2 < d.length ? d[i + 2] & 0xff : 0);
            s.append(A[v >> 18 & 63]).append(A[v >> 12 & 63]).append(i + 1 < d.length ? A[v >> 6 & 63] : '=').append(i + 2 < d.length ? A[v & 63] : '=');
        }
        return s.toString();
    }
    static byte[] b64d(String s) {
        s = s.replaceAll("[^A-Za-z0-9+/]", "");
        byte[] out = new byte[s.length() * 3 / 4];
        int o = 0, v = 0, n = 0;
        for (char ch : s.toCharArray()) {
            int x = ch >= 'A' && ch <= 'Z' ? ch - 'A' : ch >= 'a' && ch <= 'z' ? ch - 'a' + 26 : ch >= '0' && ch <= '9' ? ch - '0' + 52 : ch == '+' ? 62 : 63;
            v = v << 6 | x;
            if (++n == 4) { out[o++] = (byte) (v >> 16); out[o++] = (byte) (v >> 8); out[o++] = (byte) v; n = 0; v = 0; }
        }
        if (n == 2) out[o++] = (byte) (v >> 4);
        if (n == 3) { out[o++] = (byte) (v >> 10); out[o++] = (byte) (v >> 2); }
        return java.util.Arrays.copyOf(out, o);
    }
}
