// SLB-Shield 应用完整性令牌 · 离线验证（Java 11+，只用 JDK）：业务后台 / 网关直接验证。
// 材料：ecPub（服务端 P-256 公钥，SPKI DER base64）、tokenKey（令牌密钥，base64，保密），管理员从加固服务器 GET /api/admin/token-keys 取一次。
//
//   IntegrityVerifier v = new IntegrityVerifier(ecPub, tokenKey, "com.example.bank", "medium", false);
//   IntegrityVerifier.Result r = v.check(req.getHeader("X-SLB-Integrity"), req.getHeader("X-SLB-Integrity-Sig"), req.getMethod(), pathWithQuery, bodyBytes);
//   if (!r.ok) { resp.sendError(403, r.reason); return; }   // r.claims：令牌声明（JSON 文本）
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class IntegrityVerifier {
    public static final class Result {
        public final boolean ok;
        public final String reason;
        public final String claims;

        Result(boolean ok, String reason, String claims) {
            this.ok = ok;
            this.reason = reason;
            this.claims = claims;
        }
    }

    private final PublicKey pub;
    private final byte[] tokenKey;
    private final String aud;
    private final String maxLevel;
    private final boolean requireDevice;
    private final long skewMs = 120_000;
    private final Map<String, Long> seen = new ConcurrentHashMap<>();
    private static final Pattern SIG = Pattern.compile("^(\\d{10,16})\\.([A-Za-z0-9_-]{43})$");

    public IntegrityVerifier(String ecPubB64, String tokenKeyB64, String aud, String maxLevel, boolean requireDevice) throws Exception {
        this.pub = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(ecPubB64)));
        this.tokenKey = Base64.getDecoder().decode(tokenKeyB64);
        this.aud = aud;
        this.maxLevel = maxLevel;
        this.requireDevice = requireDevice;
    }

    public Result check(String token, String sig, String method, String path, byte[] body) {
        try {
            long now = System.currentTimeMillis();
            String[] p = token == null ? new String[0] : token.split("\\.");
            if (p.length != 3 || !"slb1".equals(p[0])) return new Result(false, "token-format", null);
            Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
            s.initVerify(pub);
            s.update((p[0] + "." + p[1]).getBytes(StandardCharsets.US_ASCII));
            if (!s.verify(Base64.getUrlDecoder().decode(p[2]))) return new Result(false, "token-signature", null);
            String c = new String(Base64.getUrlDecoder().decode(p[1]), StandardCharsets.UTF_8);
            long exp = num(c, "exp");
            if (exp == 0 || now > exp) return new Result(false, "token-expired", c);
            if (aud != null && !aud.equals(str(c, "aud"))) return new Result(false, "token-audience", c);
            if (!"genuine".equals(str(c, "app"))) return new Result(false, "app-not-genuine", c);
            if (requireDevice && !"attested".equals(str(c, "dev"))) return new Result(false, "device-not-attested", c);
            if (maxLevel != null && lvl(str(c, "lvl")) > lvl(maxLevel)) return new Result(false, "risk-" + str(c, "lvl"), c);
            Matcher m = SIG.matcher(sig == null ? "" : sig);
            if (!m.matches()) return new Result(false, "sig-format", c);
            long ts = Long.parseLong(m.group(1));
            if (Math.abs(now - ts) > skewMs) return new Result(false, "sig-stale", c);
            byte[] sk = hkdf(tokenKey, str(c, "jti").getBytes(StandardCharsets.UTF_8), "slb-token/sk");
            if (!hex(MessageDigest.getInstance("SHA-256").digest(sk)).substring(0, 32).equals(str(c, "cnf"))) return new Result(false, "token-key-mismatch", c);
            String base = ts + "\n" + method.toUpperCase() + "\n" + path + "\n" + hex(MessageDigest.getInstance("SHA-256").digest(body == null ? new byte[0] : body));
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(sk, "HmacSHA256"));
            if (!MessageDigest.isEqual(mac.doFinal(base.getBytes(StandardCharsets.UTF_8)), Base64.getUrlDecoder().decode(m.group(2)))) return new Result(false, "sig-mismatch", c);
            if (seen.putIfAbsent(sig, now) != null) return new Result(false, "sig-replayed", c);
            if (seen.size() > 200_000) seen.entrySet().removeIf(e -> now - e.getValue() > skewMs * 2);
            return new Result(true, "", c);
        } catch (Exception e) {
            return new Result(false, "error:" + e.getClass().getSimpleName(), null);
        }
    }

    private static int lvl(String l) {
        return "high".equals(l) ? 2 : "medium".equals(l) ? 1 : 0;
    }

    private static byte[] hkdf(byte[] ikm, byte[] salt, String info) throws Exception {
        Mac h = Mac.getInstance("HmacSHA256");
        h.init(new SecretKeySpec(salt, "HmacSHA256"));
        byte[] prk = h.doFinal(ikm);
        h.init(new SecretKeySpec(prk, "HmacSHA256"));
        h.update(info.getBytes(StandardCharsets.UTF_8));
        h.update((byte) 1);
        return h.doFinal();
    }

    private static String hex(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(String.format("%02x", x & 0xff));
        return s.toString();
    }

    // 声明是服务端生成的扁平 JSON（键名固定、字符串值不含引号），按键取值即可，不需要 JSON 库
    private static String str(String json, String k) {
        Matcher m = Pattern.compile("\"" + k + "\":\"([^\"]*)\"").matcher(json);
        return m.find() ? m.group(1) : null;
    }

    private static long num(String json, String k) {
        Matcher m = Pattern.compile("\"" + k + "\":(\\d+)").matcher(json);
        return m.find() ? Long.parseLong(m.group(1)) : 0;
    }
}
