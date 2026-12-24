// 通信加密组件（安卓 / Java）测试程序：ChannelTest <服务端公钥Base64> <服务器地址> <明文>
//   1. 加密后 POST /api/pay，解开响应并打印；2. POST /api/tamper（服务端故意改坏响应），解开应失败
import com.slbshield.channel.SlbChannel;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
public class ChannelTest {
    static String post(String url, String body) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        c.setRequestMethod("POST");
        c.setDoOutput(true);
        c.setRequestProperty("Content-Type", "application/json");
        try (OutputStream o = c.getOutputStream()) { o.write(body.getBytes(StandardCharsets.UTF_8)); }
        InputStream in = c.getResponseCode() < 400 ? c.getInputStream() : c.getErrorStream();
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        for (int n; (n = in.read(buf)) > 0;) b.write(buf, 0, n);
        return c.getResponseCode() + " " + b.toString("UTF-8");
    }
    public static void main(String[] a) throws Exception {
        SlbChannel ch = new SlbChannel(a[0]);
        SlbChannel.Sealed s = ch.seal("/api/pay", a[2]);
        String r = post(a[1] + "/api/pay", s.envelope);
        System.out.println("REPLY " + ch.open(s, r.substring(r.indexOf(' ') + 1)));
        System.out.println("SPARE " + ch.seal("/api/pay", a[2]).envelope); // 没发送过的报文（测试改密文用）
        SlbChannel.Sealed s2 = ch.seal("/api/tamper", a[2]);
        String r2 = post(a[1] + "/api/tamper", s2.envelope);
        try { ch.open(s2, r2.substring(r2.indexOf(' ') + 1)); System.out.println("TAMPER-ACCEPTED"); } catch (SecurityException e) { System.out.println("TAMPER-REJECTED"); }
    }
}
