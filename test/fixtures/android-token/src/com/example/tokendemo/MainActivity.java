package com.example.tokendemo;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;
import com.slbshield.Integrity;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.Map;

/** 完整性令牌样本：后台线程取请求头，向「业务后台」发三次请求（正常 / 原样重放 / 同一签名改请求体），把后台判定显示出来 */
public class MainActivity extends Activity {
    static final String API = "http://127.0.0.1:18931/api/transfer?from=app";
    TextView tv;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        tv = new TextView(this);
        tv.setText("TOKEN pending");
        setContentView(tv);
        new Thread(new Runnable() {
            public void run() {
                final String r = work();
                runOnUiThread(new Runnable() {
                    public void run() {
                        tv.setText("TOKEN " + r);
                    }
                });
            }
        }).start();
    }

    String work() {
        try {
            byte[] body = "{\"to\":\"6222-0001\",\"amount\":8800}".getBytes("UTF-8");
            Map<String, String> h = Integrity.headers("POST", API, body);
            for (int i = 0; i < 20 && h.isEmpty() && Integrity.available(); i++) {
                Thread.sleep(1000);
                h = Integrity.headers("POST", API, body);
            }
            String r1 = post(h, body);
            String r2 = post(h, body);
            String r3 = post(h, "{\"to\":\"6222-9999\",\"amount\":880000}".getBytes("UTF-8"));
            return "available=" + Integrity.available() + " headers=" + h.size() + " first=" + r1 + " replay=" + r2 + " tamper=" + r3;
        } catch (Throwable e) {
            return "ERR " + e;
        }
    }

    static String post(Map<String, String> h, byte[] body) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(API).openConnection();
        c.setRequestMethod("POST");
        c.setDoOutput(true);
        c.setConnectTimeout(5000);
        c.setReadTimeout(5000);
        c.setRequestProperty("content-type", "application/json");
        for (Map.Entry<String, String> e : h.entrySet()) c.setRequestProperty(e.getKey(), e.getValue());
        OutputStream o = c.getOutputStream();
        o.write(body);
        o.close();
        InputStream in = c.getResponseCode() < 400 ? c.getInputStream() : c.getErrorStream();
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) > 0) bo.write(buf, 0, n);
        return c.getResponseCode() + ":" + new String(bo.toByteArray(), "UTF-8");
    }
}
