package com.example.bank.ui;
import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;
public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String r;
        try {
            r = "aes=" + com.example.bank.u.Q.hex(com.example.bank.u.Q.a("hello".getBytes("UTF-8"))).substring(0, 16)
                + " sig=" + com.example.bank.net.R.h("/v1/pay", "{\"a\":1}", 1797000000000L, "n0nce")
                + " lic=" + com.example.bank.lic.L.c("0", "dev-1")
                + " pay=" + com.example.bank.pay.O.t("ORD-9", new int[] {100, 250, 50}, 30)
                + " pw=" + com.example.bank.acct.A.p("alice", "p@ss") + "/" + com.example.bank.acct.A.ok("bob")
                + " env=" + (com.example.bank.env.E.r() >= 0)
                + " ui=" + F.pad("x", 3) + F.sum(2, 3);
        } catch (Exception e) {
            r = "ERR " + e;
        }
        TextView t = new TextView(this);
        t.setText("ASSETS " + r);
        setContentView(t);
    }
}
