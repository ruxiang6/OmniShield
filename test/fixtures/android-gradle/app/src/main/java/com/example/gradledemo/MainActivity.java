package com.example.gradledemo;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;

public class MainActivity extends Activity {
    static final String SECRET = "GRADLE-SECRET-5521";

    static String sign(String order, int cents) {
        int h = 0x811c9dc5;
        for (char c : (SECRET + "|" + order + "|" + cents).toCharArray()) h = (h ^ c) * 0x01000193;
        return Integer.toHexString(h);
    }

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String msg = "GRADLE_DEMO_OK sign=" + sign("ORD-7", 19999);
        TextView t = new TextView(this);
        t.setText(msg);
        setContentView(t);
        System.out.println(msg);
    }
}
