package com.example.sdkhost;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;
import com.example.paysdk.PaySdk;

public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        final StringBuilder sb = new StringBuilder("SDK_HOST_OK v=" + PaySdk.VERSION);
        PaySdk sdk = new PaySdk("M10086");
        sb.append(" sign=").append(sdk.sign("ORD-1", 8800));
        for (PaySdk.Channel c : PaySdk.Channel.values()) sb.append(" ").append(c.name()).append("=").append(sdk.endpoint(c));
        sdk.pay("ORD-2", new PaySdk.Callback() { public void onResult(boolean ok, String d) { sb.append(" pay=").append(ok).append(":").append(d); } });
        sdk.pay("", new PaySdk.Callback() { public void onResult(boolean ok, String d) { sb.append(" bad=").append(ok).append(":").append(d); } });
        sb.append(" calc=").append(PaySdk.selfTest());
        TextView t = new TextView(this);
        t.setText(sb.toString());
        setContentView(t);
    }
}
