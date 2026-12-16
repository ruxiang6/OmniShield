package com.example.gradledemo;

import android.app.Activity;
import android.content.ClipboardManager;
import android.database.Cursor;
import android.os.Bundle;
import android.provider.ContactsContract;
import android.telephony.TelephonyManager;
import android.widget.TextView;

public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        StringBuilder sb = new StringBuilder("PRIVACY_DEMO");
        // 启动页直接读剪贴板
        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        if (cm.getPrimaryClip() != null) sb.append(" clip");
        TextView t = new TextView(this);
        t.setText(sb);
        setContentView(t);
    }

    // 点击后才读（不算启动即调用）：通讯录（未申请 READ_CONTACTS）、IMEI
    void onUserAction() {
        try (Cursor c = getContentResolver().query(ContactsContract.Contacts.CONTENT_URI, null, null, null, null)) {
            if (c != null) c.getCount();
        } catch (Exception ignored) {
        }
        try {
            TelephonyManager tm = (TelephonyManager) getSystemService(TELEPHONY_SERVICE);
            tm.getDeviceId();
        } catch (SecurityException ignored) {
        }
    }
}
