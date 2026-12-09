package com.example.kbdemo;

import android.app.Activity;
import android.os.Bundle;
import android.util.Base64;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.slbshield.kb.SecureInput;
import com.slbshield.kb.SecureKeyboard;
import com.slbshield.wb.WhiteBox;

public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        // 仅测试：按键坐标写进私有目录供自动化点击（加固会删日志，所以不用 logcat）
        final java.io.File lf = new java.io.File(getFilesDir(), "kb.txt");
        lf.delete();
        SecureKeyboard.debugListener = new SecureKeyboard.DebugListener() {
            public void layout(String keys) {
                try {
                    java.io.FileOutputStream o = new java.io.FileOutputStream(lf, true);
                    o.write(("layout " + keys + "\n").getBytes("UTF-8"));
                    o.close();
                } catch (Exception e) {
                }
            }
        };
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(32, 32, 32, 32);
        final TextView out = new TextView(this);
        final SecureInput pwd = new SecureInput(this);
        pwd.setHint("登录密码").setShuffleLetters(getIntent().getBooleanExtra("shuffle", false)).setMode(getIntent().getIntExtra("mode", SecureKeyboard.MODE_FULL));
        final SecureInput pwd2 = new SecureInput(this);
        pwd2.setHint("确认密码");
        Button go = new Button(this);
        go.setText("提交");
        go.setOnClickListener(new android.view.View.OnClickListener() { public void onClick(android.view.View v) {
            try {
                WhiteBox wb = WhiteBox.load(getAssets().open("wb.bin"));
                byte[] c = pwd.seal(wb, "CH-" + getIntent().getStringExtra("ch"));
                java.util.Map<String, String> f = new java.util.HashMap<>();
                f.put("payee", "6222 0201 张三");
                f.put("amount", "1000.00");
                f.put("order", "ORD&=%1");
                f.put("memo", "");
                String tx = com.slbshield.wb.TxSign.sign(wb, f, "CH-9");
                String tx4 = com.slbshield.wb.TxSign.sign(com.slbshield.wb.WhiteBoxSM4.load(getAssets().open("wb-sm4.bin")), f, "CH-9");
                out.setText("LEN=" + pwd.length() + " CIPHER=" + Base64.encodeToString(c, Base64.NO_WRAP) + " TX=" + tx + " TX4=" + tx4);
            } catch (Exception e) {
                out.setText("ERR " + e);
            }
        }});
        Button show = new Button(this);
        show.setText("键盘");
        show.setOnClickListener(new android.view.View.OnClickListener() { public void onClick(android.view.View v) { pwd.showKeyboard(); } });
        root.addView(go);
        root.addView(show);
        root.addView(pwd);
        root.addView(pwd2);
        root.addView(out);
        setContentView(root);
    }
}
