package com.example.prefsdemo;

import android.app.Activity;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.preference.CheckBoxPreference;
import android.preference.EditTextPreference;
import android.preference.PreferenceFragment;
import android.preference.PreferenceManager;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * 默认配置文件（包名_preferences）加密测试：系统框架设置界面（android.preference）+ 业务代码三条读写路径。
 * 界面输出 PREFS=启动次数/业务令牌/应用级 Context 读到的令牌/设置项地址/设置项开关/设置界面读到的地址
 */
public class MainActivity extends Activity {
    public static class Settings extends PreferenceFragment {
        @Override
        public void onCreate(Bundle b) {
            super.onCreate(b);
            addPreferencesFromResource(R.xml.prefs);
        }
    }

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setId(0x7f0a0001);
        TextView tv = new TextView(this);
        root.addView(tv);
        LinearLayout box = new LinearLayout(this);
        box.setId(0x7f0a0002);
        root.addView(box, new LinearLayout.LayoutParams(-1, 600));
        setContentView(root);
        Settings s = new Settings();
        getFragmentManager().beginTransaction().replace(0x7f0a0002, s).commitNow();

        // 设置界面在写之前读到的值（系统 Preference 经 PreferenceManager → Context.getSharedPreferences）
        EditTextPreference url = (EditTextPreference) s.findPreference("server_url");
        CheckBoxPreference bio = (CheckBoxPreference) s.findPreference("biometric");
        String uiBefore = url.getText();
        // 业务代码：默认配置文件
        SharedPreferences d = PreferenceManager.getDefaultSharedPreferences(this);
        int n = d.getInt("launches", 0) + 1;
        String tok = d.getString("secret_token", null);
        if (tok == null) tok = "DEF-SECRET-42";
        d.edit().putInt("launches", n).putString("secret_token", tok).commit();
        // 设置界面写入（系统 Preference 持久化）
        url.setText("https://bank.example/SETTING-SECRET-" + n);
        bio.setChecked(true);
        // 应用级 Context 打开同一个文件
        SharedPreferences a = getApplicationContext().getSharedPreferences(getPackageName() + "_preferences", MODE_PRIVATE);
        tv.setText("PREFS=" + n + "/" + tok + "/" + a.getString("secret_token", "-") + "/" + d.getString("server_url", "-") + "/" + a.getBoolean("biometric", false) + "/" + uiBefore);
    }
}
