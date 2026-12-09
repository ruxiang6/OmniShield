package com.example.shielddemo;

import android.app.Application;
import android.util.Log;

public class DemoApp extends Application {
    public static String marker = "unset";
    // 故意放一个硬编码口令，验证加固时的敏感字符串扫描
    static final String API = "http://api.demo-shield.example/login?password=demo123456";

    @Override
    public void onCreate() {
        super.onCreate();
        marker = "DemoApp.onCreate";
        Log.i("ShieldDemo", "APP_ONCREATE " + getClass().getName());
    }
}
