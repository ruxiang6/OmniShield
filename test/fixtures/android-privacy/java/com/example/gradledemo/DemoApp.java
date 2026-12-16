package com.example.gradledemo;

import android.app.Application;
import android.location.Location;
import android.location.LocationManager;
import android.provider.Settings;
import com.umeng.analytics.MobclickAgent;

// 启动即收集：Application.onCreate 里直接定位、读 ANDROID_ID、初始化第三方统计 SDK（未经隐私政策同意）
public class DemoApp extends Application {
    static String id = "";
    static Location loc;

    @Override
    public void onCreate() {
        super.onCreate();
        try {
            LocationManager lm = (LocationManager) getSystemService(LOCATION_SERVICE);
            loc = lm.getLastKnownLocation(LocationManager.GPS_PROVIDER);
        } catch (SecurityException ignored) {
        }
        id = Settings.Secure.getString(getContentResolver(), Settings.Secure.ANDROID_ID);
        MobclickAgent.init(this);
    }
}
