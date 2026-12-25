package com.epicgames.ue4;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;

/** 仿 Unreal Engine 4 的安卓样本：与 UE 一样在 com.epicgames.ue4.GameActivity 的静态初始化里加载 libUE4.so；
 *  原生库按 UE 文件层的读法读 APK 里的 PAK（见 jni/ue.c） */
public class GameActivity extends Activity {
    static {
        System.loadLibrary("UE4");
    }

    static native String run(android.content.res.AssetManager am, String apk, String obb);

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String r;
        try {
            java.io.File obb = new java.io.File(getObbDir(), "main.1." + getPackageName() + ".obb");
            r = run(getAssets(), getPackageCodePath(), obb.exists() ? obb.getAbsolutePath() : null);
        } catch (Throwable t) {
            r = "ERR " + t;
        }
        Log.i("UEGame", "RESULT " + r);
        TextView v = new TextView(this);
        v.setText("RESULT " + r);
        setContentView(v);
    }
}
