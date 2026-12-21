package com.example.luagame;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;

/** Lua 脚本游戏样本：原生库用 AAssetManager 读 assets/scripts 下的脚本（getBuffer / 分块 read / seek 三种读法 + 预编译字节码），Lua 5.4 执行 */
public class MainActivity extends Activity {
    static native String run(android.content.res.AssetManager am);

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        System.loadLibrary("game");
        String r;
        try {
            r = run(getAssets());
        } catch (Throwable t) {
            r = "ERR " + t;
        }
        Log.i("LuaGame", "RESULT " + r);
        TextView v = new TextView(this);
        v.setText("RESULT " + r);
        setContentView(v);
    }
}
