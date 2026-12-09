package com.example.shielddemo;

import android.app.Activity;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;

public class MainActivity extends Activity {
    static native int nativeValue();

    static native String soCompute(String in);

    static native String soVmTest();

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        TextView t = new TextView(this);
        String nat;
        try {
            System.loadLibrary("shielddemo");
            nat = String.valueOf(nativeValue());
        } catch (Throwable e) {
            nat = "ERR:" + e;
        }
        String msg = "SHIELD_DEMO_OK app=" + getApplication().getClass().getName() + " marker=" + DemoApp.marker + " native=" + nat;
        // 本地数据：首次写入 legacy（未加固版本写下的就是明文），每次启动计数 + 写入敏感值再读回
        SharedPreferences sp = getSharedPreferences("bank", MODE_PRIVATE);
        String legacy = sp.getString("legacy", null);
        if (legacy == null) {
            sp.edit().putString("legacy", "L-" + (getApplication().getClass().getName().startsWith("com.example") ? "plain" : "shield")).commit();
            legacy = "new";
        }
        int cnt = sp.getInt("count", 0) + 1;
        sp.edit().putInt("count", cnt).putString("token", "TOKEN-SECRET-123").commit();
        msg += " sp=" + sp.getString("token", "") + "/" + cnt + "/" + legacy + "/" + sp.getAll().size();
        // 虚拟定位：Android 12+ 构造一条标记为模拟的位置（相当于虚拟定位软件给的位置），读取经纬度
        android.location.Location loc = new android.location.Location("gps");
        loc.setLatitude(39.9042);
        loc.setLongitude(116.4074);
        if (android.os.Build.VERSION.SDK_INT >= 31) loc.setMock(true);
        // 经地图 SDK 的定位对象读取（高德 AMapLocation 是 Location 子类，模拟标记随复制保留；百度 BDLocation 不是）
        com.amap.api.location.AMapLocation amap = new com.amap.api.location.AMapLocation(loc);
        msg += " loc=" + amap.getLatitude() + "," + amap.getLongitude();
        com.baidu.location.BDLocation bd = new com.baidu.location.BDLocation(31.2304, 121.4737);
        msg += " bd=" + bd.getLatitude() + "," + bd.getLongitude();
        // 本地数据库：每次启动插入一条敏感记录，读回条数与最后一条
        android.database.sqlite.SQLiteDatabase db = new android.database.sqlite.SQLiteOpenHelper(this, "bank.db", null, 1) {
            public void onCreate(android.database.sqlite.SQLiteDatabase d) { d.execSQL("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)"); }
            public void onUpgrade(android.database.sqlite.SQLiteDatabase d, int a, int b) {}
        }.getWritableDatabase();
        db.execSQL("INSERT INTO t (v) VALUES (?)", new Object[]{"SQL-SECRET-ROW-" + System.currentTimeMillis() % 100000});
        android.database.Cursor cur = db.rawQuery("SELECT COUNT(*), MAX(v) FROM t", null);
        cur.moveToFirst();
        msg += " db=" + cur.getInt(0) + ":" + cur.getString(1).substring(0, 15);
        cur.close();
        // WAL 模式的库（Room 默认）：写入后不关闭，数据停留在 -wal 文件里
        android.database.sqlite.SQLiteOpenHelper wh = new android.database.sqlite.SQLiteOpenHelper(this, "wal.db", null, 1) {
            public void onCreate(android.database.sqlite.SQLiteDatabase d) { d.execSQL("CREATE TABLE w (id INTEGER PRIMARY KEY, v TEXT)"); }
            public void onUpgrade(android.database.sqlite.SQLiteDatabase d, int a, int b) {}
        };
        wh.setWriteAheadLoggingEnabled(true);
        android.database.sqlite.SQLiteDatabase wdb = wh.getWritableDatabase();
        wdb.execSQL("INSERT INTO w (v) VALUES (?)", new Object[]{"WAL-SECRET-ROW"});
        android.database.Cursor wc = wdb.rawQuery("SELECT COUNT(*) FROM w", null);
        wc.moveToFirst();
        msg += " wal=" + wc.getInt(0);
        wc.close();
        // NDK 编译的 C++ 库（SO 加壳测试）
        try {
            System.loadLibrary("sotest");
            msg += " so=" + soCompute("ABC");
            msg += " sovm=" + soVmTest();
        } catch (Throwable e) {
            msg += " so=ERR:" + e;
        }
        // 代码虚拟化自检（Calc 的方法加固时被虚拟化）
        String vm;
        try {
            vm = Calc.run();
        } catch (Throwable e) {
            StackTraceElement[] st = e.getStackTrace();
            vm = "ERR:" + e + (st.length > 0 ? "@" + st[0] : "") + (st.length > 1 ? "@" + st[1] : "") + (st.length > 2 ? "@" + st[2] : "");
        }
        msg += " vm=" + vm;
        t.setText(msg);
        t.setTextSize(20);
        setContentView(t);
        Log.i("ShieldDemo", msg);
    }
}
