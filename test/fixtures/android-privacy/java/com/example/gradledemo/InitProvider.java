package com.example.gradledemo;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;
import android.net.wifi.WifiManager;

// SDK 式自动初始化：ContentProvider.onCreate 早于 Application.onCreate 执行，读 WiFi MAC
public class InitProvider extends ContentProvider {
    static String mac = "";

    @Override
    public boolean onCreate() {
        try {
            WifiManager wm = (WifiManager) getContext().getApplicationContext().getSystemService(android.content.Context.WIFI_SERVICE);
            mac = wm.getConnectionInfo().getMacAddress();
        } catch (Exception ignored) {
        }
        return true;
    }

    @Override public Cursor query(Uri u, String[] p, String s, String[] a, String o) { return null; }
    @Override public String getType(Uri u) { return null; }
    @Override public Uri insert(Uri u, ContentValues v) { return null; }
    @Override public int delete(Uri u, String s, String[] a) { return 0; }
    @Override public int update(Uri u, ContentValues v, String s, String[] a) { return 0; }
}
