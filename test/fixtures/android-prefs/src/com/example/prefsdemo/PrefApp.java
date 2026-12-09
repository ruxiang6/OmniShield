package com.example.prefsdemo;

/** 有自定义 Application 的变体 */
public class PrefApp extends android.app.Application {
    static int created;
    @Override
    public void onCreate() {
        super.onCreate();
        created++;
    }
}
