package com.umeng.analytics;

import android.content.Context;
import android.content.pm.PackageManager;

// 模拟第三方统计 SDK：初始化时读取已安装应用列表
public class MobclickAgent {
    public static int n;

    public static void init(Context c) {
        n = c.getPackageManager().getInstalledPackages(PackageManager.GET_META_DATA).size();
    }
}
