package __PKG__;

import android.location.Location;
import android.os.Build;

/**
 * SLB-Shield 虚拟定位检测（免改源码）：加固时把业务代码里的 Location.getLatitude() / getLongitude() 改成 M.la / M.lo，
 * 先检查这条位置是否来自模拟定位（Android 12+ isMock，之前 isFromMockProvider），是则通过壳按策略处置，再返回原值。
 */
public final class M {
    static final String STUB = "__STUB__";
    static volatile java.lang.reflect.Method r;

    public static double la(Location l) {
        check(l);
        return l.getLatitude();
    }

    public static double lo(Location l) {
        check(l);
        return l.getLongitude();
    }

    /** 地图 SDK 的定位结果（百度 BDLocation、腾讯 TencentLocation 等，不是 Location 子类）：先查系统定位来源是否被模拟，再取原值 */
    public static double ola(Object o) {
        checkEnv();
        return call(o, "getLatitude");
    }

    public static double olo(Object o) {
        checkEnv();
        return call(o, "getLongitude");
    }

    static double call(Object o, String m) {
        try {
            return ((Number) o.getClass().getMethod(m).invoke(o)).doubleValue();
        } catch (java.lang.reflect.InvocationTargetException e) {
            Throwable c = e.getCause();
            if (c instanceof RuntimeException) throw (RuntimeException) c;
            throw new RuntimeException(c);
        } catch (RuntimeException e) {
            throw e;
        } catch (Throwable t) {
            throw new RuntimeException(t);
        }
    }

    static volatile long lastEnv;

    /** 各启用的定位来源最近一次位置是否来自模拟定位（10 秒内只查一次；没有定位权限时静默跳过） */
    static void checkEnv() {
        long now = System.currentTimeMillis();
        if (now - lastEnv < 10000) return;
        lastEnv = now;
        try {
            android.content.Context app = (android.content.Context) Class.forName("android.app.ActivityThread").getMethod("currentApplication").invoke(null);
            android.location.LocationManager lm = (android.location.LocationManager) app.getSystemService(android.content.Context.LOCATION_SERVICE);
            for (String p : lm.getProviders(true)) {
                Location l = lm.getLastKnownLocation(p);
                if (l != null) check(l);
            }
        } catch (Throwable ignored) {
        }
    }

    @SuppressWarnings("deprecation")
    static void check(Location l) {
        if (l == null) return;
        boolean mock;
        try {
            mock = Build.VERSION.SDK_INT >= 31 ? (Boolean) Location.class.getMethod("isMock").invoke(l) : l.isFromMockProvider();
        } catch (Throwable t) {
            return;
        }
        if (!mock) return;
        try {
            if (r == null) r = Class.forName(STUB, false, M.class.getClassLoader()).getMethod("r", String.class, String.class, String.class);
            r.invoke(null, "D15", "mockLocation", "mock:" + l.getProvider());
        } catch (Throwable ignored) {
        }
    }
}
