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
