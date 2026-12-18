package __PKG__;

import android.app.Application;
import android.content.Context;
import android.content.ContextWrapper;
import android.os.Build;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.List;

/**
 * 壳 Application（清单里登记的是它）。
 *  - Android 9+：系统先创建 F（AppComponentFactory），F 已完成解密注入并直接创建原 Application，本类不会被实例化。
 *  - Android 8.1 及以下：本类被创建 → attachBaseContext 里解密注入 → 创建原 Application 并替换系统里的引用。
 */
public class A extends Application {
    private Application real;

    /** 供业务 DEX 里的检测辅助类（如虚拟定位）上报风险 */
    public static void r(String code, String name, String detail) {
        G.hit(code, name, detail);
    }

    /** Unity：UnityPlayer 每次加载原生库之后调用，让原生核心接管刚加载的库（IL2CPP 元数据在内存里解密） */
    public static void u() {
        L.unity();
    }

    /** 应用完整性令牌（业务经 com.slbshield.Integrity 反射调用）：当前令牌，不阻塞 */
    public static String it() {
        return G.itToken();
    }

    /** 应用完整性令牌：给一个请求生成请求头 [名, 值, 名, 值] */
    public static String[] ih(String method, String url, byte[] body) {
        return G.itHeaders(method, url, body);
    }

    /** 供业务 DEX 里的 React Native 读包前调用（url = assets://包名）：加密的 JS / Hermes 包在内存里解密后交给原生核心 */
    public static void rn(String url) {
        L.rn(url);
    }

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);
        L.base = base;
        ClassLoader cl = L.install(getClassLoader(), base.getApplicationInfo());
        // 业务代码没解出来（重签名 / 篡改等）：组件全部换成提示界面与空替身，不再反复闪退
        if (L.blocked != null) {
            if (!L.blockLoader(base)) G.die(L.blocked);
            return;
        }
        String name = L.origApp();
        try {
            // 系统后续创建界面 / 服务等组件都用 LoadedApk.mClassLoader：换成装载了业务 DEX 的加载器
            Object loadedApk = L.field(base.getClass(), "mPackageInfo").get(base);
            L.field(loadedApk.getClass(), "mClassLoader").set(loadedApk, cl);
            Thread.currentThread().setContextClassLoader(cl);
            if (name.isEmpty()) {
                G.attach(this);
                return;
            }
            real = (Application) cl.loadClass(name).newInstance();
            Method attach = Application.class.getDeclaredMethod("attach", Context.class);
            attach.setAccessible(true);
            attach.invoke(real, base);
            swap(base, real);
            G.attach(real);
        } catch (Throwable t) {
            G.hit("D06", "integrity", "app:" + t.getClass().getSimpleName());
            G.die("D06");
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        if (real != null) {
            // Android 8.1 及以下：makeApplication / handleBindApplication 在 attachBaseContext 之后又把 LoadedApk.mApplication、
            // mInitialApplication 设回本壳；此时再换一次，之后创建的界面拿到的才是原 Application（生命周期回调、getApplication() 强转都依赖它）
            try {
                swap(getBaseContext(), real);
            } catch (Throwable t) {
                G.hit("D06", "integrity", "swap:" + t.getClass().getSimpleName());
            }
            real.onCreate();
        }
    }

    /** 让系统后续拿到的 Application 都是原 Application（ActivityThread / LoadedApk / ContextImpl） */
    static void swap(Context base, Application real) throws Exception {
        Object loadedApk = L.field(base.getClass(), "mPackageInfo").get(base);
        L.field(loadedApk.getClass(), "mApplication").set(loadedApk, real);
        Class<?> at = Class.forName("android.app.ActivityThread");
        Object thread = at.getDeclaredMethod("currentActivityThread").invoke(null);
        Field init = L.field(at, "mInitialApplication");
        Application old = (Application) init.get(thread);
        init.set(thread, real);
        @SuppressWarnings("unchecked")
        List<Application> all = (List<Application>) L.field(at, "mAllApplications").get(thread);
        if (old != null) all.remove(old);
        if (!all.contains(real)) all.add(real);
        Field outer = L.field(base.getClass(), "mOuterContext");
        outer.set(base, real);
    }
}
