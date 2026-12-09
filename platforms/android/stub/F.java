package __PKG__;

import android.app.Activity;
import android.app.AppComponentFactory;
import android.app.Application;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.ContentProvider;
import android.content.Intent;
import android.content.pm.ApplicationInfo;

/**
 * 壳组件工厂（Android 9+ 系统最先创建它）：
 *  instantiateClassLoader 里解密并注入业务 DEX；之后所有组件都委托给原工厂（如 AndroidX CoreComponentFactory），
 *  并把清单里的壳 Application 换成原 Application——不需要任何系统内部反射替换。
 */
public class F extends AppComponentFactory {
    private AppComponentFactory orig;

    private AppComponentFactory orig(ClassLoader cl) {
        if (orig != null) return orig;
        String n = L.origFactory();
        try {
            orig = n.isEmpty() ? new AppComponentFactory() : (AppComponentFactory) cl.loadClass(n).newInstance();
        } catch (Throwable t) {
            orig = new AppComponentFactory();
        }
        return orig;
    }

    @Override
    public ClassLoader instantiateClassLoader(ClassLoader cl, ApplicationInfo aInfo) {
        ClassLoader app = L.install(cl, aInfo);
        return orig(app).instantiateClassLoader(app, aInfo);
    }

    @Override
    public Application instantiateApplication(ClassLoader cl, String className) throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        if (L.blocked != null) return new Application();
        if (A.class.getName().equals(className)) {
            String real = L.origApp();
            className = real.isEmpty() ? Application.class.getName() : real;
        }
        Application app = orig(cl).instantiateApplication(cl, className);
        G.attach(app);
        return app;
    }

    @Override
    public Activity instantiateActivity(ClassLoader cl, String className, Intent intent) throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        if (L.blocked != null) return new B();
        return orig(cl).instantiateActivity(cl, className, intent);
    }

    @Override
    public BroadcastReceiver instantiateReceiver(ClassLoader cl, String className, Intent intent) throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        if (L.blocked != null) return new B.Nop();
        return orig(cl).instantiateReceiver(cl, className, intent);
    }

    @Override
    public Service instantiateService(ClassLoader cl, String className, Intent intent) throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        if (L.blocked != null) return new B.Svc();
        return orig(cl).instantiateService(cl, className, intent);
    }

    @Override
    public ContentProvider instantiateProvider(ClassLoader cl, String className) throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        if (L.blocked != null) return new B.Prov();
        return orig(cl).instantiateProvider(cl, className);
    }
}
