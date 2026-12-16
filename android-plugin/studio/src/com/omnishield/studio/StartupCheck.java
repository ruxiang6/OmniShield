package com.omnishield.studio;

import com.intellij.ide.util.PropertiesComponent;
import com.intellij.notification.Notification;
import com.intellij.notification.NotificationAction;
import com.intellij.notification.NotificationGroupManager;
import com.intellij.notification.NotificationType;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.startup.ProjectActivity;
import kotlin.Unit;
import kotlin.coroutines.Continuation;
import org.jetbrains.annotations.NotNull;

/** 打开安卓工程时：没接入加固的提示一次「一键接入 / 不再提示」；插件升级后提示更新工程里的加固引擎 */
public class StartupCheck implements ProjectActivity {
    static final String KEY = "slbshield.promptDismissed";

    @Override
    public Object execute(@NotNull Project p, @NotNull Continuation<? super Unit> c) {
        run(p);
        return Unit.INSTANCE;
    }

    static void run(Project p) {
        if (!Bundle.isAndroid(p)) return;
        if (Bundle.connected(p)) {
            if (Bundle.dir() != null && Bundle.outdated(p.getBasePath())) {
                Notification u = NotificationGroupManager.getInstance().getNotificationGroup("SLB-Shield")
                    .createNotification("SLB-Shield 加固", "SLB-Shield 插件已更新（" + Bundle.version() + "），本工程里的加固引擎还是旧版本。更新后下次打包即用新版加固（设置保留）。", NotificationType.INFORMATION);
                u.addAction(NotificationAction.createSimpleExpiring("更新加固引擎", () -> ShieldActions.connect(p, false)));
                u.notify(p);
            }
            return;
        }
        if (PropertiesComponent.getInstance(p).getBoolean(KEY)) return;
        Notification n = NotificationGroupManager.getInstance().getNotificationGroup("SLB-Shield")
            .createNotification("SLB-Shield 加固", "这个安卓工程还没有接入加固。接入后，打 release 包（Generate Signed Bundle / APK、assembleRelease）时自动加固，源码不改动，debug 不受影响。", NotificationType.INFORMATION);
        n.addAction(NotificationAction.createSimpleExpiring("一键接入", () -> ShieldActions.connect(p, true)));
        n.addAction(NotificationAction.createSimpleExpiring("不再提示", () -> PropertiesComponent.getInstance(p).setValue(KEY, true)));
        n.notify(p);
    }
}
