package com.omnishield.deveco;

import com.intellij.ide.util.PropertiesComponent;
import com.intellij.notification.Notification;
import com.intellij.notification.NotificationAction;
import com.intellij.notification.NotificationGroupManager;
import com.intellij.notification.NotificationType;
import com.intellij.openapi.project.DumbAware;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.startup.StartupActivity;
import org.jetbrains.annotations.NotNull;

/** 打开鸿蒙工程时：没接入加固的，右下角提示一次「接入 / 不再提示」 */
public class StartupCheck implements StartupActivity, DumbAware {
    static final String KEY = "slbshield.promptDismissed";

    @Override
    public void runActivity(@NotNull Project p) {
        if (!Bundle.isHarmony(p)) return;
        if (Bundle.connected(p)) {
            // 插件升级后：工程里的加固引擎还是旧的，提示更新（config.json / policy.json 设置保留）
            if (Bundle.dir() != null && Bundle.outdated(p.getBasePath())) {
                Notification u = NotificationGroupManager.getInstance().getNotificationGroup("OmniShield")
                    .createNotification("SLB-Shield 加固", "SLB-Shield 插件已更新（" + Bundle.version() + "），本工程里的加固引擎还是旧版本。更新后下次构建即用新版加固（设置保留）。", NotificationType.INFORMATION);
                u.addAction(NotificationAction.createSimpleExpiring("更新加固引擎", () -> ShieldActions.connect(p, false)));
                u.notify(p);
            }
            return;
        }
        if (PropertiesComponent.getInstance(p).getBoolean(KEY)) return;
        Notification n = NotificationGroupManager.getInstance().getNotificationGroup("OmniShield")
            .createNotification("SLB-Shield 加固", "这个鸿蒙工程还没有接入加固。接入后，构建 release 包时自动加固（源码不改动，运行调试不受影响）。", NotificationType.INFORMATION);
        n.addAction(NotificationAction.createSimpleExpiring("一键接入", () -> ShieldActions.connect(p, true)));
        n.addAction(NotificationAction.createSimpleExpiring("不再提示", () -> PropertiesComponent.getInstance(p).setValue(KEY, true)));
        n.notify(p);
    }
}
