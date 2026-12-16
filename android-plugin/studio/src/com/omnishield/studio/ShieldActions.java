package com.omnishield.studio;

import com.intellij.ide.BrowserUtil;
import com.intellij.notification.NotificationGroupManager;
import com.intellij.notification.NotificationType;
import com.intellij.openapi.actionSystem.ActionManager;
import com.intellij.openapi.actionSystem.ActionUpdateThread;
import com.intellij.openapi.actionSystem.AnAction;
import com.intellij.openapi.actionSystem.AnActionEvent;
import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.options.ShowSettingsUtil;
import com.intellij.openapi.progress.ProgressIndicator;
import com.intellij.openapi.progress.ProgressManager;
import com.intellij.openapi.progress.Task;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.ui.Messages;
import org.jetbrains.annotations.NotNull;

import java.io.File;

/** 顶部菜单「SLB-Shield」里的各项操作 */
public final class ShieldActions {
    private ShieldActions() {}

    static void toast(Project p, String msg, NotificationType t) {
        NotificationGroupManager.getInstance().getNotificationGroup("SLB-Shield").createNotification("SLB-Shield 加固", msg, t).notify(p);
    }

    /** 接入 / 移除改了 build.gradle 之后触发 Gradle Sync（Android Studio 的「Sync Project with Gradle Files」）；没有该操作时提示手动同步 */
    static void sync(Project p) {
        ApplicationManager.getApplication().invokeLater(() -> {
            AnAction a = ActionManager.getInstance().getAction("Android.SyncProject");
            if (a != null) ActionManager.getInstance().tryToExecute(a, null, null, "SLB-Shield", true);
            else toast(p, "请点工具栏的「Sync Project with Gradle Files」同步一次。", NotificationType.INFORMATION);
        });
    }

    abstract static class Base extends AnAction {
        @Override
        public @NotNull ActionUpdateThread getActionUpdateThread() { return ActionUpdateThread.BGT; }

        boolean enabled(Project p) { return Bundle.isAndroid(p); }

        @Override
        public void update(@NotNull AnActionEvent e) { e.getPresentation().setEnabled(enabled(e.getProject())); }
    }

    /** 接入当前工程（已接入且插件升级过时为「更新加固引擎」） */
    public static class Connect extends Base {
        @Override
        boolean enabled(Project p) { return super.enabled(p) && (!Bundle.connected(p) || Bundle.outdated(p.getBasePath())); }

        @Override
        public void update(@NotNull AnActionEvent e) {
            Project p = e.getProject();
            e.getPresentation().setEnabled(enabled(p));
            e.getPresentation().setText(Bundle.connected(p) ? "更新工程里的加固引擎（设置保留）" : "接入当前工程（打 release 包时自动加固）");
        }

        @Override
        public void actionPerformed(@NotNull AnActionEvent e) {
            Project p = e.getProject();
            connect(p, p != null && !Bundle.connected(p));
        }
    }

    static void connect(Project p, boolean openSettings) {
        if (p == null) return;
        ProgressManager.getInstance().run(new Task.Backgroundable(p, "SLB-Shield：接入加固", false) {
            String[] r;

            @Override
            public void run(@NotNull ProgressIndicator i) { r = Bundle.install(p, false); }

            @Override
            public void onSuccess() {
                if ("1".equals(r[0])) {
                    toast(p, "已接入：之后「Build → Generate Signed Bundle / APK」或 assembleRelease / bundleRelease 得到的就是加固版（用工程的 release 证书签名），debug 不受影响。可在「SLB-Shield → 加固设置」里调整各项能力。", NotificationType.INFORMATION);
                    sync(p);
                    if (openSettings) ShowSettingsUtil.getInstance().showSettingsDialog(p, ShieldConfigurable.class);
                } else Messages.showErrorDialog(p, r[1], "SLB-Shield 接入失败");
            }
        });
    }

    /** 从当前工程移除（build.gradle 还原，配置与构建记录保留） */
    public static class Disconnect extends Base {
        @Override
        boolean enabled(Project p) { return super.enabled(p) && Bundle.connected(p); }

        @Override
        public void actionPerformed(@NotNull AnActionEvent e) {
            Project p = e.getProject();
            if (p == null || Messages.showYesNoDialog(p, "移除后打的 release 包不再加固。slbshield/ 下的配置、报告与构建记录会保留（还原崩溃堆栈要用）。确定移除？", "SLB-Shield", null) != Messages.YES) return;
            String[] r = Bundle.installWithProgress(p, p.getBasePath(), true);
            if ("1".equals(r[0])) {
                toast(p, "已移除，build.gradle 已还原", NotificationType.INFORMATION);
                sync(p);
            } else Messages.showErrorDialog(p, r[1], "SLB-Shield 移除失败");
        }
    }

    /** 加固设置（图形化） */
    public static class Settings extends Base {
        @Override
        boolean enabled(Project p) { return p != null; }

        @Override
        public void actionPerformed(@NotNull AnActionEvent e) { ShowSettingsUtil.getInstance().showSettingsDialog(e.getProject(), ShieldConfigurable.class); }
    }

    /** 打开最近的加固报告 */
    public static class Report extends Base {
        @Override
        public void actionPerformed(@NotNull AnActionEvent e) {
            Project p = e.getProject();
            File f = p == null ? null : Bundle.latestReport(p.getBasePath());
            if (f == null) {
                Messages.showInfoMessage(p, "还没有加固报告：接入后打一次 release 包即可生成（slbshield/reports/）。", "SLB-Shield");
                return;
            }
            BrowserUtil.browse(f);
        }
    }

    /** 使用引导（插件自带的引导页，定位到安卓章节） */
    public static class Guide extends AnAction {
        @Override
        public @NotNull ActionUpdateThread getActionUpdateThread() { return ActionUpdateThread.BGT; }

        @Override
        public void actionPerformed(@NotNull AnActionEvent e) {
            File b = Bundle.dir();
            File g = b == null ? null : new File(b, "guide/index.html");
            if (g != null && g.isFile()) BrowserUtil.browse(g.toURI().toString() + "#android-studio");
            else Messages.showInfoMessage(e.getProject(), "插件包里没有使用引导，请到客户端或服务器的「使用引导」查看。", "SLB-Shield");
        }
    }
}
