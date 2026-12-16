package com.omnishield.deveco;

import com.intellij.ide.BrowserUtil;
import com.intellij.notification.NotificationGroupManager;
import com.intellij.notification.NotificationType;
import com.intellij.openapi.actionSystem.ActionUpdateThread;
import com.intellij.openapi.actionSystem.AnAction;
import com.intellij.openapi.actionSystem.AnActionEvent;
import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.fileEditor.FileEditorManager;
import com.intellij.openapi.options.ShowSettingsUtil;
import com.intellij.openapi.progress.ProgressIndicator;
import com.intellij.openapi.progress.ProgressManager;
import com.intellij.openapi.progress.Task;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.ui.Messages;
import com.intellij.openapi.vfs.LocalFileSystem;
import com.intellij.openapi.vfs.VirtualFile;
import org.jetbrains.annotations.NotNull;

import java.io.File;

/** 「SLB-Shield」菜单里的各项操作 */
public final class ShieldActions {
    private ShieldActions() {}

    static void toast(Project p, String msg, NotificationType t) {
        NotificationGroupManager.getInstance().getNotificationGroup("OmniShield").createNotification("SLB-Shield 加固", msg, t).notify(p);
    }

    abstract static class Base extends AnAction {
        @Override
        public @NotNull ActionUpdateThread getActionUpdateThread() { return ActionUpdateThread.BGT; }

        boolean visible(Project p) { return p != null && Bundle.isHarmony(p); }

        @Override
        public void update(@NotNull AnActionEvent e) { e.getPresentation().setEnabled(visible(e.getProject())); }
    }

    /** 接入当前工程：构建 release 包时自动加固 */
    public static class Connect extends Base {
        @Override
        boolean visible(Project p) { return super.visible(p) && (!Bundle.connected(p) || Bundle.outdated(p.getBasePath())); }

        @Override
        public void update(@NotNull AnActionEvent e) {
            Project p = e.getProject();
            e.getPresentation().setEnabled(visible(p));
            boolean upd = p != null && Bundle.connected(p);
            e.getPresentation().setText(upd ? "更新工程里的加固引擎（设置保留）" : "接入当前工程（构建 release 包时自动加固）");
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
                    toast(p, "已接入：之后构建 release 包（构建 → 编译 Hap(s)/APP(s)）即自动加固。可在「SLB-Shield → 加固设置」里调整各项能力。", NotificationType.INFORMATION);
                    if (openSettings) ShowSettingsUtil.getInstance().showSettingsDialog(p, ShieldConfigurable.class);
                } else Messages.showErrorDialog(p, r[1], "SLB-Shield 接入失败");
            }
        });
    }

    /** 从当前工程移除（还原 hvigorfile.ts，构建记录保留） */
    public static class Disconnect extends Base {
        @Override
        boolean visible(Project p) { return super.visible(p) && Bundle.connected(p); }

        @Override
        public void actionPerformed(@NotNull AnActionEvent e) {
            Project p = e.getProject();
            if (p == null || Messages.showYesNoDialog(p, "移除后构建的安装包不再加固。slbshield/records 里的构建记录会保留（还原崩溃堆栈要用）。确定移除？", "SLB-Shield", null) != Messages.YES) return;
            String[] r = Bundle.install(p, true);
            if ("1".equals(r[0])) toast(p, "已移除，hvigorfile.ts 已还原", NotificationType.INFORMATION);
            else Messages.showErrorDialog(p, r[1], "SLB-Shield 移除失败");
        }
    }

    /** 加固设置（图形化） */
    public static class Settings extends Base {
        @Override
        boolean visible(Project p) { return p != null; }

        @Override
        public void actionPerformed(@NotNull AnActionEvent e) { ShowSettingsUtil.getInstance().showSettingsDialog(e.getProject(), ShieldConfigurable.class); }
    }

    /** 打开最近的加固报告 */
    public static class Report extends Base {
        @Override
        public void actionPerformed(@NotNull AnActionEvent e) {
            Project p = e.getProject();
            File f = p == null ? null : Bundle.latestReport(p);
            if (f == null) {
                Messages.showInfoMessage(p, "还没有加固报告：接入后构建一次 release 包即可生成（slbshield/reports/）。", "SLB-Shield");
                return;
            }
            BrowserUtil.browse(f);
        }
    }

    /** 使用引导（插件自带的引导页） */
    public static class Guide extends AnAction {
        @Override
        public @NotNull ActionUpdateThread getActionUpdateThread() { return ActionUpdateThread.BGT; }

        @Override
        public void actionPerformed(@NotNull AnActionEvent e) {
            File b = Bundle.dir();
            File g = b == null ? null : new File(b, "guide/index.html");
            if (g != null && g.isFile()) {
                BrowserUtil.browse(g);
                return;
            }
            File readme = b == null ? null : new File(b, "README.md");
            VirtualFile v = readme == null ? null : LocalFileSystem.getInstance().refreshAndFindFileByIoFile(readme);
            if (v != null && e.getProject() != null) FileEditorManager.getInstance(e.getProject()).openFile(v, true);
        }
    }
}
