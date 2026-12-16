package com.omnishield.deveco;

import com.intellij.execution.executors.DefaultRunExecutor;
import com.intellij.execution.filters.TextConsoleBuilderFactory;
import com.intellij.execution.process.KillableColoredProcessHandler;
import com.intellij.execution.process.ProcessEvent;
import com.intellij.execution.process.ProcessListener;
import com.intellij.execution.ui.ConsoleView;
import com.intellij.execution.ui.RunContentDescriptor;
import com.intellij.execution.ui.RunContentManager;
import com.intellij.notification.NotificationGroupManager;
import com.intellij.notification.NotificationType;
import com.intellij.openapi.actionSystem.ActionUpdateThread;
import com.intellij.openapi.actionSystem.AnAction;
import com.intellij.openapi.actionSystem.AnActionEvent;
import com.intellij.openapi.actionSystem.CommonDataKeys;
import com.intellij.openapi.fileEditor.FileDocumentManager;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.ui.Messages;
import com.intellij.openapi.vfs.VirtualFile;
import com.intellij.openapi.vfs.VirtualFileManager;
import org.jetbrains.annotations.NotNull;

import java.util.List;

/** 工具菜单 / 项目视图右键：「OmniShield 加固」。选中 .hap/.hsp/.app 时加固该包（安全检测 + 重签名），否则加固当前工程（源码级，工程会先复制，不改原工程） */
public class HardenAction extends AnAction {
    @Override
    public @NotNull ActionUpdateThread getActionUpdateThread() { return ActionUpdateThread.BGT; }

    @Override
    public void update(@NotNull AnActionEvent e) {
        Project p = e.getProject();
        VirtualFile f = e.getData(CommonDataKeys.VIRTUAL_FILE);
        e.getPresentation().setEnabled(p != null && p.getBasePath() != null);
        e.getPresentation().setText(f != null && !f.isDirectory() && ShieldRunner.isPackage(f.getName()) ? "立即加固此安装包（安全检测 / 重签名）" : "立即加固当前工程（输出到副本目录）");
    }

    @Override
    public void actionPerformed(@NotNull AnActionEvent e) {
        Project project = e.getProject();
        if (project == null) return;
        VirtualFile f = e.getData(CommonDataKeys.VIRTUAL_FILE);
        String target = f != null && !f.isDirectory() && ShieldRunner.isPackage(f.getName()) ? f.getPath() : project.getBasePath();
        String shield = ShieldRunner.shieldPath();
        if (shield == null) {
            SettingsAction.ask(project);
            shield = ShieldRunner.shieldPath();
            if (shield == null) return;
        }
        FileDocumentManager.getInstance().saveAllDocuments();
        try {
            KillableColoredProcessHandler h = new KillableColoredProcessHandler(ShieldRunner.command(ShieldRunner.nodePath(), shield, target, List.of("--target", "harmony")));
            ConsoleView console = TextConsoleBuilderFactory.getInstance().createBuilder(project).getConsole();
            console.attachToProcess(h);
            RunContentDescriptor d = new RunContentDescriptor(console, h, console.getComponent(), "OmniShield 加固");
            RunContentManager.getInstance(project).showRunContent(DefaultRunExecutor.getRunExecutorInstance(), d);
            h.addProcessListener(new ProcessListener() {
                @Override
                public void processTerminated(@NotNull ProcessEvent ev) {
                    VirtualFileManager.getInstance().asyncRefresh(null);
                    boolean ok = ev.getExitCode() == 0;
                    NotificationGroupManager.getInstance().getNotificationGroup("OmniShield")
                            .createNotification("OmniShield", ok ? "加固完成，产物位置见运行窗口输出" : "加固失败（退出码 " + ev.getExitCode() + "），详情见运行窗口", ok ? NotificationType.INFORMATION : NotificationType.ERROR)
                            .notify(project);
                }
            });
            h.startNotify();
        } catch (Exception ex) {
            Messages.showErrorDialog(project, "无法启动 OmniShield：" + ex.getMessage() + "\n请在 工具 → OmniShield 设置 里检查 node 与 shield.mjs 路径。", "OmniShield");
        }
    }
}
