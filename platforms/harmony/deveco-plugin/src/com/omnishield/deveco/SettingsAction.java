package com.omnishield.deveco;

import com.intellij.openapi.actionSystem.ActionUpdateThread;
import com.intellij.openapi.actionSystem.AnAction;
import com.intellij.openapi.actionSystem.AnActionEvent;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.ui.Messages;
import org.jetbrains.annotations.NotNull;

import java.io.File;

/** 工具菜单：「OmniShield 设置」——shield.mjs 与 node 路径 */
public class SettingsAction extends AnAction {
    @Override
    public @NotNull ActionUpdateThread getActionUpdateThread() { return ActionUpdateThread.BGT; }

    @Override
    public void actionPerformed(@NotNull AnActionEvent e) { ask(e.getProject()); }

    static void ask(Project project) {
        String cur = ShieldRunner.shieldPath();
        String s = Messages.showInputDialog(project, "OmniShield 的 shield.mjs 路径（也可设置环境变量 OMNISHIELD_HOME）：", "OmniShield 设置", null, cur == null ? "" : cur, null);
        if (s == null) return;
        s = s.trim();
        if (!new File(s).isFile()) {
            Messages.showErrorDialog(project, "找不到文件：" + s, "OmniShield 设置");
            return;
        }
        ShieldRunner.props().setValue(ShieldRunner.KEY_SHIELD, s);
        String n = Messages.showInputDialog(project, "node 可执行文件路径（建议 Node 20 及以上）：", "OmniShield 设置", null, ShieldRunner.nodePath(), null);
        if (n != null && !n.isBlank()) ShieldRunner.props().setValue(ShieldRunner.KEY_NODE, n.trim());
    }
}
