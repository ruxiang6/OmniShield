package com.omnishield.deveco;

import com.intellij.execution.process.CapturingProcessHandler;
import com.intellij.execution.process.ProcessOutput;
import com.intellij.openapi.actionSystem.ActionManager;
import com.intellij.openapi.actionSystem.AnAction;
import com.intellij.openapi.actionSystem.DefaultActionGroup;
import com.intellij.openapi.application.ApplicationStarter;
import org.jetbrains.annotations.NotNull;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * 无界面命令（CI 用）：devecostudio omnishield [--shield shield.mjs] <工程目录 | .hap/.app> [其它 harden 参数]
 * 在 DevEco 进程里用与菜单相同的代码路径执行加固，并检查菜单项已注册；退出码即加固结果。
 */
public class CliStarter implements ApplicationStarter {
    @Override
    public boolean isHeadless() { return true; }

    @Override
    public void main(@NotNull List<String> raw) {
        List<String> args = new ArrayList<>(raw.subList(1, raw.size()));
        String shield = null;
        int i = args.indexOf("--shield");
        if (i >= 0 && i + 1 < args.size()) {
            shield = args.get(i + 1);
            args.remove(i + 1);
            args.remove(i);
        }
        if (shield == null) shield = ShieldRunner.shieldPath();
        AnAction a = ActionManager.getInstance().getAction("OmniShield.Harden");
        DefaultActionGroup tools = (DefaultActionGroup) ActionManager.getInstance().getAction("MainMenu");
        ActionManager am = ActionManager.getInstance();
        DefaultActionGroup grp = (DefaultActionGroup) am.getAction("OmniShield.Group");
        boolean inMenu = a != null && tools != null && grp != null
                && Arrays.stream(tools.getChildActionsOrStubs()).anyMatch(x -> "OmniShield.Group".equals(am.getId(x)))
                && Arrays.stream(grp.getChildActionsOrStubs()).anyMatch(x -> "OmniShield.Harden".equals(am.getId(x)));
        System.out.println("[omnishield] 菜单项已注册：" + (a != null) + "，位于顶部菜单 SLB-Shield：" + inMenu);
        if (shield == null || args.isEmpty()) {
            System.out.println("[omnishield] 用法：devecostudio omnishield [--shield shield.mjs] <工程目录 | 安装包> [harden 参数]");
            System.exit(2);
        }
        int code;
        try {
            String target = args.remove(0);
            String node = ShieldRunner.nodePath();
            System.out.println("[omnishield] node=" + node + " shield=" + shield + " target=" + target);
            ProcessOutput out = new CapturingProcessHandler(ShieldRunner.command(node, shield, target, args)).runProcess();
            System.out.print(out.getStdout());
            System.err.print(out.getStderr());
            code = out.getExitCode();
        } catch (Exception ex) {
            ex.printStackTrace();
            code = 3;
        }
        System.out.println("[omnishield] 退出码 " + code);
        System.exit(code == 0 && a != null && inMenu ? 0 : (code == 0 ? 4 : code));
    }
}
