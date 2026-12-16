package com.omnishield.deveco;

import com.intellij.execution.configurations.GeneralCommandLine;
import com.intellij.ide.util.PropertiesComponent;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** 找 node 与 shield.mjs，拼出 `node shield.mjs harden <目标> ...` 命令。插件只是外壳，加固全部由 OmniShield 命令行完成。 */
public final class ShieldRunner {
    static final String KEY_SHIELD = "omnishield.shieldPath";
    static final String KEY_NODE = "omnishield.nodePath";

    private ShieldRunner() {}

    static PropertiesComponent props() { return PropertiesComponent.getInstance(); }

    /** shield.mjs：设置 → 环境变量 OMNISHIELD_HOME → null（由调用方提示设置） */
    static String shieldPath() {
        String p = props().getValue(KEY_SHIELD);
        if (p != null && new File(p).isFile()) return p;
        String home = System.getenv("OMNISHIELD_HOME");
        if (home != null && new File(home, "shield.mjs").isFile()) return new File(home, "shield.mjs").getPath();
        // 插件自带的加固引擎（无需另装 OmniShield）
        File e = Bundle.engine();
        return e != null ? e.getPath() : null;
    }

    /** node：设置 → 常见安装位置 → PATH → DevEco 自带 node（v18，部分功能可能不可用） */
    static String nodePath() {
        String p = props().getValue(KEY_NODE);
        if (p != null && new File(p).canExecute()) return p;
        String exe = System.getProperty("os.name").toLowerCase().contains("win") ? "node.exe" : "node";
        // 优先 DevEco 自带的 node（与 hvigor 构建同一个）
        for (String x : new String[] {"tools/node/bin/" + exe, "tools/node/" + exe}) {
            File f = new File(System.getProperty("idea.home.path", ""), x);
            if (f.canExecute()) return f.getPath();
        }
        List<String> c = new ArrayList<>(List.of("/opt/homebrew/bin/node", "/usr/local/bin/node", "/usr/bin/node"));
        String path = System.getenv("PATH");
        if (path != null) for (String d : path.split(File.pathSeparator)) c.add(new File(d, exe).getPath());
        String pf = System.getenv("ProgramFiles");
        if (pf != null) c.add(new File(pf, "nodejs\\node.exe").getPath());
        c.add(new File(System.getProperty("idea.home.path", ""), "tools/node/bin/" + exe).getPath());
        c.add(new File(System.getProperty("idea.home.path", ""), "tools/node/" + exe).getPath());
        for (String x : c) if (new File(x).canExecute()) return x;
        return exe;
    }

    static GeneralCommandLine command(String node, String shield, String target, List<String> extra) {
        List<String> args = new ArrayList<>(List.of(node, shield, "harden", target));
        args.addAll(extra);
        GeneralCommandLine cl = new GeneralCommandLine(args)
                .withWorkDirectory(new File(shield).getParentFile())
                .withCharset(StandardCharsets.UTF_8)
                .withParentEnvironmentType(GeneralCommandLine.ParentEnvironmentType.CONSOLE);
        // 让加固流程里的 hvigor / ohpm 用当前这套 DevEco
        String ide = System.getProperty("idea.home.path");
        if (ide != null) cl.withEnvironment("DEVECO_STUDIO_HOME", ide);
        cl.withEnvironment("FORCE_COLOR", "0");
        return cl;
    }

    static boolean isPackage(String name) {
        String n = name.toLowerCase();
        return n.endsWith(".hap") || n.endsWith(".hsp") || n.endsWith(".app");
    }
}
