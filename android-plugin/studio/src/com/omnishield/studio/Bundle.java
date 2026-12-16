package com.omnishield.studio;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.intellij.execution.configurations.GeneralCommandLine;
import com.intellij.execution.process.CapturingProcessHandler;
import com.intellij.execution.process.ProcessOutput;
import com.intellij.ide.plugins.IdeaPluginDescriptor;
import com.intellij.ide.plugins.PluginManagerCore;
import com.intellij.openapi.extensions.PluginId;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.vfs.LocalFileSystem;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 插件自带的安卓构建插件与加固引擎（插件目录下 bundle/：install.mjs、lib.mjs、slbshield/slbshield.gradle、slbshield/engine/），
 * 以及工程 slbshield/ 下配置的读写。「接入工程」= 用本机 Node.js 运行 bundle/install.mjs（与独立插件包的安装脚本同一份代码，已实测）。
 */
public final class Bundle {
    static final String ID = "com.omnishield.studio";
    static final Gson GSON = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();

    private Bundle() {}

    /** 插件目录下的 bundle/（开发时可用环境变量 SLBSHIELD_BUNDLE 指定） */
    static File dir() {
        String env = System.getenv("SLBSHIELD_BUNDLE");
        if (env != null && new File(env, "install.mjs").isFile()) return new File(env);
        IdeaPluginDescriptor d = PluginManagerCore.getPlugin(PluginId.getId(ID));
        if (d == null) return null;
        File b = d.getPluginPath().resolve("bundle").toFile();
        return new File(b, "install.mjs").isFile() ? b : null;
    }

    static File engine() {
        File b = dir();
        File e = b == null ? null : new File(b, "slbshield/engine/shield.mjs");
        return e != null && e.isFile() ? e : null;
    }

    static String version() {
        IdeaPluginDescriptor d = PluginManagerCore.getPlugin(PluginId.getId(ID));
        return d == null ? "" : d.getVersion();
    }

    static boolean outdated(String base) {
        try {
            File f = new File(base, "slbshield/.ide-version");
            return !f.isFile() || !Files.readString(f.toPath(), StandardCharsets.UTF_8).trim().equals(version());
        } catch (Exception e) {
            return true;
        }
    }

    static final boolean WIN = System.getProperty("os.name").toLowerCase().contains("win");

    /** 本机 Node.js（Android Studio 不自带 Node）：环境变量 SLBSHIELD_NODE → 常见安装位置 → nvm → PATH；找不到返回 null */
    static String node() {
        List<String> c = new ArrayList<>();
        String env = System.getenv("SLBSHIELD_NODE");
        if (env != null) c.add(env);
        if (WIN) {
            for (String k : new String[] {"ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"}) {
                String v = System.getenv(k);
                if (v != null) c.add(new File(v, k.equals("LOCALAPPDATA") ? "Programs\\nodejs\\node.exe" : "nodejs\\node.exe").getPath());
            }
        } else {
            c.addAll(List.of("/opt/homebrew/bin/node", "/usr/local/bin/node", "/usr/bin/node"));
            File nvm = new File(System.getProperty("user.home"), ".nvm/versions/node");
            File[] vs = nvm.listFiles();
            if (vs != null) {
                java.util.Arrays.sort(vs, (a, b) -> Long.compare(b.lastModified(), a.lastModified()));
                for (File v : vs) c.add(new File(v, "bin/node").getPath());
            }
        }
        String path = System.getenv("PATH");
        if (path != null) for (String d : path.split(File.pathSeparator)) c.add(new File(d, WIN ? "node.exe" : "node").getPath());
        for (String x : c) if (new File(x).canExecute()) return x;
        return null;
    }

    static final String NO_NODE = "没有找到 Node.js（加固引擎需要 Node.js 20 及以上）。\n请先安装：macOS 运行 brew install node，或到 https://nodejs.org 下载安装，然后重试。\n已装在其它位置时，可设置环境变量 SLBSHIELD_NODE 指向 node 可执行文件。";

    /** 工程根目录：有 settings.gradle / settings.gradle.kts */
    static boolean isAndroid(String b) { return b != null && (new File(b, "settings.gradle").isFile() || new File(b, "settings.gradle.kts").isFile()); }

    static boolean isAndroid(Project p) { return p != null && isAndroid(p.getBasePath()); }

    static boolean connected(String b) { return b != null && new File(b, "slbshield/slbshield.gradle").isFile() && new File(b, "slbshield/engine/shield.mjs").isFile(); }

    static boolean connected(Project p) { return p != null && connected(p.getBasePath()); }

    /** 在界面线程上调用时：放到后台线程执行，期间显示模态进度条（不卡界面，也不触发「EDT 上同步执行进程」错误） */
    static String[] installWithProgress(Project p, String base, boolean remove) {
        var app = com.intellij.openapi.application.ApplicationManager.getApplication();
        if (!app.isDispatchThread()) return p != null ? install(p, remove) : install(base, remove);
        String[][] out = new String[1][];
        com.intellij.openapi.progress.ProgressManager.getInstance().runProcessWithProgressSynchronously(
            () -> out[0] = p != null ? install(p, remove) : install(base, remove), remove ? "SLB-Shield：移除加固" : "SLB-Shield：接入加固", false, p);
        return out[0] != null ? out[0] : new String[] {"0", "已取消"};
    }

    static String[] install(Project p, boolean remove) {
        String[] r = install(p.getBasePath(), remove);
        if (p.getBasePath() != null) {
            var v = LocalFileSystem.getInstance().refreshAndFindFileByPath(p.getBasePath());
            if (v != null) v.refresh(true, true);
        }
        return r;
    }

    /** 接入（remove = false）或移除：返回 [是否成功, 输出] */
    static String[] install(String base, boolean remove) {
        File b = dir();
        if (b == null) return new String[] {"0", "插件包不完整：找不到 bundle/install.mjs，请重新安装 SLB-Shield 插件"};
        String node = node();
        if (node == null) return new String[] {"0", NO_NODE};
        List<String> args = new ArrayList<>(List.of(node, new File(b, "install.mjs").getPath(), base));
        if (remove) args.add("--remove");
        try {
            GeneralCommandLine cl = new GeneralCommandLine(args).withWorkDirectory(b).withCharset(StandardCharsets.UTF_8).withEnvironment("FORCE_COLOR", "0");
            ProcessOutput o = new CapturingProcessHandler(cl).runProcess(180_000);
            String text = (o.getStdout() + o.getStderr()).trim();
            if (o.getExitCode() == 0 && !remove) Files.writeString(new File(base, "slbshield/.ide-version").toPath(), version(), StandardCharsets.UTF_8);
            if (o.getExitCode() == 0 && remove) new File(base, "slbshield/.ide-version").delete();
            return new String[] {o.getExitCode() == 0 ? "1" : "0", text};
        } catch (Exception e) {
            return new String[] {"0", "无法运行安装脚本：" + e.getMessage()};
        }
    }

    static JsonObject read(File f) {
        try {
            if (!f.isFile()) return new JsonObject();
            JsonElement e = JsonParser.parseString(Files.readString(f.toPath(), StandardCharsets.UTF_8));
            return e.isJsonObject() ? e.getAsJsonObject() : new JsonObject();
        } catch (Exception e) {
            return new JsonObject();
        }
    }

    static void write(File f, JsonObject o) throws Exception {
        f.getParentFile().mkdirs();
        Files.writeString(f.toPath(), GSON.toJson(o) + "\n", StandardCharsets.UTF_8);
        LocalFileSystem.getInstance().refreshAndFindFileByIoFile(f);
    }

    /** 引擎默认策略（设置页初值 = 默认策略 + 工程 slbshield/policy.json 覆盖） */
    static JsonObject engineDefaults() {
        File e = engine();
        return e == null ? new JsonObject() : read(new File(e.getParentFile(), "policy.json"));
    }

    static JsonObject merge(JsonObject a, JsonObject b) {
        JsonObject r = a.deepCopy();
        for (Map.Entry<String, JsonElement> en : b.entrySet()) {
            JsonElement cur = r.get(en.getKey());
            if (cur != null && cur.isJsonObject() && en.getValue().isJsonObject()) r.add(en.getKey(), merge(cur.getAsJsonObject(), en.getValue().getAsJsonObject()));
            else r.add(en.getKey(), en.getValue().deepCopy());
        }
        return r;
    }

    static File latestReport(String base) {
        File[] fs = new File(base, "slbshield/reports").listFiles((x, n) -> n.endsWith(".html"));
        if (fs == null || fs.length == 0) return null;
        File best = fs[0];
        for (File f : fs) if (f.lastModified() > best.lastModified()) best = f;
        return best;
    }
}
