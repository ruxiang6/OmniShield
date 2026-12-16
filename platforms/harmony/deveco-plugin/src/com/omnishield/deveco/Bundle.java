package com.omnishield.deveco;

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
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 插件自带的构建插件与加固引擎（插件目录下 bundle/：install.mjs、lib.mjs、slbshield/ 含 engine/），以及工程里 slbshield/ 配置的读写。
 * 「接入工程」= 用 DevEco 自带的 node 运行 bundle/install.mjs（与独立插件包的安装脚本是同一份代码，已实测）。
 */
public final class Bundle {
    static final String ID = "com.omnishield.deveco";
    static final Gson GSON = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();

    private Bundle() {}

    /** 插件目录下的 bundle/（开发时可用环境变量 SLBSHIELD_BUNDLE 指定） */
    static File dir() {
        String env = System.getenv("SLBSHIELD_BUNDLE");
        if (env != null && new File(env, "install.mjs").isFile()) return new File(env);
        IdeaPluginDescriptor d = PluginManagerCore.getPlugin(PluginId.getId(ID));
        if (d == null) return null;
        Path p = d.getPluginPath();
        File b = p.resolve("bundle").toFile();
        return new File(b, "install.mjs").isFile() ? b : null;
    }

    /** 自带的加固引擎（bundle/slbshield/engine/shield.mjs） */
    static File engine() {
        File b = dir();
        File e = b == null ? null : new File(b, "slbshield/engine/shield.mjs");
        return e != null && e.isFile() ? e : null;
    }

    static String version() {
        IdeaPluginDescriptor d = PluginManagerCore.getPlugin(PluginId.getId(ID));
        return d == null ? "" : d.getVersion();
    }

    /** 已接入工程里的引擎是否来自旧版插件 */
    static boolean outdated(String base) {
        try {
            File f = new File(base, "slbshield/.ide-version");
            return !f.isFile() || !Files.readString(f.toPath(), StandardCharsets.UTF_8).trim().equals(version());
        } catch (Exception e) {
            return true;
        }
    }

    /** DevEco 自带的 node（与 hvigor 构建用的是同一个） */
    static String node() {
        String home = System.getProperty("idea.home.path", "");
        boolean win = System.getProperty("os.name").toLowerCase().contains("win");
        File n = win ? new File(home, "tools/node/node.exe") : new File(home, "tools/node/bin/node");
        return n.canExecute() ? n.getPath() : ShieldRunner.nodePath();
    }

    static boolean isHarmony(Project p) { return isHarmony(p == null ? null : p.getBasePath()); }

    static boolean isHarmony(String b) { return b != null && new File(b, "build-profile.json5").isFile() && new File(b, "AppScope").isDirectory(); }

    static boolean connected(Project p) { return connected(p == null ? null : p.getBasePath()); }

    static boolean connected(String b) { return b != null && new File(b, "slbshield/hvigor.ts").isFile(); }

    static String[] install(Project p, boolean remove) {
        String[] r = install(p.getBasePath(), remove);
        if (p.getBaseDir() != null) p.getBaseDir().refresh(true, true);
        return r;
    }

    /** 接入（remove = false）或移除工程：返回 [是否成功, 输出] */
    static String[] install(String base, boolean remove) {
        File b = dir();
        if (b == null) return new String[] {"0", "插件包不完整：找不到 bundle/install.mjs，请重新安装 SLB-Shield 插件"};
        List<String> args = new ArrayList<>(List.of(node(), new File(b, "install.mjs").getPath(), base));
        if (remove) args.add("--remove");
        try {
            GeneralCommandLine cl = new GeneralCommandLine(args).withWorkDirectory(b).withCharset(StandardCharsets.UTF_8).withEnvironment("FORCE_COLOR", "0");
            ProcessOutput o = new CapturingProcessHandler(cl).runProcess(120_000);
            LocalFileSystem.getInstance().refreshAndFindFileByPath(base);
            String text = (o.getStdout() + o.getStderr()).trim();
            // 记下接入时的插件版本：插件升级后打开工程会提示更新工程里的加固引擎
            if (o.getExitCode() == 0 && !remove) Files.writeString(new File(base, "slbshield/.ide-version").toPath(), version(), StandardCharsets.UTF_8);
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

    /** 引擎默认策略（bundle/slbshield/engine/policy.json），设置页显示的初值 = 默认策略 + 工程 slbshield/policy.json 覆盖 */
    static JsonObject engineDefaults() {
        File e = engine();
        return e == null ? new JsonObject() : read(new File(e.getParentFile(), "policy.json"));
    }

    /** 深合并：b 覆盖 a（返回新对象） */
    static JsonObject merge(JsonObject a, JsonObject b) {
        JsonObject r = a.deepCopy();
        for (Map.Entry<String, JsonElement> en : b.entrySet()) {
            JsonElement cur = r.get(en.getKey());
            if (cur != null && cur.isJsonObject() && en.getValue().isJsonObject()) r.add(en.getKey(), merge(cur.getAsJsonObject(), en.getValue().getAsJsonObject()));
            else r.add(en.getKey(), en.getValue().deepCopy());
        }
        return r;
    }

    /** 最近的加固报告（slbshield/reports 下最新的 .html） */
    static File latestReport(Project p) {
        File d = new File(p.getBasePath(), "slbshield/reports");
        File[] fs = d.listFiles((x, n) -> n.endsWith(".html"));
        if (fs == null || fs.length == 0) return null;
        File best = fs[0];
        for (File f : fs) if (f.lastModified() > best.lastModified()) best = f;
        return best;
    }
}
