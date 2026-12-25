package com.omnishield.studio;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;
import com.intellij.openapi.options.Configurable;
import com.intellij.openapi.options.ConfigurationException;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.ui.ComboBox;
import com.intellij.openapi.ui.Messages;
import com.intellij.ui.TitledSeparator;
import com.intellij.ui.components.JBCheckBox;
import com.intellij.ui.components.JBLabel;
import com.intellij.ui.components.JBScrollPane;
import com.intellij.ui.components.JBTextField;
import com.intellij.util.ui.FormBuilder;
import com.intellij.util.ui.JBUI;
import com.intellij.util.ui.UIUtil;
import org.jetbrains.annotations.Nls;
import org.jetbrains.annotations.Nullable;

import javax.swing.*;
import java.awt.*;
import java.io.File;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Settings → Tools → SLB-Shield 加固：图形化设置本工程的安卓加固能力，「应用」时写入工程 slbshield/config.json 与 slbshield/policy.json
 * （下次 release 构建生效，不用手改 JSON）。工程未接入时先显示「接入」按钮。
 */
public class ShieldConfigurable implements Configurable {
    private final Project project;
    private final String base;
    private JPanel root;
    private JBLabel status;
    private JButton connectBtn;

    // 构建
    final JBCheckBox enable = new JBCheckBox("构建时自动加固");
    final JBTextField buildTypes = new JBTextField();
    final JBCheckBox failOnError = new JBCheckBox("加固失败时让构建失败（推荐）");
    // DEX
    final JBCheckBox stringEncrypt = new JBCheckBox("字符串加密");
    final JBCheckBox stripLogs = new JBCheckBox("删除日志（Log.*、System.out、printStackTrace）");
    final JBCheckBox extract = new JBCheckBox("函数抽取（内存里的 DEX 只有空方法）");
    final JBCheckBox antiDump = new JBCheckBox("防内存 dump（抹掉内存中 DEX 的文件头与结构表）");
    final JBCheckBox cff = new JBCheckBox("控制流平坦化（全部业务方法）");
    final JBTextField vmp = new JBTextField();
    final JBCheckBox vmpAuto = new JBCheckBox("自动虚拟化名称含 encrypt / sign / token / key 的方法");
    final JBTextField java2c = new JBTextField();
    // SO
    final JBCheckBox soPack = new JBCheckBox("SO 代码加壳（代码段加密 + 运行期哈希防 hook）");
    final JBCheckBox soEphemeral = new JBCheckBox("SO 落地即删（解密到随机目录，加载后删除）");
    final JBTextField soVmp = new JBTextField();
    // NDK 编译期混淆（config.json 的 nativeObfuscation / keyFunctions，与 DevEco 插件同名）
    static final String[] OBF = {"off", "all", "key"};
    final ComboBox<String> nativeObf = new ComboBox<>(new String[] {"关闭（默认）", "全部函数", "只混淆关键函数"});
    final JBTextField keyFuncs = new JBTextField();
    final JBLabel obfNote = new JBLabel();
    // 数据与界面
    final JBCheckBox prefs = new JBCheckBox("SharedPreferences 透明加密（Keystore 保护密钥）");
    final JBCheckBox sqlite = new JBCheckBox("SQLite 数据库落盘加密");
    final JBCheckBox fileIntegrity = new JBCheckBox("全文件完整性校验（包内文件被改 / 删 / 加即处置）");
    final JBCheckBox disableBackup = new JBCheckBox("关闭 adb 备份");
    final JBCheckBox hijackNotice = new JBCheckBox("防界面劫持：应用退到后台时提示用户");
    final JBCheckBox hijackOverlay = new JBCheckBox("防悬浮窗遮挡（被遮挡时不接收触摸）");
    final JBCheckBox protectWindows = new JBCheckBox("防截屏 / 录屏（截图、录屏、任务预览为黑）");
    // 运行时
    final Map<String, ComboBox<String>> dets = new LinkedHashMap<>();
    final JBTextField server = new JBTextField();

    static final String[][] DETS = {
        {"debugger", "调试器附加"}, {"injection", "注入（Frida 等）"}, {"hook", "Hook 框架"}, {"integrity", "完整性 / 重打包"},
        {"fridaPort", "Frida 端口"}, {"root", "Root 环境"}, {"emulator", "模拟器"}, {"multiOpen", "应用分身 / 多开"},
        {"proxy", "网络代理"}, {"speedHack", "变速器"}, {"screenCapture", "截屏 / 录屏"}, {"mockLocation", "虚拟定位"},
        {"accessibility", "第三方无障碍"}, {"screenShare", "投屏 / 共享屏幕"}, {"usbDebug", "USB 调试"}, {"remoteControl", "远程控制软件"},
        {"cloudPhone", "云手机"}, {"memoryTool", "内存修改工具"}, {"autoClicker", "脚本 / 连点器"}
    };
    static final String[] ACT = {"ignore", "log", "report", "warn", "block", "exit"};
    static final String[] ACT_ZH = {"忽略", "仅记录", "上报", "提示用户", "阻断", "退出应用"};

    private String snapshot = "";

    public ShieldConfigurable(Project project) { this(project, project.getBasePath()); }

    /** 自检用：只给工程路径（project 可为 null） */
    ShieldConfigurable(Project project, String base) {
        this.project = project;
        this.base = base;
    }

    @Override
    public @Nls String getDisplayName() { return "SLB-Shield 加固"; }

    @Override
    public @Nullable JComponent createComponent() {
        status = new JBLabel();
        connectBtn = new JButton("接入当前工程");
        connectBtn.addActionListener(e -> {
            String[] r = Bundle.installWithProgress(project, base, false);
            if (!"1".equals(r[0])) Messages.showErrorDialog(project, r[1], "SLB-Shield");
            else if (project != null) ShieldActions.sync(project);
            reset();
        });
        JButton defaults = new JButton("恢复默认");
        defaults.addActionListener(e -> load(Bundle.engineDefaults(), new JsonObject(), true));
        JPanel head = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        head.add(status);
        head.add(Box.createHorizontalStrut(12));
        head.add(connectBtn);
        head.add(Box.createHorizontalStrut(8));
        head.add(defaults);

        for (String[] d : DETS) dets.put(d[0], new ComboBox<>(ACT_ZH));
        for (JBTextField t : new JBTextField[] {buildTypes, vmp, java2c, soVmp, server, keyFuncs}) t.setColumns(24);
        keyFuncs.getEmptyText().setText("函数名，支持 类名::方法 与 * 通配，逗号分隔");
        obfNote.setForeground(com.intellij.ui.JBColor.ORANGE);
        nativeObf.addActionListener(e -> updateObfNote());
        buildTypes.getEmptyText().setText("release（多个用逗号分隔）");
        vmp.getEmptyText().setText("类全名#方法名，可用 * 通配");
        java2c.getEmptyText().setText("写法同上，只选核心算法");
        soVmp.getEmptyText().setText("库名#函数名，可用 * 通配");
        server.getEmptyText().setText("https://…（不填为离线，只在本机处置）");

        FormBuilder f = FormBuilder.createFormBuilder()
            .addComponent(head)
            .addComponent(hint("修改后点「应用」即写入工程 slbshield/ 下的配置，下次 release 构建（Generate Signed Bundle / APK、assembleRelease）生效；debug 不加固。"))
            .addComponent(new TitledSeparator("构建"))
            .addComponent(enable).addLabeledComponent("加固的构建类型：", buildTypes).addComponent(failOnError)
            .addComponent(new TitledSeparator("DEX 保护"))
            .addComponent(stringEncrypt).addComponent(stripLogs).addComponent(extract).addComponent(antiDump).addComponent(cff)
            .addLabeledComponent("代码虚拟化（VMP）：", vmp).addComponent(vmpAuto)
            .addLabeledComponent("Java2C：", java2c)
            .addComponent(hint("VMP / Java2C 的方法执行变慢：只选签名、加解密、风控等核心算法，不要选绘制、列表滚动等高频方法。可用 * 通配。"))
            .addComponent(new TitledSeparator("原生库（SO）"))
            .addComponent(soPack).addComponent(soEphemeral).addLabeledComponent("SO 虚拟化：", soVmp)
            .addLabeledComponent("编译期混淆（NDK）：", nativeObf).addLabeledComponent("关键函数：", keyFuncs).addComponent(obfNote)
            .addComponent(hint("编译期混淆作用于工程里用 CMake / ndk-build 编译的 C / C++ 代码（指令替换、基本块分裂、虚假控制流、间接跳转、字符串加密），只在上面的加固构建类型生效；没有源码的第三方 .so 用上面的 SO 加壳 / SO 虚拟化。"))
            .addComponent(new TitledSeparator("数据与界面"))
            .addComponent(prefs).addComponent(sqlite).addComponent(fileIntegrity).addComponent(disableBackup)
            .addComponent(hijackNotice).addComponent(hijackOverlay).addComponent(protectWindows)
            .addComponent(hint("防截屏开启后用户自己也截不了图，按业务需要开启（默认关）。"))
            .addComponent(new TitledSeparator("运行时防护（命中后的处置）"));
        JPanel grid = new JPanel(new GridLayout(0, 2, JBUI.scale(16), JBUI.scale(4)));
        for (String[] d : DETS) {
            JPanel row = new JPanel(new BorderLayout(JBUI.scale(8), 0));
            JBLabel l = new JBLabel(d[1]);
            l.setPreferredSize(new Dimension(JBUI.scale(118), l.getPreferredSize().height));
            row.add(l, BorderLayout.WEST);
            row.add(dets.get(d[0]), BorderLayout.CENTER);
            grid.add(row);
        }
        f.addComponent(grid)
            .addComponent(new TitledSeparator("风控服务端"))
            .addLabeledComponent("风控服务器：", server)
            .addComponentFillVertically(new JPanel(), 0);
        JPanel form = f.getPanel();
        form.setBorder(JBUI.Borders.empty(8));
        root = new JPanel(new BorderLayout());
        JBScrollPane sp = new JBScrollPane(form, ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED, ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        root.add(sp, BorderLayout.CENTER);
        reset();
        return root;
    }

    /** 灰色说明文字，按设置页宽度自动换行（不出现横向滚动条） */
    private static JComponent hint(String s) {
        return com.intellij.openapi.ui.panel.ComponentPanelBuilder.createCommentComponent(s, true, 48, true);
    }

    private void updateObfNote() {
        int i = nativeObf.getSelectedIndex();
        keyFuncs.setEnabled(i == 2 && nativeObf.isEnabled());
        obfNote.setText(i == 1 ? "全部函数混淆后原生代码运行会变慢约 1～2 倍；性能敏感的游戏建议只混淆关键函数" : i == 2 ? "只处理填写的函数，其余代码保持原性能" : "");
    }

    private File cfgFile() { return new File(base, "slbshield/config.json"); }

    private File polFile() { return new File(base, "slbshield/policy.json"); }

    private static boolean bool(JsonObject o, String k, boolean def) {
        JsonElement e = o.get(k);
        return e != null && e.isJsonPrimitive() && e.getAsJsonPrimitive().isBoolean() ? e.getAsBoolean() : def;
    }

    private static String str(JsonObject o, String k, String def) {
        JsonElement e = o.get(k);
        return e != null && e.isJsonPrimitive() ? e.getAsString() : def;
    }

    private static JsonObject obj(JsonObject o, String k) {
        JsonElement e = o.get(k);
        return e != null && e.isJsonObject() ? e.getAsJsonObject() : new JsonObject();
    }

    private static String list(JsonElement e) {
        StringBuilder s = new StringBuilder();
        if (e != null && e.isJsonArray()) for (JsonElement x : e.getAsJsonArray()) s.append(s.length() > 0 ? ", " : "").append(x.getAsString());
        return s.toString();
    }

    private static JsonArray arr(String text) {
        JsonArray a = new JsonArray();
        for (String x : text.split("[,，\\s]+")) if (!x.isBlank()) a.add(x.trim());
        return a;
    }

    /** 把（默认策略 + 工程策略）与 config 显示到界面；forceDefaults 时 config 也用默认 */
    private void load(JsonObject defaults, JsonObject projectPolicy, boolean forceDefaults) {
        JsonObject pol = Bundle.merge(defaults, projectPolicy);
        JsonObject a = obj(pol, "android");
        JsonObject cfg = forceDefaults ? new JsonObject() : Bundle.read(cfgFile());
        enable.setSelected(bool(cfg, "enable", true));
        String bt = list(cfg.get("buildTypes"));
        buildTypes.setText(bt.isEmpty() ? "release" : bt);
        failOnError.setSelected(bool(cfg, "failOnError", true));
        int oi = java.util.Arrays.asList(OBF).indexOf(str(cfg, "nativeObfuscation", "off").toLowerCase());
        nativeObf.setSelectedIndex(oi < 0 ? 0 : oi);
        keyFuncs.setText(list(cfg.get("keyFunctions")));
        if (obfNote != null) updateObfNote();
        stringEncrypt.setSelected(bool(a, "stringEncrypt", true));
        stripLogs.setSelected(!Boolean.FALSE.toString().equals(str(a, "stripLogs", "true")));
        extract.setSelected(bool(a, "extract", true));
        antiDump.setSelected(bool(a, "antiDump", true));
        cff.setSelected(bool(obj(a, "cff"), "enabled", false));
        vmp.setText(list(obj(a, "vmp").get("include")));
        vmpAuto.setSelected(bool(obj(a, "vmp"), "auto", false));
        java2c.setText(list(obj(a, "java2c").get("include")));
        soPack.setSelected(bool(a, "soPack", true));
        soEphemeral.setSelected(bool(a, "soEphemeral", true));
        soVmp.setText(list(obj(a, "soVmp").get("include")));
        JsonObject de = obj(a, "dataEncrypt");
        prefs.setSelected(bool(de, "sharedPreferences", true));
        sqlite.setSelected(bool(de, "sqlite", true));
        fileIntegrity.setSelected(bool(a, "fileIntegrity", true));
        disableBackup.setSelected(bool(a, "disableBackup", true));
        hijackNotice.setSelected(bool(obj(a, "hijack"), "notice", true));
        hijackOverlay.setSelected(bool(obj(a, "hijack"), "overlay", true));
        JsonObject d = obj(a, "detections");
        protectWindows.setSelected(bool(obj(d, "screenCapture"), "protectWindows", false));
        for (String[] x : DETS) {
            int i = java.util.Arrays.asList(ACT).indexOf(str(obj(d, x[0]), "action", "report"));
            dets.get(x[0]).setSelectedIndex(i < 0 ? 2 : i);
        }
        server.setText(str(obj(pol, "server"), "url", ""));
    }

    private String state() {
        StringBuilder s = new StringBuilder();
        for (JBCheckBox c : new JBCheckBox[] {enable, failOnError, stringEncrypt, stripLogs, extract, antiDump, cff, vmpAuto, soPack, soEphemeral, prefs, sqlite, fileIntegrity, disableBackup, hijackNotice, hijackOverlay, protectWindows}) s.append(c.isSelected() ? '1' : '0');
        for (JBTextField t : new JBTextField[] {buildTypes, vmp, java2c, soVmp, server, keyFuncs}) s.append('|').append(t.getText());
        s.append('|').append(nativeObf.getSelectedIndex());
        for (ComboBox<String> c : dets.values()) s.append(c.getSelectedIndex());
        return s.toString();
    }

    private void setEnabled(boolean on) {
        for (Component c : ((JPanel) ((JBScrollPane) root.getComponent(0)).getViewport().getView()).getComponents())
            if (c != null && !(c instanceof JPanel && ((JPanel) c).getComponentCount() > 0 && ((JPanel) c).getComponent(0) == status)) setTree(c, on);
    }

    private static void setTree(Component c, boolean on) {
        c.setEnabled(on);
        if (c instanceof Container) for (Component x : ((Container) c).getComponents()) setTree(x, on);
    }

    @Override
    public void reset() {
        if (root == null) return;
        boolean android = Bundle.isAndroid(base);
        boolean conn = Bundle.connected(base);
        status.setText(!android ? "当前工程不是 Gradle 工程（根目录没有 settings.gradle）" : conn ? "✔ 本工程已接入：release 构建时自动加固" : "本工程尚未接入加固");
        connectBtn.setVisible(android && !conn);
        JsonObject pp = Bundle.read(polFile());
        load(Bundle.engineDefaults(), pp, false);
        setEnabled(conn);
        connectBtn.setEnabled(true);
        updateObfNote();
        snapshot = state();
    }

    @Override
    public boolean isModified() { return root != null && Bundle.connected(base) && !state().equals(snapshot); }

    @Override
    public void apply() throws ConfigurationException {
        if (!Bundle.connected(base)) return;
        if (arr(buildTypes.getText()).isEmpty()) throw new ConfigurationException("请填写要加固的构建类型（一般是 release）");
        if (nativeObf.getSelectedIndex() == 2 && arr(keyFuncs.getText()).isEmpty()) throw new ConfigurationException("选择了「只混淆关键函数」：请填写关键函数名");
        if (project != null && arr(buildTypes.getText()).toString().toLowerCase().contains("\"debug\"") && !state().equals(snapshot))
            Messages.showInfoMessage(project, "已选择 debug 也加固：运行 / 调试时每次构建都会加固，构建变慢，断点调试会被防护拦截（调试器 = 退出）。", "SLB-Shield");
        try {
            JsonObject cfg = Bundle.read(cfgFile());
            cfg.addProperty("enable", enable.isSelected());
            cfg.add("buildTypes", arr(buildTypes.getText()));
            cfg.addProperty("failOnError", failOnError.isSelected());
            cfg.addProperty("nativeObfuscation", OBF[nativeObf.getSelectedIndex()]);
            cfg.add("keyFunctions", arr(keyFuncs.getText()));
            if (!cfg.has("policy")) cfg.addProperty("policy", "policy.json");
            Bundle.write(cfgFile(), cfg);

            JsonObject pol = Bundle.read(polFile());
            pol.addProperty("_说明", "由 Android Studio「Settings → Tools → SLB-Shield 加固」生成，与默认策略深合并；也可手工增加其它字段");
            JsonObject a = obj(pol, "android");
            Map<String, JBCheckBox> m = new LinkedHashMap<>();
            m.put("stringEncrypt", stringEncrypt); m.put("stripLogs", stripLogs); m.put("extract", extract); m.put("antiDump", antiDump);
            m.put("soPack", soPack); m.put("soEphemeral", soEphemeral); m.put("fileIntegrity", fileIntegrity); m.put("disableBackup", disableBackup);
            for (Map.Entry<String, JBCheckBox> e : m.entrySet()) a.add(e.getKey(), new JsonPrimitive(e.getValue().isSelected()));
            JsonObject c = obj(a, "cff");
            c.addProperty("enabled", cff.isSelected());
            a.add("cff", c);
            JsonObject v = obj(a, "vmp");
            v.add("include", arr(vmp.getText()));
            v.addProperty("auto", vmpAuto.isSelected());
            a.add("vmp", v);
            JsonObject j = obj(a, "java2c");
            j.add("include", arr(java2c.getText()));
            a.add("java2c", j);
            JsonObject sv = obj(a, "soVmp");
            sv.add("include", arr(soVmp.getText()));
            a.add("soVmp", sv);
            JsonObject de = obj(a, "dataEncrypt");
            de.addProperty("sharedPreferences", prefs.isSelected());
            de.addProperty("sqlite", sqlite.isSelected());
            a.add("dataEncrypt", de);
            JsonObject hj = obj(a, "hijack");
            hj.addProperty("notice", hijackNotice.isSelected());
            hj.addProperty("overlay", hijackOverlay.isSelected());
            a.add("hijack", hj);
            JsonObject d = obj(a, "detections");
            for (String[] x : DETS) {
                JsonObject one = obj(d, x[0]);
                one.addProperty("action", ACT[dets.get(x[0]).getSelectedIndex()]);
                if ("screenCapture".equals(x[0])) one.addProperty("protectWindows", protectWindows.isSelected());
                d.add(x[0], one);
            }
            a.add("detections", d);
            pol.add("android", a);
            JsonObject s = obj(pol, "server");
            s.addProperty("url", server.getText().trim());
            pol.add("server", s);
            Bundle.write(polFile(), pol);
            snapshot = state();
        } catch (Exception e) {
            throw new ConfigurationException("保存失败：" + e.getMessage());
        }
    }

    @Override
    public void disposeUIResources() { root = null; }
}
