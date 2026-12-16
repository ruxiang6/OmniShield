package com.omnishield.deveco;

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
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import javax.swing.*;
import java.awt.*;
import java.io.File;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 设置 → 工具 → SLB-Shield 加固：图形化设置本工程的全部加固能力，保存时写入工程 slbshield/config.json 与 slbshield/policy.json
 * （下次 release 构建即生效，不用手改 JSON）。工程未接入时先显示「接入」按钮。
 */
public class ShieldConfigurable implements Configurable {
    private final Project project;
    private final String base;
    private JPanel root;
    private JBLabel status;
    private JButton connectBtn;

    // 构建
    final JBCheckBox enable = new JBCheckBox("构建时自动加固");
    final ComboBox<String> modes = new ComboBox<>(new String[] {"只在 release 构建时加固（推荐）", "release 与 debug 都加固"});
    final JBCheckBox failOnError = new JBCheckBox("加固失败时让构建失败（推荐；关闭则输出原包并警告）");
    // ArkTS
    final JBCheckBox strings = new JBCheckBox("字符串加密（每个字符串独立密钥流）");
    final JBCheckBox cff = new JBCheckBox("控制流平坦化（含嵌套代码块）");
    final JBCheckBox opaque = new JBCheckBox("虚假控制流（数论恒等式不透明谓词）");
    final JBCheckBox memberRename = new JBCheckBox("成员方法名混淆（ArkGuard 保留的方法名再改一轮）");
    final JBCheckBox keyProtect = new JBCheckBox("硬编码密钥白盒化（自动识别密钥常量）");
    final JBCheckBox arkGuard = new JBCheckBox("叠加华为 ArkGuard 名称混淆");
    final JBCheckBox bytecode = new JBCheckBox("叠加华为字节码混淆（工程兼容 API 13 及以上时生效）");
    final JBCheckBox property = new JBCheckBox("属性名混淆（更强，可能影响 JSON / 反射类用法，自动生成白名单）");
    // 原生
    final ComboBox<String> nativeMode = new ComboBox<>(new String[] {"全部混淆（最强，原生代码会变慢）", "只混淆关键函数", "关闭"});
    final JBTextField keyFuncs = new JBTextField();
    private final JBLabel nativeTip = new JBLabel();
    final JBCheckBox napiRename = new JBCheckBox("NAPI 接口名混淆（C 注册 / 声明 / ArkTS 调用同步改名）");
    final JBCheckBox napiGuard = new JBCheckBox("NAPI 桥接层 hook 检测 + 原生库代码段完整性");
    final JBCheckBox nativeBind = new JBCheckBox("原生库防盗用（拷到别的应用即无法加载）+ 符号隐藏");
    // 运行时
    final JBCheckBox guard = new JBCheckBox("启用运行时防护");
    final Map<String, ComboBox<String>> dets = new LinkedHashMap<>();
    final JBCheckBox protectWindows = new JBCheckBox("窗口隐私模式（截屏 / 录屏 / 后台任务预览为黑）");
    final JBCheckBox hijack = new JBCheckBox("防界面劫持（应用被切到后台时通知提醒用户）");
    final JBCheckBox clipboard = new JBCheckBox("转到后台时清空剪贴板");
    // 数据
    final JBCheckBox prefs = new JBCheckBox("首选项（Preferences）透明加密");
    final JBCheckBox rdb = new JBCheckBox("关系型数据库自动加密");
    final JBCheckBox certs = new JBCheckBox("rawfile 证书 / 密钥 / 配置文件加密");
    final JBCheckBox resInt = new JBCheckBox("资源文件逐个完整性校验");
    // 合规 / 服务端
    final JBCheckBox privacy = new JBCheckBox("加固报告附带隐私合规检测");
    final JBTextField server = new JBTextField();
    final JBTextField fingerprint = new JBTextField();

    static final String[][] DETS = {
        {"debugger", "调试器附加"}, {"injection", "注入 / Hook（含 Frida）"}, {"root", "Root 环境"}, {"emulator", "模拟器"},
        {"resign", "重签名（二次打包）"}, {"usbDebug", "USB 调试 / 开发者模式"}, {"screenCapture", "截屏 / 录屏"}, {"proxy", "网络代理"},
        {"vpn", "VPN"}, {"screenShare", "投屏 / 外接显示"}, {"accessibility", "第三方无障碍服务"}, {"multiOpen", "应用分身 / 多开"},
        {"integrity", "安装包 / 资源完整性"}, {"speed", "变速器"}, {"cloudPhone", "云手机"}
    };
    static final String[] ACT = {"ignore", "log", "report", "warn", "block", "exit"};
    static final String[] ACT_ZH = {"忽略", "仅记录", "上报（默认）", "提示用户", "阻断（提示后不可用）", "退出应用"};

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
            String[] r = project != null ? Bundle.install(project, false) : Bundle.install(base, false);
            if (!"1".equals(r[0])) Messages.showErrorDialog(project, r[1], "SLB-Shield");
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

        for (String[] d : DETS) {
            ComboBox<String> c = new ComboBox<>(ACT_ZH);
            dets.put(d[0], c);
        }
        for (ComboBox<String> c : java.util.List.of(modes, nativeMode)) c.setMinimumAndPreferredWidth(JBUI.scale(360));
        nativeMode.addActionListener(e -> syncNative());
        keyFuncs.getEmptyText().setText("例如：SignOrder, Crypto::Encrypt, *Sign*（函数名、类名::方法名，可用 * 通配）");
        server.getEmptyText().setText("https://风控服务器地址（不填为离线，只在本机处置）");
        fingerprint.getEmptyText().setText("正式签名证书指纹（填写后启用重签名检测）");
        nativeTip.setForeground(UIUtil.getContextHelpForeground());

        FormBuilder f = FormBuilder.createFormBuilder()
            .addComponent(head)
            .addComponent(hint("修改后点「应用」即写入工程 slbshield/ 下的配置，下次 release 构建生效；运行 / 调试（debug）默认不加固。"))
            .addComponent(new TitledSeparator("构建"))
            .addComponent(enable).addLabeledComponent("加固时机：", modes).addComponent(failOnError)
            .addComponent(new TitledSeparator("ArkTS 源码加固"))
            .addComponent(strings).addComponent(cff).addComponent(opaque).addComponent(memberRename).addComponent(keyProtect)
            .addComponent(arkGuard).addComponent(bytecode).addComponent(property)
            .addComponent(new TitledSeparator("原生代码（C/C++）"))
            .addLabeledComponent("编译器级混淆（LLVM）：", nativeMode).addLabeledComponent("关键函数：", keyFuncs).addComponent(nativeTip)
            .addComponent(napiRename).addComponent(napiGuard).addComponent(nativeBind)
            .addComponent(new TitledSeparator("运行时防护（命中后的处置）"))
            .addComponent(guard);
        JPanel grid = new JPanel(new GridLayout(0, 2, JBUI.scale(16), JBUI.scale(4)));
        for (String[] d : DETS) {
            JPanel row = new JPanel(new BorderLayout(JBUI.scale(8), 0));
            JBLabel l = new JBLabel(d[1]);
            l.setPreferredSize(new Dimension(JBUI.scale(150), l.getPreferredSize().height));
            row.add(l, BorderLayout.WEST);
            row.add(dets.get(d[0]), BorderLayout.CENTER);
            grid.add(row);
        }
        f.addComponent(grid).addComponent(protectWindows).addComponent(hijack).addComponent(clipboard)
            .addComponent(new TitledSeparator("数据保护"))
            .addComponent(prefs).addComponent(rdb).addComponent(certs).addComponent(resInt)
            .addComponent(new TitledSeparator("合规与风控服务端"))
            .addComponent(privacy).addLabeledComponent("风控服务器：", server).addLabeledComponent("签名证书指纹：", fingerprint)
            .addComponentFillVertically(new JPanel(), 0);
        JPanel form = f.getPanel();
        form.setBorder(JBUI.Borders.empty(8));
        root = new JPanel(new BorderLayout());
        root.add(new JBScrollPane(form), BorderLayout.CENTER);
        reset();
        return root;
    }

    private static JBLabel hint(String s) {
        JBLabel l = new JBLabel(s);
        l.setForeground(UIUtil.getContextHelpForeground());
        return l;
    }

    private void syncNative() {
        int i = nativeMode.getSelectedIndex();
        keyFuncs.setEnabled(i == 1);
        nativeTip.setText(i == 0 ? "提示：全部混淆时原生代码运行会变慢约 1～2 倍（界面与 ArkTS 不受影响）；音视频、游戏等性能敏感的应用建议「只混淆关键函数」。"
            : i == 1 ? "只有列出的函数经编译器级混淆，其余原生代码保持原性能；字符串加密等源码级保护照常覆盖全部代码。"
            : "不做编译器级混淆，原生代码只做源码级字符串加密 / 平坦化 / 虚假控制流。");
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

    /** 把（默认策略 + 工程策略）与 config 显示到界面；forceDefaults 时 config 也用默认 */
    private void load(JsonObject defaults, JsonObject projectPolicy, boolean forceDefaults) {
        JsonObject pol = Bundle.merge(defaults, projectPolicy);
        JsonObject h = obj(pol, "harmony");
        JsonObject cfg = forceDefaults ? new JsonObject() : Bundle.read(cfgFile());
        enable.setSelected(bool(cfg, "enable", true));
        JsonElement bm = cfg.get("buildModes");
        modes.setSelectedIndex(bm != null && bm.toString().contains("debug") ? 1 : 0);
        failOnError.setSelected(bool(cfg, "failOnError", true));
        strings.setSelected(bool(h, "strings", true));
        cff.setSelected(bool(h, "cff", true));
        opaque.setSelected(bool(h, "opaque", true));
        memberRename.setSelected(bool(h, "memberRename", true));
        keyProtect.setSelected(bool(h, "keyProtect", true));
        arkGuard.setSelected(bool(h, "arkGuard", true));
        bytecode.setSelected(bool(h, "bytecodeObfuscation", true));
        property.setSelected(bool(h, "propertyObfuscation", false));
        String nm = str(cfg, "nativeObfuscation", "all");
        nativeMode.setSelectedIndex("key".equals(nm) ? 1 : "off".equals(nm) ? 2 : 0);
        StringBuilder kf = new StringBuilder();
        JsonElement k = cfg.get("keyFunctions");
        if (k != null && k.isJsonArray()) for (JsonElement x : k.getAsJsonArray()) kf.append(kf.length() > 0 ? ", " : "").append(x.getAsString());
        keyFuncs.setText(kf.toString());
        syncNative();
        napiRename.setSelected(bool(h, "napiRename", true));
        napiGuard.setSelected(bool(h, "napiGuard", true));
        nativeBind.setSelected(bool(h, "nativeBind", true));
        guard.setSelected(bool(h, "guard", true));
        JsonObject d = obj(h, "detections");
        for (String[] x : DETS) {
            String a = str(obj(d, x[0]), "action", "report");
            int i = java.util.Arrays.asList(ACT).indexOf(a);
            dets.get(x[0]).setSelectedIndex(i < 0 ? 2 : i);
        }
        protectWindows.setSelected(bool(obj(d, "screenCapture"), "protectWindows", false));
        hijack.setSelected(bool(h, "hijack", true));
        clipboard.setSelected(bool(h, "clipboardClear", false));
        prefs.setSelected(bool(h, "prefsEncrypt", true));
        rdb.setSelected(bool(h, "rdbEncrypt", true));
        certs.setSelected(bool(h, "certEncrypt", true));
        resInt.setSelected(bool(h, "resourceIntegrity", true));
        privacy.setSelected(bool(h, "privacy", true));
        server.setText(str(obj(pol, "server"), "url", ""));
        fingerprint.setText(str(h, "fingerprint", ""));
    }

    private String state() {
        StringBuilder s = new StringBuilder();
        for (JBCheckBox c : new JBCheckBox[] {enable, failOnError, strings, cff, opaque, memberRename, keyProtect, arkGuard, bytecode, property, napiRename, napiGuard, nativeBind, guard, protectWindows, hijack, clipboard, prefs, rdb, certs, resInt, privacy}) s.append(c.isSelected() ? '1' : '0');
        s.append(modes.getSelectedIndex()).append(nativeMode.getSelectedIndex()).append('|').append(keyFuncs.getText()).append('|').append(server.getText()).append('|').append(fingerprint.getText());
        for (ComboBox<String> c : dets.values()) s.append(c.getSelectedIndex());
        return s.toString();
    }

    private void setEnabled(boolean on) {
        for (Component c : ((JPanel) ((JBScrollPane) root.getComponent(0)).getViewport().getView()).getComponents()) if (c != null && !(c instanceof JPanel && ((JPanel) c).getComponentCount() > 0 && ((JPanel) c).getComponent(0) == status)) setTree(c, on);
    }

    private static void setTree(Component c, boolean on) {
        c.setEnabled(on);
        if (c instanceof Container) for (Component x : ((Container) c).getComponents()) setTree(x, on);
    }

    @Override
    public void reset() {
        if (root == null) return;
        boolean harmony = Bundle.isHarmony(base);
        boolean conn = Bundle.connected(base);
        status.setText(!harmony ? "当前工程不是鸿蒙工程（没有 build-profile.json5 / AppScope）" : conn ? "✔ 本工程已接入：release 构建时自动加固" : "本工程尚未接入加固");
        connectBtn.setVisible(harmony && !conn);
        load(Bundle.engineDefaults(), Bundle.read(polFile()).has("harmony") || Bundle.read(polFile()).has("server") ? Bundle.read(polFile()) : new JsonObject(), false);
        setEnabled(conn);
        connectBtn.setEnabled(true);
        snapshot = state();
    }

    @Override
    public boolean isModified() { return root != null && Bundle.connected(base) && !state().equals(snapshot); }

    @Override
    public void apply() throws ConfigurationException {
        if (!Bundle.connected(base)) return;
        if (nativeMode.getSelectedIndex() == 1 && keyFuncs.getText().trim().isEmpty()) throw new ConfigurationException("选择了「只混淆关键函数」，请填写关键函数名（例如 SignOrder, Crypto::Encrypt, *Sign*）");
        try {
            JsonObject cfg = Bundle.read(cfgFile());
            cfg.addProperty("enable", enable.isSelected());
            JsonArray bm = new JsonArray();
            bm.add("release");
            if (modes.getSelectedIndex() == 1) bm.add("debug");
            cfg.add("buildModes", bm);
            cfg.addProperty("failOnError", failOnError.isSelected());
            cfg.addProperty("nativeObfuscation", new String[] {"all", "key", "off"}[nativeMode.getSelectedIndex()]);
            JsonArray kf = new JsonArray();
            for (String x : keyFuncs.getText().split("[,，\\s]+")) if (!x.isBlank()) kf.add(x.trim());
            cfg.add("keyFunctions", kf);
            if (!cfg.has("policy")) cfg.addProperty("policy", "policy.json");
            Bundle.write(cfgFile(), cfg);

            JsonObject pol = Bundle.read(polFile());
            if (!pol.has("_说明")) pol.addProperty("_说明", "由 DevEco「设置 → 工具 → SLB-Shield 加固」生成，与默认策略深合并；也可手工增加其它字段");
            JsonObject h = obj(pol, "harmony");
            Map<String, JBCheckBox> m = new LinkedHashMap<>();
            m.put("strings", strings); m.put("cff", cff); m.put("opaque", opaque); m.put("memberRename", memberRename); m.put("keyProtect", keyProtect);
            m.put("arkGuard", arkGuard); m.put("bytecodeObfuscation", bytecode); m.put("propertyObfuscation", property);
            m.put("napiRename", napiRename); m.put("napiGuard", napiGuard); m.put("nativeBind", nativeBind);
            m.put("guard", guard); m.put("hijack", hijack); m.put("clipboardClear", clipboard);
            m.put("prefsEncrypt", prefs); m.put("rdbEncrypt", rdb); m.put("certEncrypt", certs); m.put("resourceIntegrity", resInt); m.put("privacy", privacy);
            for (Map.Entry<String, JBCheckBox> e : m.entrySet()) h.add(e.getKey(), new JsonPrimitive(e.getValue().isSelected()));
            JsonObject d = obj(h, "detections");
            for (String[] x : DETS) {
                JsonObject one = obj(d, x[0]);
                one.addProperty("action", ACT[dets.get(x[0]).getSelectedIndex()]);
                if ("screenCapture".equals(x[0])) one.addProperty("protectWindows", protectWindows.isSelected());
                d.add(x[0], one);
            }
            h.add("detections", d);
            h.addProperty("fingerprint", fingerprint.getText().trim());
            pol.add("harmony", h);
            JsonObject sv = obj(pol, "server");
            sv.addProperty("url", server.getText().trim());
            pol.add("server", sv);
            Bundle.write(polFile(), pol);
            snapshot = state();
        } catch (Exception e) {
            throw new ConfigurationException("保存失败：" + e.getMessage());
        }
    }

    @Override
    public void disposeUIResources() { root = null; }
}
